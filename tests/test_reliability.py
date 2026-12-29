"""Regression tests for log parsing, health checks, Elasticsearch errors, grouping and scoring."""
import contextlib
import io
import json
import sys
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent / "scripts")]

import common  # noqa: E402
import detector  # noqa: E402
import rules  # noqa: E402
import services  # noqa: E402
import simulate  # noqa: E402
from test_project import CONFIG, T0, event, grok_regexes  # noqa: E402


class ParsingTests(unittest.TestCase):
    def setUp(self):
        self.header, self.password, self.pubkey, self.accepted = grok_regexes()

    def body(self, text):
        return self.header.match("2026-12-28T10:00:00+05:30 host sshd[1]: " + text).group("body")

    def test_failed_publickey(self):
        for tail in ("", ": RSA SHA256:ab+/c", ": ED25519-CERT SHA256:x ID me (serial 1) CA RSA SHA256:y"):
            for prefix in ("", "invalid user "):
                m = self.pubkey.match(self.body("Failed publickey for %sbob from 203.0.113.9 port 22 ssh2%s"
                                                % (prefix, tail)))
                self.assertEqual((m.group("user_name"), m.group("source_ip")), ("bob", "203.0.113.9"))

    def test_publickey_username_cannot_spoof_ip(self):
        m = self.pubkey.match(self.body("Failed publickey for invalid user x from 10.0.0.1 port 1 ssh2: a "
                                        "from 203.0.113.5 port 2 ssh2: RSA SHA256:z"))
        self.assertEqual(m.group("source_ip"), "203.0.113.5")

    def test_password_and_success_still_parse(self):
        self.assertTrue(self.password.match(self.body("Failed password for bob from 10.0.0.1 port 2 ssh2")))
        for method in ("password", "publickey"):
            self.assertTrue(self.accepted.match(self.body("Accepted %s for bob from 10.0.0.1 port 2 ssh2" % method)))

    def test_publickey_failures_raise_brute_force(self):
        docs = []
        for i, text in enumerate(simulate.burst(T0, "git", "203.0.113.9", 5, method="publickey")):
            m = self.pubkey.match(self.header.match(text).group("body"))
            docs.append(event(i, "failure", ip=m.group("source_ip"), user=m.group("user_name")))
        self.assertEqual([a["rule"]["id"] for a in rules.evaluate(docs, CONFIG)], ["SV-001"])


class HealthTests(unittest.TestCase):
    def test_pipeline_responses(self):
        self.assertTrue(services.main_pipeline_loaded({"pipelines": {"main": {"workers": 1}}}))
        for bad in ({}, [], None, "x", {"pipelines": {}}, {"pipelines": []}, {"pipelines": {"other": {"workers": 1}}},
                    {"pipelines": {"main": {}}}, {"pipelines": {"main": None}}, {"pipelines": {"main": {"workers": 0}}}):
            self.assertFalse(services.main_pipeline_loaded(bad), bad)

    def test_unreachable_or_invalid_json_is_unhealthy(self):
        for error in (RuntimeError("404"), OSError("refused"), ValueError("bad json")):
            with mock.patch.object(services, "request", side_effect=error):
                self.assertFalse(services.healthy("logstash"))

    def test_path_with_space_is_rejected(self):
        with mock.patch.object(services, "ROOT", Path("/tmp/IBM Internship/x")):
            self.assertRaises(RuntimeError, services.check_path)


def failure(status, kind):
    return common.HTTPFailure("x", status, json.dumps({"error": {"type": kind}}))


class ElasticsearchTests(unittest.TestCase):
    def test_existing_index_is_ignored_and_all_are_attempted(self):
        with mock.patch.object(detector, "es", side_effect=failure(400, "resource_already_exists_exception")) as es:
            detector.create_indices()
        self.assertEqual(es.call_count, len(detector.INDICES))

    def test_other_index_errors_are_raised(self):
        for error in (failure(400, "mapper_parsing_exception"), failure(500, "resource_already_exists_exception"),
                      common.HTTPFailure("x", 400, "not json")):
            with mock.patch.object(detector, "es", side_effect=error):
                self.assertRaises(common.HTTPFailure, detector.create_indices)

    def test_partial_bulk_failure_is_counted_and_logged(self):
        reply = {"errors": True, "items": [{"update": {"_id": "good", "status": 200}},
                 {"update": {"_id": "bad", "status": 400, "error": {"type": "mapper_parsing_exception"}}}]}
        out = io.StringIO()
        with mock.patch.object(detector, "es", return_value=reply), contextlib.redirect_stdout(out):
            self.assertEqual(detector.bulk([{}]), 1)
        self.assertIn("bad", out.getvalue())
        self.assertNotIn("good", out.getvalue())

    def test_successful_bulk_reports_no_failure(self):
        with mock.patch.object(detector, "es", return_value={"errors": False}):
            self.assertEqual(detector.bulk([{}]), 0)

    def test_failed_bulk_fails_the_cycle_after_updating_index(self):
        with mock.patch.object(detector, "search_all", return_value=[]), \
                mock.patch.object(detector, "bulk", return_value=2), mock.patch.object(detector, "es") as es:
            self.assertRaises(RuntimeError, detector.run_once, CONFIG)
        es.assert_called_once()


def failures_at(*seconds):
    return [event(i, "failure", seconds=s) for i, s in enumerate(seconds)]


def brute(docs):
    return [a for a in rules.evaluate(docs, CONFIG) if a["rule"]["id"] == "SV-001"]


class GroupingTests(unittest.TestCase):
    BASE = (0, 10, 20, 30, 40)

    def test_gap_of_exactly_five_minutes_stays_in_one_alert(self):
        found = brute(failures_at(*self.BASE, 340, 640))
        self.assertEqual([a["sentinel"]["event_count"] for a in found], [7])
        self.assertEqual(found[0]["alert"], brute(failures_at(*self.BASE))[0]["alert"])

    def test_longer_gap_ends_the_burst(self):
        self.assertEqual([a["sentinel"]["event_count"] for a in brute(failures_at(*self.BASE, 341))], [5])

    def test_two_bursts_have_distinct_stable_ids(self):
        docs = failures_at(*self.BASE, 1000, 1010, 1020, 1030, 1040)
        ids = [a["alert"]["id"] for a in brute(docs)]
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual(ids, [a["alert"]["id"] for a in brute(list(reversed(docs)))])


class RiskIndexTests(unittest.TestCase):
    def score(self, *severities):
        return rules.posture_score([{"sentinel": {"severity": s}} for s in severities], CONFIG)

    def test_weights_and_caps(self):
        self.assertEqual([self.score(s) for s in ("Critical", "High", "Medium", "Low")], [75, 90, 95, 99])
        self.assertEqual([self.score(*[s] * 20) for s in ("Critical", "High", "Medium", "Low")], [50, 70, 85, 95])

    def test_overlapping_alerts_are_each_penalised(self):
        ip = "203.0.113.9"
        docs = [event(i, "failure", ip=ip, user="root") for i in range(3)] + [event(3, "success", ip=ip, user="root")]
        found = rules.evaluate(docs, CONFIG)
        self.assertEqual(sorted(a["rule"]["id"] for a in found), ["SV-002", "SV-003", "SV-004"])
        self.assertEqual(rules.posture_score(found, CONFIG), 100 - 5 - 10 - 25)


if __name__ == "__main__":
    unittest.main()
