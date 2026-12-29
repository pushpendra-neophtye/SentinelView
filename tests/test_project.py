"""Offline tests:  python3 -m unittest discover tests -v"""
import csv
import hashlib
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

import common  # noqa: E402
import detector  # noqa: E402
import fake_es  # noqa: E402
import report  # noqa: E402
import rules  # noqa: E402
import simulate  # noqa: E402

CONFIG = common.load_rules()
T0 = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)


def event(n, outcome, ip="203.0.113.9", user="bob", seconds=None):
    when = T0 + timedelta(seconds=n * 10 if seconds is None else seconds)
    return {"@timestamp": common.iso(when), "event": {"id": "e%04d" % n, "outcome": outcome},
            "source": {"ip": ip}, "user": {"name": user}}


def found(docs):
    return sorted(a["rule"]["id"] for a in rules.evaluate(docs, CONFIG))


class RuleTests(unittest.TestCase):
    def test_brute_force_threshold(self):
        self.assertEqual(found([event(i, "failure") for i in range(4)]), [])
        self.assertEqual(found([event(i, "failure") for i in range(5)]), ["SV-001"])

    def test_brute_force_window(self):
        slow = [event(i, "failure", seconds=i * 80) for i in range(5)]  # spread over 320 s
        self.assertEqual(found(slow), [])
        edge = [event(i, "failure", seconds=i * 75) for i in range(5)]  # exactly 300 s
        self.assertEqual(found(edge), ["SV-001"])

    def test_long_burst_is_one_alert_with_stable_id(self):
        short = rules.evaluate([event(i, "failure") for i in range(5)], CONFIG)
        longer = rules.evaluate([event(i, "failure") for i in range(50)], CONFIG)
        self.assertEqual(len(longer), 1)
        self.assertEqual(short[0]["alert"], longer[0]["alert"])
        self.assertEqual(longer[0]["sentinel"]["event_count"], 50)

    def test_unusual_ip(self):
        self.assertEqual(found([event(1, "success")]), ["SV-002"])
        self.assertEqual(found([event(1, "success", ip="192.168.1.20")]), [])

    def test_privileged_severity(self):
        inside = rules.evaluate([event(1, "success", ip="10.0.0.5", user="root")], CONFIG)
        self.assertEqual([a["sentinel"]["severity"] for a in inside], ["Low"])
        outside = rules.evaluate([event(1, "success", user="root")], CONFIG)
        self.assertIn("High", [a["sentinel"]["severity"] for a in outside if a["rule"]["id"] == "SV-003"])

    def test_success_after_failures(self):
        ip = "192.168.1.9"
        docs = [event(i, "failure", ip=ip) for i in range(3)] + [event(3, "success", ip=ip)]
        self.assertEqual(found(docs), ["SV-004"])
        other = docs[:3] + [event(3, "success", ip=ip, user="alice")]
        self.assertEqual(found(other), [])

    def test_posture_score_is_bounded(self):
        alert = lambda s: {"sentinel": {"severity": s}}
        self.assertEqual(rules.posture_score([], CONFIG), 100)
        self.assertEqual(rules.posture_score([alert("Critical")], CONFIG), 75)
        many = [alert(s) for s in ("Critical", "High", "Medium", "Low") for _ in range(99)]
        self.assertEqual(rules.posture_score(many, CONFIG), 0)


def grok_regexes():
    """Expand the grok expressions in logstash.conf into Python regexes."""
    base = {"TIMESTAMP_ISO8601": r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?",
            "SYSLOGTIMESTAMP": r"[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d", "SYSLOGHOST": r"[\w.\-:]+",
            "POSINT": r"[1-9]\d*", "INT": r"[+-]?\d+", "GREEDYDATA": r".*", "NOTSPACE": r"\S+",
            "IP": r"[0-9A-Fa-f:.]+", "ANYUSER": r".*",
            "LOGTIME": r"(?:%{TIMESTAMP_ISO8601}|%{SYSLOGTIMESTAMP})"}

    def expand(pattern):
        def swap(m):
            inner = expand(base[m.group(1)])
            if not m.group(2):
                return "(?:%s)" % inner
            return "(?P<%s>%s)" % (re.sub(r"\W+", "_", m.group(2)).strip("_"), inner)
        return re.sub(r"%\{(\w+)(?::([^}]+))?\}", swap, pattern)

    text = (ROOT / "config" / "logstash.conf").read_text()
    return [re.compile(expand(p)) for p in re.findall(r'match => \{ "(?:message|body)" => "(.*?)" \}', text)]


class ParsingTests(unittest.TestCase):
    def setUp(self):
        self.header, self.failed, self.pubkey, self.accepted = grok_regexes()

    def test_simulator_lines_parse(self):
        for name, scenario in simulate.SCENARIOS.items():
            for text in scenario():
                body = self.header.match(text).group("body")
                self.assertTrue(self.failed.match(body) or self.accepted.match(body), (name, text))

    def test_traditional_syslog_and_new_process_name(self):
        text = "Dec  8 09:01:02 host sshd-session[9]: Accepted publickey for a from 10.0.0.1 port 5 ssh2: RSA SHA256:x"
        self.assertTrue(self.accepted.match(self.header.match(text).group("body")))

    def test_username_cannot_spoof_source_ip(self):
        body = "Failed password for invalid user x from 10.0.0.1 port 1 ssh2 from 203.0.113.5 port 2 ssh2"
        self.assertEqual(self.failed.match(body).group("source_ip"), "203.0.113.5")


class PipelineTests(unittest.TestCase):
    """simulate -> parse -> detector -> alerts -> report, against the fake Elasticsearch."""

    def test_demo_end_to_end(self):
        common.ES_URL = fake_es.start()
        detector.create_indices()
        header, failed, _, accepted = grok_regexes()
        events = fake_es.STORE["sentinel-events"]
        for text in simulate.demo():
            head = header.match(text)
            bad = failed.match(head.group("body"))
            hit = bad or accepted.match(head.group("body"))
            uid = hashlib.sha256(text.encode()).hexdigest()
            events[uid] = {"@timestamp": common.iso(common.parse_time(head.group("log_time"))),
                           "event": {"id": uid, "outcome": "failure" if bad else "success"},
                           "user": {"name": hit.group("user_name")}, "source": {"ip": hit.group("source_ip")}}
        detector.run_once(CONFIG)
        alerts = fake_es.STORE["sentinel-alerts"]
        first = {k: v["alert"]["detected_at"] for k, v in alerts.items()}
        detector.run_once(CONFIG)  # second pass must not duplicate or reset anything
        self.assertEqual(first, {k: v["alert"]["detected_at"] for k, v in alerts.items()})
        self.assertEqual({a["rule"]["id"] for a in alerts.values()}, {"SV-001", "SV-002", "SV-003", "SV-004"})
        self.assertTrue(any(e.get("sentinel", {}).get("suspicious") for e in events.values()))
        score = fake_es.STORE["sentinel-posture"]["current"]["score"]
        self.assertEqual(score, rules.posture_score(list(alerts.values()), CONFIG))
        print("\n demo data: %d events, %d alerts, score %d" % (len(events), len(alerts), score))
        for a in sorted(alerts.values(), key=lambda a: a["@timestamp"]):
            print("  ", a["sentinel"]["severity"], a["rule"]["id"], a["sentinel"]["reason"])

    def test_report_neutralises_formulas_and_html(self):
        alerts = rules.evaluate([event(i, "failure", user="=cmd<script>") for i in range(5)], CONFIG)
        with tempfile.TemporaryDirectory() as folder:
            csv_path, html_path = report.write(alerts, CONFIG, Path(folder))
            with csv_path.open() as handle:
                self.assertTrue(list(csv.reader(handle))[1][5].startswith("'="))
            self.assertNotIn("<script>", html_path.read_text())


if __name__ == "__main__":
    unittest.main()
