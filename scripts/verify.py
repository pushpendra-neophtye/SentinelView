"""End-to-end tests against the REAL running stack. Writes documentation/test-results.md."""
import random
import time

import simulate
from common import KIBANA_URL, ROOT, es, iso, now, parse_time, request, search_all


def address(prefix):
    return "%s.%d.%d" % (prefix, random.randint(0, 255), random.randint(1, 254))


def wait_until(check, seconds=90):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if check():
            return True
        time.sleep(3)
    return False


def run():
    # Fresh IP addresses each run so earlier data cannot make a test pass.
    ips = {"ok": address("10.200"), "fail": address("10.201"), "brute": address("198.18"),
           "odd": address("198.19"), "seq": address("198.18"), "admin": address("10.202"),
           "four": address("10.203"), "key": address("198.18")}
    start = simulate.ago(minutes=3)
    lines = (simulate.burst(start, "alice", ips["ok"], 0, success=True)
             + simulate.burst(start, "bob", ips["fail"], 1)
             + simulate.burst(start, "guest", ips["brute"], 5)
             + simulate.burst(start, "carol", ips["odd"], 0, success=True)
             + simulate.burst(start, "bob", ips["seq"], 3, success=True)
             + simulate.burst(start, "admin", ips["admin"], 0, success=True)
             + simulate.burst(start, "dave", ips["four"], 4)
             + simulate.burst(start, "git", ips["key"], 5, method="publickey"))
    simulate.append(lines)
    print("Sent %d test events. Waiting for Logstash and the detector..." % len(lines))

    def events(ip):
        return search_all("sentinel-events", {"term": {"source.ip": ip}})

    def alerts(ip):
        return {a["rule"]["id"] for a in search_all("sentinel-alerts", {"term": {"source.ip": ip}})}

    expected = {"ok": 1, "fail": 1, "brute": 5, "odd": 1, "seq": 4, "admin": 1, "four": 4, "key": 5}
    arrived = wait_until(lambda: all(len(events(ips[k])) == n for k, n in expected.items()))
    indexed_at = now()

    def detector_ran_again():
        doc = es("GET", "/sentinel-posture/_doc/current", ok=(404,))
        return bool(doc) and (parse_time(doc["_source"]["@timestamp"]) - indexed_at).total_seconds() > 15

    cycled = wait_until(detector_ran_again)
    outcome = lambda k: [e["event"]["outcome"] for e in events(ips[k])]
    checks = [
        ("All test events parsed and indexed", arrived),
        ("Successful login recorded", outcome("ok") == ["success"]),
        ("Failed login recorded", outcome("fail") == ["failure"]),
        ("Brute force detected (SV-001)", "SV-001" in alerts(ips["brute"])),
        ("Untrusted-network login detected (SV-002)", "SV-002" in alerts(ips["odd"])),
        ("Privileged login detected (SV-003)", "SV-003" in alerts(ips["admin"])),
        ("Failures then success detected (SV-004)", "SV-004" in alerts(ips["seq"])),
        ("No false alert: 4 failures stay below brute-force threshold", cycled and not alerts(ips["four"])),
        ("No false alert: trusted normal login", cycled and not alerts(ips["ok"])),
        ("Failed public-key logins detected (SV-001)", "SV-001" in alerts(ips["key"])),
        ("No duplicate brute-force alert after repeated detector runs",
         cycled and len(search_all("sentinel-alerts", {"term": {"source.ip": ips["brute"]}})) == 1),
        ("Kibana dashboard exists", bool(request(
            "GET", KIBANA_URL + "/api/saved_objects/dashboard/sv-dashboard", ok=(404,)))),
    ]
    passed = sum(ok for _, ok in checks)
    rows = "".join("| %d | %s | %s |\n" % (i, name, "PASS" if ok else "FAIL")
                   for i, (name, ok) in enumerate(checks, 1))
    (ROOT / "documentation" / "test-results.md").write_text(
        "# Test results\n\nRun at %s: **%d of %d passed**.\n\n| # | Test | Result |\n|---|---|---|\n%s"
        % (iso(now()), passed, len(checks), rows))
    print(rows + "%d/%d passed. Saved to documentation/test-results.md" % (passed, len(checks)))
    return passed == len(checks)
