# Test results

Run at 2026-12-29T20:04:29.248Z: **12 of 12 passed**.

| # | Test | Result |
|---|---|---|
| 1 | All test events parsed and indexed | PASS |
| 2 | Successful login recorded | PASS |
| 3 | Failed login recorded | PASS |
| 4 | Brute force detected (SV-001) | PASS |
| 5 | Untrusted-network login detected (SV-002) | PASS |
| 6 | Privileged login detected (SV-003) | PASS |
| 7 | Failures then success detected (SV-004) | PASS |
| 8 | No false alert: 4 failures stay below brute-force threshold | PASS |
| 9 | No false alert: trusted normal login | PASS |
| 10 | Failed public-key logins detected (SV-001) | PASS |
| 11 | No duplicate brute-force alert after repeated detector runs | PASS |
| 12 | Kibana dashboard exists | PASS |
