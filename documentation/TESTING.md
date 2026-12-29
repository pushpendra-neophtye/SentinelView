# Testing

## Level 1: offline (Elastic software not needed)
`python3 -m unittest discover tests -v`

The tests cover rules and grouping boundaries, stable alert IDs, the index calculation, the Logstash
patterns (re-implemented in Python), pipeline health responses, Elasticsearch error handling, report
escaping, and service start/stop with stand-in programs.

**They do not prove** that Logstash, Elasticsearch or Kibana work.

## Level 2: real stack
`python3 sentinel.py verify` sends fresh test events through the running system and writes
`test-results.md` here with the actual PASS/FAIL results.

| # | Test case | Input | Expected |
|---|---|---|---|
| 1 | Parsing | 22 test lines | All indexed |
| 2 | Successful login | 1 success, trusted IP | Stored as success |
| 3 | Failed login | 1 failure | Stored as failure |
| 4 | Brute force | 5 failures, one IP | SV-001 |
| 5 | Unusual IP | success from outside | SV-002 |
| 6 | Privileged login | `admin` success | SV-003 |
| 7 | Failures then success | 3 failures, 1 success | SV-004 |
| 8 | Below threshold | 4 failures | No alert |
| 9 | Normal login | trusted success | No alert |
| 10 | Public-key failures | 5 failed keys | SV-001 |
| 11 | No duplicates | detector runs again | one alert |
| 12 | Dashboard | Kibana API | Dashboard exists |

Test 12 only checks that the dashboard was imported. **Look at every panel yourself** and take screenshots.
