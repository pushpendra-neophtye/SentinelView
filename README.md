# SentinelView: a small SIEM for SSH logins (ELK stack)

SentinelView reads Linux SSH authentication logs, stores them in Elasticsearch, applies four
detection rules, and shows the results on a dark Kibana dashboard. Attacks are **simulated** by
writing log lines; nothing is ever attacked.

![Architecture](documentation/architecture.png)

## What you need
- MacBook (Apple Silicon or Intel) or Linux. **No Docker.**
- `python3` 3.9 or newer (on a Mac, accept the Command Line Tools prompt if it appears). No packages to install.
- About 5 GB free disk and an internet connection for the first setup.

On an 8 GB Mac, close browser tabs and other heavy apps while it runs.
Keep the project in a folder whose path has no spaces.

## Run it
Run these from the project folder. Check each stage before the next.

| Step | Command | You should see |
|---|---|---|
| 1. Install (once) | `python3 sentinel.py setup` | "Setup complete". Downloads Elasticsearch, Logstash, Kibana into `stack/` |
| 2. Start | `python3 sentinel.py start` | "Dashboard imported". Can take a few minutes |
| 3. Test | `python3 sentinel.py verify` | 10/10 PASS |
| 4. Demo data | `python3 sentinel.py simulate demo` | Charts and alerts appear in about 15 s |
| 5. Look | http://localhost:5601/app/dashboards#/view/sv-dashboard | The dashboard |
| 6. Evidence | `python3 sentinel.py report` | CSV and HTML files in `reports/` |
| 7. Stop | `python3 sentinel.py stop` | All services stop, data is kept |

The services run in the background. Always run `stop` when finished, or they keep using memory.
For a clean demo, run `python3 sentinel.py reset` after testing, then steps 2, 4, 5.
To uninstall, run `stop` and delete the project folder.

Other scenarios: `normal`, `failed`, `bruteforce`, `unusual`, `privileged`, `compromise`.

## Detection rules
| ID | Triggers when | Severity | Why this severity |
|---|---|---|---|
| SV-001 | 5+ failed logins from one IP within 5 minutes | High | Active password guessing, no access shown yet |
| SV-002 | Successful login from outside the trusted networks | Medium | Access happened, may be legitimate |
| SV-003 | `root`/`admin`/`administrator` logs in | Low (trusted), High (untrusted) | Expected inside, risky outside |
| SV-004 | 3+ failures, then success, same IP and account, within 10 minutes | Critical | Likely compromised account |

Settings live in `detection-rules/rules.json`. After editing: `python3 sentinel.py stop` then `start`.
SV-001 groups by source IP. After the threshold is met, each later failure joins the same alert if it is
within 5 minutes of the previous one, so a long burst is one alert; a longer gap ends it.
SV-002 and SV-003 raise at most one alert per IP, user and clock hour.

## Alert Risk Index (Project-defined)
`index = 100 - penalty`, over alerts from the last 24 hours, never below 0.
**Higher means less risk:** 100 is no alerts. (Internally the fields are still named `posture`.)

| Severity | Points per alert | Cap | Rationale |
|---|---|---|---|
| Critical | 25 | 50 | Likely compromise; one alert should move the number sharply |
| High | 10 | 30 | Active attack or risky admin access |
| Medium | 5 | 15 | Needs checking, often legitimate |
| Low | 1 | 5 | Informational |

The caps stop many alerts of one severity from deciding the whole number; together they total 100.
Rules overlap: one login can raise SV-002, SV-003 and SV-004, and each is penalised.
The weights are judgement calls, not measured or calibrated, and this is **not** an industry-standard metric.

## Using a real Linux log
Append its lines to `data/auth.log`: `cat /path/to/auth.log >> data/auth.log`.
The dashboard shows the last 24 hours by default, and alerts are only raised for that period.
Old-style timestamps (no year or zone) are read as current year, `Asia/Kolkata`
(change with `LOG_TIMEZONE=UTC python3 sentinel.py start`). Real logs contain personal data; do not commit them.

## Limitations
- **No login or TLS.** Elasticsearch security is off to save setup effort. Services listen on
  `127.0.0.1` only. Never expose this to a network.
- Failed public-key lines are counted like failed passwords. At the default `LogLevel INFO`, sshd may not
  log every failed key attempt; at `VERBOSE`, a user offering several keys can trigger SV-001.
- Only SSH password and public-key results are parsed. Other lines, including
  "message repeated N times", are ignored, so real attack counts can be too low.
- Rules run every 10 seconds (near real time, not instant).
- "Active alerts" means alerts in the selected time range; there is no acknowledge/close workflow.
- Alerts appear on the dashboard only. No email or chat notifications.
- A slow attacker (one guess every few minutes) stays under SV-001.
- IPv4 and IPv6 are accepted; trusted networks are a fixed list with no location or reputation data.

## Troubleshooting
| Problem | Fix |
|---|---|
| A service stops during start-up | `python3 sentinel.py logs`; close other apps and `start` again |
| Download fails | Run `setup` again; it resumes |
| Dashboard empty | Set the time picker to "Last 24 hours"; run a simulation |
| Port 9200, 9600 or 5601 in use | Stop the other program using it |
| Not dark | Kibana user menu > Appearance > Dark |
| macOS says a program cannot be opened or verified | See "macOS blocks a program" below |

### macOS blocks a program
Gatekeeper acts on files carrying a quarantine attribute, usually added by browsers. `setup` downloads with
`curl` and checks SHA-512, so this is not expected. If it happens:
1. Check for the attribute: `xattr -lr stack | grep com.apple.quarantine | head`
2. If the files came from `setup` or elastic.co, remove it: `xattr -dr com.apple.quarantine stack`
3. Or allow the blocked program in System Settings > Privacy & Security > **Open Anyway**.

Reinstall only if files are damaged or missing.

## Layout
    sentinel.py        one command for everything
    config/            Logstash pipeline and Kibana settings
    detection-rules/   rules, trusted networks, score weights
    scripts/           services, detector, rules, simulator, report, dashboard builder, verification
    dashboards/        Kibana saved objects (generated by scripts/build_dashboard.py)
    tests/             offline tests
    documentation/     guide, testing, report, slides
    data/, reports/    logs and exported evidence (not committed)
    stack/             downloaded software and database (created by setup, not committed)
