# How it works, in plain language

1. **Simulator** (`scripts/simulate.py`) writes lines that look like real `sshd` log lines into `data/auth.log`.
2. **Logstash** (`config/logstash.conf`) watches that file, keeps only SSH login results, and splits each
   line into named fields (`user.name`, `source.ip`, `event.outcome`), following ECS naming.
3. **Elasticsearch** stores the events so they can be searched quickly.
4. **Detector** (`scripts/detector.py`, `scripts/rules.py`) reads recent events every 10 seconds,
   applies the four rules, saves alerts with a written reason, marks the evidence events as
   suspicious, and updates the Alert Risk Index.
5. **Kibana** draws the dashboard from those three indices.
6. **Report** (`scripts/report.py`) exports the alerts as CSV and HTML.

## Why these design choices
- **Own Python rules instead of Kibana alerting:** every rule is a few readable lines you can explain and
  unit-test, and it works with security turned off.
- **No Filebeat:** Logstash can read the file directly. Filebeat matters when logs come from other machines.
- **Stable IDs:** the same log line or the same attack is updated, not duplicated.

## Five-minute demo script
1. `reset`, `start`, `simulate normal`: show a calm dashboard, no Critical alerts.
2. `simulate bruteforce`: a High alert appears; read its reason aloud.
3. `simulate compromise`: Critical alert; follow the attack timeline from failures to success.
4. Show the Alert Risk Index dropping (lower = more risk) and explain the formula.
5. `report`: open the HTML file.

## Questions an examiner may ask
- **Is this a production SIEM?** No. It has one log type, no authentication, and no notifications.
- **What are false positives here?** A user mistyping a password then succeeding (SV-004), or working
  from home on a new network (SV-002). Tune thresholds and trusted networks.
- **How could an attacker evade it?** Guess slowly, or use many IPs with a few tries each.
- **What next?** Per-account failure rules across IPs, enable security, send notifications, add web logs.
