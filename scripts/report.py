"""Incident evidence report: CSV (for spreadsheets) and HTML (readable, with timeline)."""
import csv
from datetime import timedelta
from html import escape

from common import ROOT, iso, load_rules, now, parse_time, search_all
from rules import posture_score

COLUMNS = ["Attack time (UTC)", "Detected at (UTC)", "Severity", "Rule", "Source IP",
           "Usernames", "Matching events", "First seen", "Last seen", "Reason"]


def row(a):
    s = a["sentinel"]
    return [a["@timestamp"], a["alert"].get("detected_at", ""), s["severity"],
            "%s %s" % (a["rule"]["id"], a["rule"]["name"]), a["source"]["ip"],
            "; ".join(a["user"]["name"]), s["event_count"], s["first_seen"], s["last_seen"], s["reason"]]


def safe_cell(value):
    """Usernames come from attackers: stop spreadsheets running them as formulas."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def write(alerts, config, out_dir):
    out_dir.mkdir(exist_ok=True)
    stamp = now().strftime("%Y%m%d-%H%M%S")
    alerts = sorted(alerts, key=lambda a: parse_time(a["@timestamp"]))
    csv_path = out_dir / ("incident-%s.csv" % stamp)
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        writer.writerows([safe_cell(v) for v in row(a)] for a in alerts)

    head = "".join("<th>%s</th>" % c for c in COLUMNS)
    body = "".join("<tr class='%s'>%s</tr>" % (
        escape(a["sentinel"]["severity"]), "".join("<td>%s</td>" % escape(str(v)) for v in row(a)))
        for a in alerts)
    html_path = out_dir / ("incident-%s.html" % stamp)
    html_path.write_text("""<!doctype html><meta charset="utf-8"><title>SentinelView incident report</title>
<style>body{font:14px system-ui;background:#101418;color:#dce3ea;margin:24px}table{border-collapse:collapse;width:100%%}
th,td{border:1px solid #2b333d;padding:6px 8px;text-align:left;vertical-align:top}th{background:#1a2027}
.Critical td:nth-child(3){color:#ff6b6b;font-weight:700}.High td:nth-child(3){color:#ff9f43}
.Medium td:nth-child(3){color:#f6d365}.Low td:nth-child(3){color:#74b9ff}</style>
<h1>SentinelView incident evidence report</h1>
<p>Generated %s. Alerts from the last %d hours: <b>%d</b>. Alert Risk Index (Project-defined): <b>%d/100</b>
(100 = no alerts, lower = more risk; not an industry-standard rating).</p>
<h2>Attack timeline (oldest first)</h2><table><tr>%s</tr>%s</table>"""
                         % (iso(now()), config["lookback_hours"], len(alerts),
                            posture_score(alerts, config), head, body), encoding="utf-8")
    return csv_path, html_path


def run():
    config = load_rules()
    since = iso(now() - timedelta(hours=config["lookback_hours"]))
    alerts = search_all("sentinel-alerts", {"range": {"@timestamp": {"gte": since}}})
    csv_path, html_path = write(alerts, config, ROOT / "reports")
    print("%d alerts written to:\n  %s\n  %s" % (len(alerts), csv_path, html_path))
