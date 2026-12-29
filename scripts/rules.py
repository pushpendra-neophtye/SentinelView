"""The four detection rules. Pure functions: events in, alerts out (no database needed)."""
import hashlib
import ipaddress
from collections import defaultdict
from datetime import timedelta

from common import iso, parse_time


def is_trusted(ip, config):
    addr = ipaddress.ip_address(ip)
    return any(addr in ipaddress.ip_network(net) for net in config["trusted_networks"])


def _alert(rule_id, config, key, events, trigger, severity, reason):
    """Build one explainable alert. `key` makes the ID stable across detector runs."""
    return {
        "@timestamp": iso(trigger["time"]),  # when the rule condition was first met
        "alert": {"id": hashlib.sha256(("%s|%s" % (rule_id, key)).encode()).hexdigest()[:20]},
        "rule": {"id": rule_id, "name": config["rules"][rule_id]["name"]},
        "source": {"ip": trigger["ip"]},
        "user": {"name": sorted({e["user"] for e in events})},
        "sentinel": {
            "severity": severity,
            "reason": reason,
            "event_count": len(events),
            "first_seen": iso(events[0]["time"]),
            "last_seen": iso(events[-1]["time"]),
            "event_ids": [e["id"] for e in events][-500:],
        },
    }


def brute_force(events, config):
    """One alert per burst from one IP (any usernames).

    A burst starts when `threshold` failures fall within the window. Each later failure joins it
    if it is no more than one window after the previous failure; a longer gap ends the burst.
    So a long burst can span much more than the window. Successful logins do not end it.
    """
    rule = config["rules"]["SV-001"]
    need, window = rule["threshold"], timedelta(minutes=rule["window_minutes"])
    by_ip = defaultdict(list)
    for e in events:
        if e["outcome"] == "failure":
            by_ip[e["ip"]].append(e)
    for ip, fails in by_ip.items():
        i = 0
        while i + need <= len(fails):
            if fails[i + need - 1]["time"] - fails[i]["time"] > window:
                i += 1
                continue
            end = i + need  # threshold met; keep absorbing failures until a quiet gap
            while end < len(fails) and fails[end]["time"] - fails[end - 1]["time"] <= window:
                end += 1
            burst = fails[i:end]
            reason = "%d failed logins from %s (rule: %d or more within %d minutes)" % (
                len(burst), ip, need, rule["window_minutes"])
            yield _alert("SV-001", config, "%s|%s" % (ip, burst[0]["id"]), burst,
                         fails[i + need - 1], rule["severity"], reason)
            i = end


def _successes_by_hour(events, wanted):
    """Group matching successful logins per IP, user and clock hour to avoid alert spam."""
    groups = defaultdict(list)
    for e in events:
        if e["outcome"] == "success" and wanted(e):
            groups[(e["ip"], e["user"], e["time"].strftime("%Y%m%d%H"))].append(e)
    return groups.items()


def untrusted_login(events, config):
    for (ip, user, hour), found in _successes_by_hour(events, lambda e: not is_trusted(e["ip"], config)):
        reason = "Successful login for '%s' from %s, which is outside the trusted networks" % (user, ip)
        yield _alert("SV-002", config, "%s|%s|%s" % (ip, user, hour), found, found[0],
                     config["rules"]["SV-002"]["severity"], reason)


def privileged_login(events, config):
    admins = {name.lower() for name in config["privileged_accounts"]}
    rule = config["rules"]["SV-003"]
    for (ip, user, hour), found in _successes_by_hour(events, lambda e: e["user"].lower() in admins):
        trusted = is_trusted(ip, config)
        reason = "Privileged account '%s' logged in from %s network address %s" % (
            user, "a trusted" if trusted else "an UNTRUSTED", ip)
        yield _alert("SV-003", config, "%s|%s|%s" % (ip, user, hour), found, found[0],
                     rule["severity"] if trusted else rule["severity_if_untrusted"], reason)


def success_after_failures(events, config):
    rule = config["rules"]["SV-004"]
    need, window = rule["threshold"], timedelta(minutes=rule["window_minutes"])
    recent = defaultdict(list)  # (ip, user) -> failures since the last success
    for e in events:
        key = (e["ip"], e["user"])
        if e["outcome"] == "failure":
            recent[key].append(e)
            continue
        fails = [f for f in recent.pop(key, []) if e["time"] - f["time"] <= window]
        if len(fails) >= need:
            reason = "%d failed logins for '%s' from %s, then a success within %d minutes" % (
                len(fails), e["user"], e["ip"], rule["window_minutes"])
            yield _alert("SV-004", config, e["id"], fails + [e], e, rule["severity"], reason)


def evaluate(documents, config):
    """Run all rules over raw Elasticsearch event documents."""
    events = sorted(
        ({"id": d["event"]["id"], "time": parse_time(d["@timestamp"]), "ip": d["source"]["ip"],
          "user": d["user"]["name"], "outcome": d["event"]["outcome"]} for d in documents),
        key=lambda e: (e["time"], e["id"]))
    alerts = []
    for rule in (brute_force, untrusted_login, privileged_login, success_after_failures):
        alerts.extend(rule(events, config))
    return alerts


def posture_score(alerts, config):
    """Alert Risk Index (project-defined): 100 minus capped penalties, so HIGHER MEANS LESS RISK."""
    weights = config["posture_score"]["points_per_alert"]
    caps = config["posture_score"]["max_points_per_severity"]
    counts = defaultdict(int)
    for alert in alerts:
        counts[alert["sentinel"]["severity"]] += 1
    return max(0, 100 - sum(min(counts[s] * weights[s], caps[s]) for s in weights))
