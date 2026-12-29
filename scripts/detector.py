"""Background service: read events, apply rules, save alerts and the Alert Risk Index."""
import json
import time
from datetime import timedelta

import rules
from common import HTTPFailure, es, iso, load_rules, now, parse_time, search_all

KEYWORD, DATE, IP = {"type": "keyword"}, {"type": "date"}, {"type": "ip"}


def obj(**fields):
    return {"properties": fields}


INDICES = {
    "sentinel-events": {
        "@timestamp": DATE, "message": {"type": "text"},
        "event": obj(id=KEYWORD, category=KEYWORD, action=KEYWORD, outcome=KEYWORD),
        "user": obj(name=KEYWORD), "host": obj(name=KEYWORD),
        "source": obj(ip=IP, port={"type": "integer"}),
        "sentinel": obj(suspicious={"type": "boolean"}),
    },
    "sentinel-alerts": {
        "@timestamp": DATE, "alert": obj(id=KEYWORD, detected_at=DATE),
        "rule": obj(id=KEYWORD, name=KEYWORD), "source": obj(ip=IP), "user": obj(name=KEYWORD),
        "sentinel": obj(severity=KEYWORD, reason=KEYWORD, event_count={"type": "integer"},
                        first_seen=DATE, last_seen=DATE, event_ids={"type": "keyword", "index": False}),
    },
    "sentinel-posture": {"@timestamp": DATE, "score": {"type": "integer"}},
}


def create_indices():
    for name, properties in INDICES.items():
        try:
            es("PUT", "/" + name, {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
                                   "mappings": {"properties": properties}})
        except HTTPFailure as err:
            if not already_exists(err):
                raise


def already_exists(err):
    try:
        return err.status == 400 and json.loads(err.body)["error"]["type"] == "resource_already_exists_exception"
    except (ValueError, KeyError, TypeError):
        return False


def bulk(lines):
    if lines:
        payload = "".join(json.dumps(line) + "\n" for line in lines).encode()
        result = es("POST", "/_bulk?refresh=true", payload, headers={"Content-Type": "application/x-ndjson"})
        if result.get("errors"):
            # The request succeeds even when single items fail; the others stay written.
            failed = [r for item in result.get("items", []) for r in item.values() if r.get("error")]
            for r in failed[:10]:
                print("bulk item failed: %s/%s: %s" % (r.get("_index"), r.get("_id"), json.dumps(r["error"])[:300]))
            return len(failed) or 1
    return 0


def run_once(config):
    since = now() - timedelta(hours=config["lookback_hours"])
    in_window = {"range": {"@timestamp": {"gte": iso(since)}}}
    found = rules.evaluate(search_all("sentinel-events", in_window), config)

    # Ignore alerts touching the oldest edge of the window: their first events may have aged out.
    edge = since + timedelta(minutes=15)
    found = [a for a in found if parse_time(a["sentinel"]["first_seen"]) >= edge]

    lines, suspicious = [], set()
    for alert in found:
        first_time = dict(alert, alert=dict(alert["alert"], detected_at=iso(now())))
        lines += [{"update": {"_index": "sentinel-alerts", "_id": alert["alert"]["id"]}},
                  {"doc": alert, "upsert": first_time}]  # detected_at is set only once
        suspicious.update(alert["sentinel"]["event_ids"])
    for event_id in sorted(suspicious):  # tag evidence events for the attack timeline
        lines += [{"update": {"_index": "sentinel-events", "_id": event_id}},
                  {"doc": {"sentinel": {"suspicious": True}}}]
    failures = bulk(lines)

    recent = search_all("sentinel-alerts", in_window)
    es("PUT", "/sentinel-posture/_doc/current?refresh=true",
       {"@timestamp": iso(now()), "score": rules.posture_score(recent, config)})
    if failures:  # raised last so the index still updates; the next cycle retries the writes
        raise RuntimeError("%d bulk operation(s) failed; detection cycle incomplete" % failures)
    return found


def main():
    config = load_rules()
    create_indices()
    print("detector ready")
    while True:
        try:
            run_once(config)
        except Exception as err:  # keep running if Elasticsearch is briefly unavailable
            print("detector cycle failed:", err)
        time.sleep(config["poll_seconds"])


if __name__ == "__main__":
    main()
