"""Shared helpers. Standard library only, Python 3.9+."""
import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ES_URL = os.environ.get("ES_URL", "http://127.0.0.1:9200")
KIBANA_URL = os.environ.get("KIBANA_URL", "http://127.0.0.1:5601")
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never proxy local calls


class HTTPFailure(RuntimeError):
    def __init__(self, message, status, body):
        super().__init__(message)
        self.status, self.body = status, body


def load_rules():
    return json.loads((ROOT / "detection-rules" / "rules.json").read_text())


def request(method, url, body=None, headers=None, ok=()):
    """HTTP call returning parsed JSON. Status codes listed in `ok` are not errors."""
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers or {})
    data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with _opener.open(req, timeout=30) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as err:
        if err.code in ok:
            return {}
        text = err.read().decode(errors="replace")
        raise HTTPFailure("%s %s -> HTTP %s: %s" % (method, url, err.code, text[:500]), err.code, text)
    return json.loads(raw) if raw else {}


def es(method, path, body=None, **kw):
    return request(method, ES_URL + path, body, **kw)


def search_all(index, query):
    """Every matching document, oldest first (pages past Elasticsearch's 10,000 limit)."""
    key = "event.id" if index == "sentinel-events" else "alert.id"
    body = {"size": 1000, "query": query, "sort": [{"@timestamp": "asc"}, {key: "asc"}]}
    out = []
    while True:
        hits = es("POST", "/%s/_search" % index, body)["hits"]["hits"]
        out.extend(h["_source"] for h in hits)
        if len(hits) < body["size"]:
            return out
        body["search_after"] = hits[-1]["sort"]


def parse_time(text):
    text = text.replace("Z", "+00:00")
    # Python 3.9 only accepts exactly 6 fraction digits
    text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), text)
    return datetime.fromisoformat(text)


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def now():
    return datetime.now(timezone.utc)
