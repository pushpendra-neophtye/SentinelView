"""A tiny in-memory stand-in for the few Elasticsearch calls the project makes.
It tests OUR code, not Elasticsearch: `python3 sentinel.py verify` tests the real stack."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

STORE = {}


def get(doc, path):
    for part in path.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def merge(old, new):
    for key, value in new.items():
        if isinstance(value, dict) and isinstance(old.get(key), dict):
            merge(old[key], value)
        else:
            old[key] = value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, code=200):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        _, index, _, doc_id = self.path.split("/")
        doc = STORE.get(index, {}).get(doc_id)
        self.reply({"_source": doc} if doc else {}, 200 if doc else 404)

    def do_PUT(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        body = json.loads(self.body())
        if len(parts) == 1:
            STORE.setdefault(parts[0], {})
        else:
            STORE.setdefault(parts[0], {})[parts[2]] = body
        self.reply({})

    def do_POST(self):
        path = urlparse(self.path).path
        raw = self.body()
        if path == "/_bulk":
            lines = [json.loads(x) for x in raw.decode().splitlines()]
            errors = False
            for action, change in zip(lines[::2], lines[1::2]):
                meta = action["update"]
                docs = STORE.setdefault(meta["_index"], {})
                if meta["_id"] in docs:
                    merge(docs[meta["_id"]], change["doc"])
                elif "upsert" in change:
                    docs[meta["_id"]] = change["upsert"]
                else:
                    errors = True
            return self.reply({"errors": errors})
        query = json.loads(raw)
        docs = list(STORE.get(path.split("/")[1], {}).values())
        clause = query["query"]
        if "range" in clause:
            docs = [d for d in docs if d["@timestamp"] >= clause["range"]["@timestamp"]["gte"]]
        if "term" in clause:
            (field, value), = clause["term"].items()
            docs = [d for d in docs if get(d, field) == value]
        fields = [next(iter(s)) for s in query["sort"]]
        key = lambda d: [get(d, f) for f in fields]
        docs.sort(key=key)
        if "search_after" in query:
            docs = [d for d in docs if key(d) > query["search_after"]]
        self.reply({"hits": {"hits": [{"_source": d, "sort": key(d)} for d in docs[:query["size"]]]}})


def start():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d" % server.server_address[1]
