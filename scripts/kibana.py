"""Import the dashboard into Kibana and switch on dark mode."""
from common import KIBANA_URL, ROOT, request

HEADERS = {"kbn-xsrf": "sentinelview", "x-elastic-internal-origin": "kibana"}


def import_dashboard():
    boundary = "sentinelview-boundary"
    body = (("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sv.ndjson\"\r\n"
             "Content-Type: application/ndjson\r\n\r\n" % boundary).encode()
            + (ROOT / "dashboards" / "sentinelview.ndjson").read_bytes()
            + ("\r\n--%s--\r\n" % boundary).encode())
    headers = dict(HEADERS, **{"Content-Type": "multipart/form-data; boundary=" + boundary})
    result = request("POST", KIBANA_URL + "/api/saved_objects/_import?overwrite=true", body, headers)
    if not result.get("success"):
        raise RuntimeError("Dashboard import failed: %s" % result.get("errors"))
    print("Dashboard imported (%d objects)." % result["successCount"])


def dark_mode():
    try:
        request("POST", KIBANA_URL + "/api/kibana/settings", {"changes": {"theme:darkMode": "enabled"}}, HEADERS)
    except RuntimeError as err:
        print("Could not set dark mode automatically (%s).\n"
              "Set it in Kibana: user menu > Appearance > Dark." % str(err)[:120])
