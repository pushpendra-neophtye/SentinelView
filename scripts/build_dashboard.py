"""Writes dashboards/sentinelview.ndjson (Kibana saved objects). Re-run after editing."""
import json

from common import ROOT

EVENTS, ALERTS, POSTURE = "sv-events", "sv-alerts", "sv-posture"
INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"


def data_view(uid, title):
    return {"type": "index-pattern", "id": uid, "references": [],
            "attributes": {"title": title, "name": title, "timeFieldName": "@timestamp"}}


def source(query=""):
    return {"searchSourceJSON": json.dumps({"query": {"language": "kuery", "query": query},
                                           "filter": [], "indexRefName": INDEX_REF})}


def vis(uid, title, kind, aggs, view, query="", params=None, colors=None):
    state = {"title": title, "type": kind, "aggs": aggs, "params": params or {}}
    return {"type": "visualization", "id": uid,
            "references": [{"name": INDEX_REF, "type": "index-pattern", "id": view}],
            "attributes": {"title": title, "description": "", "version": 1,
                           "visState": json.dumps(state),
                           "uiStateJSON": json.dumps({"vis": {"colors": colors}} if colors else {}),
                           "kibanaSavedObjectMeta": source(query)}}


def count(label):
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": label}}


def terms(field, size, schema="segment", agg="2", label=" "):
    return {"id": agg, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "size": size, "order": "desc", "orderBy": "1", "customLabel": label}}


def metric_params(size=42):
    return {"type": "metric", "addTooltip": True, "addLegend": False, "metric": {
        "colorSchema": "Green to Red", "metricColorMode": "None", "useRanges": False,
        "colorsRange": [{"from": 0, "to": 1000000}], "labels": {"show": True},
        "style": {"fontSize": size, "bgColor": False, "labelColor": False, "subText": ""}}}


def bar_params(horizontal=False, stacked=True):
    category, value = ("left", "bottom") if horizontal else ("bottom", "left")
    return {
        "type": "histogram", "addTooltip": True, "addLegend": True, "legendPosition": "top",
        "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": category, "show": True,
                          "scale": {"type": "linear"}, "labels": {"show": True, "truncate": 200, "rotate": 0, "filter": False}, "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": value,
                       "show": True, "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0}, "title": {"text": "Count"}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked" if stacked else "normal",
                          "data": {"id": "1", "label": "Count"}, "valueAxis": "ValueAxis-1"}]}


def search(uid, title, view, columns, order, query=""):
    return {"type": "search", "id": uid,
            "references": [{"name": INDEX_REF, "type": "index-pattern", "id": view}],
            "attributes": {"title": title, "description": "", "columns": columns,
                           "sort": [["@timestamp", order]], "kibanaSavedObjectMeta": source(query)}}


def build():
    over_time = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
                 "params": {"field": "@timestamp", "interval": "auto", "min_doc_count": 1,
                            "useNormalizedEsInterval": True, "extended_bounds": {}}}
    score = {"id": "1", "enabled": True, "type": "max", "schema": "metric",
             "params": {"field": "score", "customLabel": "100 = no alerts, lower = more risk"}}
    objects = [data_view(EVENTS, "sentinel-events"), data_view(ALERTS, "sentinel-alerts"),
               data_view(POSTURE, "sentinel-posture")]
    # (object, x, y, width, height) on Kibana's 48-column grid
    layout = [
        (vis("sv-total", "Total events", "metric", [count("Total events")], EVENTS, params=metric_params()), 0, 0, 10, 7),
        (vis("sv-ok", "Successful logins", "metric", [count("Successful logins")], EVENTS,
             "event.outcome: success", metric_params()), 10, 0, 10, 7),
        (vis("sv-fail", "Failed logins", "metric", [count("Failed logins")], EVENTS,
             "event.outcome: failure", metric_params()), 20, 0, 10, 7),
        (vis("sv-active", "Active alerts", "metric", [count("Active alerts")], ALERTS, params=metric_params()), 30, 0, 9, 7),
        (vis("sv-score", "Alert Risk Index (Project-defined)", "metric", [score], POSTURE, params=metric_params()), 39, 0, 9, 7),
        (vis("sv-time", "Login activity over time", "histogram",
             [count("Logins"), over_time, terms("event.outcome", 2, "group", "3")], EVENTS,
             params=bar_params(), colors={"success": "#54B399", "failure": "#E7664C"}), 0, 7, 32, 14),
        (vis("sv-severity", "Alert severity", "pie", [count("Alerts"), terms("sentinel.severity", 4)], ALERTS,
             params={"type": "pie", "isDonut": True, "addTooltip": True, "addLegend": True,
                     "legendPosition": "right", "labels": {"show": False}},
             colors={"Critical": "#BD271E", "High": "#E7664C", "Medium": "#D6BF57", "Low": "#6092C0"}), 32, 7, 16, 14),
        (vis("sv-ips", "Top suspicious IP addresses (by alerts)", "horizontal_bar",
             [count("Alerts"), terms("source.ip", 8)], ALERTS, params=bar_params(True, False)), 0, 21, 24, 12),
        (vis("sv-users", "Most targeted usernames (failed logins)", "horizontal_bar",
             [count("Failed logins"), terms("user.name", 8)], EVENTS, "event.outcome: failure",
             bar_params(True, False)), 24, 21, 24, 12),
        (search("sv-alert-table", "Alerts: what, who and why", ALERTS,
                ["sentinel.severity", "rule.name", "source.ip", "user.name", "sentinel.event_count",
                 "sentinel.reason", "alert.detected_at"], "desc"), 0, 33, 48, 15),
        (search("sv-timeline", "Attack timeline (oldest first)", EVENTS,
                ["event.outcome", "user.name", "source.ip", "host.name"], "asc",
                "sentinel.suspicious: true"), 0, 48, 24, 16),
        (search("sv-recent", "Recent security events", EVENTS,
                ["event.outcome", "user.name", "source.ip", "host.name"], "desc"), 24, 48, 24, 16),
    ]
    panels, refs = [], []
    for number, (item, x, y, w, h) in enumerate(layout):
        key = str(number)
        objects.append(item)
        panels.append({"type": item["type"], "panelIndex": key, "panelRefName": "panel_" + key,
                       "embeddableConfig": {}, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": key}})
        refs.append({"name": "%s:panel_%s" % (key, key), "type": item["type"], "id": item["id"]})
    objects.append({"type": "dashboard", "id": "sv-dashboard", "references": refs, "attributes": {
        "title": "SentinelView - Security Overview", "description": "SSH authentication monitoring",
        "panelsJSON": json.dumps(panels), "version": 1,
        "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
        "refreshInterval": {"pause": False, "value": 10000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"language": "kuery", "query": ""}, "filter": []})}}})
    return objects


if __name__ == "__main__":
    path = ROOT / "dashboards" / "sentinelview.ndjson"
    path.write_text("".join(json.dumps(o) + "\n" for o in build()))
    print("wrote", path)
