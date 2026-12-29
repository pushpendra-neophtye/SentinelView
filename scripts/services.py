"""Install and run Elasticsearch, Logstash, Kibana and the detector directly on macOS or Linux."""
import hashlib
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import time

import detector
from common import ES_URL, KIBANA_URL, ROOT, request

VERSION = os.environ.get("ELASTIC_VERSION", "8.19.26")
DOWNLOADS = os.environ.get("SV_DOWNLOAD_BASE", "https://artifacts.elastic.co/downloads")
PRODUCTS = ("elasticsearch", "kibana", "logstash")
STACK, RUN, LOGS = ROOT / "stack", ROOT / "stack" / "run", ROOT / "stack" / "logs"
LOGSTASH_API = "http://127.0.0.1:9600"
PORTS = {"elasticsearch": 9200, "logstash": 9600, "kibana": 5601}
START_ORDER = ("elasticsearch", "detector", "logstash", "kibana")


def platform_name():
    system = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
    machine = {"arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64"}.get(platform.machine())
    if not system or not machine:
        raise RuntimeError("Only macOS and Linux are supported.")
    return "%s-%s" % (system, machine)


def installed(product):
    return (STACK / product / "bin" / product).exists() and (STACK / product / ".version").exists()


def download(url, target):
    subprocess.run(["curl", "--fail", "--location", "--retry", "3", "--continue-at", "-",
                    "--progress-bar", "--output", str(target), url], check=True)


def sha512(path):
    digest = hashlib.sha512()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def setup():
    """Download, checksum and unpack the three Elastic products into ./stack (once)."""
    check_path()
    cache = STACK / "downloads"
    cache.mkdir(parents=True, exist_ok=True)
    for product in PRODUCTS:
        if installed(product):
            print("%s is already installed." % product)
            continue
        name = "%s-%s-%s.tar.gz" % (product, VERSION, platform_name())
        url = "%s/%s/%s" % (DOWNLOADS, product, name)
        archive, checksum = cache / name, cache / (name + ".sha512")
        print("Downloading %s ..." % name)
        checksum.unlink() if checksum.exists() else None
        download(url + ".sha512", checksum)
        expected = checksum.read_text().split()[0]
        if not (archive.exists() and sha512(archive) == expected):
            download(url, archive)
        if sha512(archive) != expected:
            archive.unlink()
            raise RuntimeError("Checksum mismatch for %s. Run setup again." % name)
        print("Unpacking %s ..." % product)
        unpack = cache / ("unpack-" + product)
        shutil.rmtree(unpack, ignore_errors=True)
        unpack.mkdir()
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(unpack)], check=True)
        folders = [p for p in unpack.iterdir() if p.is_dir()]
        if len(folders) != 1:
            raise RuntimeError("Unexpected archive layout in %s" % name)
        shutil.rmtree(STACK / product, ignore_errors=True)
        folders[0].rename(STACK / product)
        (STACK / product / ".version").write_text(VERSION)
        unpack.rmdir()
        archive.unlink()
        checksum.unlink()
    print("Setup complete. Next: python3 sentinel.py start")


def command_for(name):
    """Command line and extra environment for one service. All listen on 127.0.0.1 only."""
    binary = str(STACK / name / "bin" / name)
    data = STACK / "data"
    if name == "detector":
        return [sys.executable, "-u", str(ROOT / "scripts" / "detector.py")], {}
    if name == "elasticsearch":
        settings = {
            "discovery.type": "single-node", "network.host": "127.0.0.1", "http.port": "9200",
            "xpack.security.enabled": "false", "xpack.ml.enabled": "false",
            "cluster.routing.allocation.disk.threshold_enabled": "false",
            "path.data": data / "elasticsearch", "path.logs": LOGS / "elasticsearch-internal",
        }
        return ([binary] + ["-E%s=%s" % item for item in settings.items()],
                {"ES_JAVA_OPTS": "-Xms768m -Xmx768m"})
    if name == "logstash":
        return ([binary, "-f", str(ROOT / "config" / "logstash.conf"),
                 "--path.data", str(data / "logstash"), "--path.logs", str(LOGS / "logstash-internal"),
                 "--api.http.host", "127.0.0.1", "--pipeline.workers", "1",
                 "--pipeline.ecs_compatibility", "disabled"],
                {"LS_JAVA_OPTS": "-Xms384m -Xmx384m",
                 "SV_LOG_FILE": str(ROOT / "data" / "auth.log"),
                 "SV_SINCEDB": str(data / "logstash" / "sincedb_auth")})
    return ([binary, "-c", str(ROOT / "config" / "kibana.yml")],
            {"NODE_OPTIONS": "--max-old-space-size=900"})


def process_started(pid):
    """When this process began; empty if it is not running (guards against reused PIDs)."""
    out = subprocess.run(["ps", "-o", "stat=,lstart=", "-p", str(pid)], capture_output=True, text=True).stdout.split(None, 1)
    return "" if len(out) < 2 or out[0].startswith("Z") else out[1].strip()


def running_pid(name):
    try:
        saved = json.loads((RUN / (name + ".json")).read_text())
    except (OSError, ValueError):
        return None
    return saved["pid"] if process_started(saved["pid"]) == saved["started"] else None


def port_busy(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def launch(name):
    if running_pid(name):
        print("%s is already running." % name)
        return
    if name in PORTS and port_busy(PORTS[name]):
        raise RuntimeError("Port %d is in use by another program; %s cannot start." % (PORTS[name], name))
    command, extra = command_for(name)
    env = {k: v for k, v in os.environ.items()  # use the Java bundled with each product
           if k not in ("JAVA_HOME", "ES_JAVA_HOME", "LS_JAVA_HOME")}
    env.update(extra)
    RUN.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    print("Starting %s ..." % name)
    with (LOGS / (name + ".log")).open("ab") as log:
        process = subprocess.Popen(command, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                   start_new_session=True)
    (RUN / (name + ".json")).write_text(json.dumps(
        {"pid": process.pid, "started": process_started(process.pid)}))


def tail(name, lines=15):
    path = LOGS / (name + ".log")
    return "\n".join(path.read_text(errors="replace").splitlines()[-lines:]) if path.exists() else ""


def main_pipeline_loaded(info):
    """Node info lists a pipeline as pipelines.<id>; a running one has at least one worker."""
    pipelines = info.get("pipelines") if isinstance(info, dict) else None
    main = pipelines.get("main") if isinstance(pipelines, dict) else None
    workers = main.get("workers") if isinstance(main, dict) else None
    return isinstance(workers, int) and workers > 0


def check_path():
    if " " in str(ROOT):
        raise RuntimeError("The folder path contains a space, which breaks Logstash's start script:\n  %s\n"
                           "Move the project, for example to ~/SentinelView." % ROOT)


def healthy(name):
    try:
        if name == "elasticsearch":
            return request("GET", ES_URL + "/_cluster/health")["status"] in ("yellow", "green")
        if name == "logstash":
            return main_pipeline_loaded(request("GET", LOGSTASH_API + "/_node/pipelines/main"))
        if name == "kibana":
            return request("GET", KIBANA_URL + "/api/status")["status"]["overall"]["level"] == "available"
    except (RuntimeError, OSError, KeyError, ValueError):
        return False
    return True


def wait_for(name, seconds=600):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if not running_pid(name):
            raise RuntimeError("%s stopped during start-up. Last log lines:\n%s" % (name, tail(name)))
        if healthy(name):
            return
        time.sleep(2)
    raise RuntimeError("%s was not ready after %d seconds. Run: python3 sentinel.py logs" % (name, seconds))


def start():
    check_path()
    missing = [p for p in PRODUCTS if not installed(p)]
    if missing:
        raise RuntimeError("Not installed: %s. Run: python3 sentinel.py setup" % ", ".join(missing))
    (ROOT / "data" / "auth.log").touch()
    launch("elasticsearch")
    wait_for("elasticsearch")
    detector.create_indices()  # mappings must exist before the first event arrives
    for name in START_ORDER[1:]:
        launch(name)
    wait_for("logstash")
    wait_for("kibana")


def stop():
    for name in reversed(START_ORDER):
        pid = running_pid(name)
        if pid:
            print("Stopping %s ..." % name)
            os.killpg(pid, signal.SIGTERM)
            deadline = time.time() + 60
            while running_pid(name) and time.time() < deadline:
                time.sleep(1)
            if running_pid(name):
                os.killpg(pid, signal.SIGKILL)
        state = RUN / (name + ".json")
        if state.exists():
            state.unlink()


def status():
    for name in START_ORDER:
        pid = running_pid(name)
        if not pid:
            print("%-14s stopped" % name)
            continue
        table = subprocess.run(["ps", "-A", "-o", "pgid=,rss="], capture_output=True, text=True).stdout
        kilobytes = sum(int(r.split()[1]) for r in table.splitlines() if int(r.split()[0]) == pid)
        print("%-14s %-9s %d MB" % (name, "ready" if healthy(name) else "starting", kilobytes // 1024))


def logs():
    for name in START_ORDER:
        print("\n===== %s =====\n%s" % (name, tail(name, 30)))


def erase():
    """Delete collected data and logs; the downloaded software stays."""
    stop()
    shutil.rmtree(STACK / "data", ignore_errors=True)
    shutil.rmtree(LOGS, ignore_errors=True)
    (ROOT / "data" / "auth.log").write_text("")
