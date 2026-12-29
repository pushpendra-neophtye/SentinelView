"""Tests setup/start/status/stop with small stand-in programs instead of the real Elastic products."""
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STUB = """#!%s
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self):
        data = json.dumps({"status": "green", "pipelines": {"main": {"workers": 1}}} if PORT != 5601 else
                          {"status": {"overall": {"level": "available"}}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    do_GET = do_PUT = do_POST = reply
PORT = %d
HTTPServer(("127.0.0.1", PORT), H).serve_forever()
"""


class ServiceTests(unittest.TestCase):
    def test_setup_start_status_stop(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import services
        if any(services.port_busy(p) for p in services.PORTS.values()):
            self.skipTest("SentinelView ports are in use; stop it before running this test")
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            project = temp / "project"
            shutil.copytree(ROOT, project, ignore=shutil.ignore_patterns("stack", "__pycache__"))
            for product, port in services.PORTS.items():
                folder = temp / "build" / (product + "-test") / "bin"
                folder.mkdir(parents=True)
                (folder / product).write_text(STUB % (sys.executable, port))
                (folder / product).chmod(0o755)
                out = temp / "downloads" / product
                out.mkdir(parents=True)
                name = "%s-%s-%s.tar.gz" % (product, services.VERSION, services.platform_name())
                with tarfile.open(out / name, "w:gz") as archive:
                    archive.add(folder.parent, arcname=product + "-test")
                (out / (name + ".sha512")).write_text(hashlib.sha512((out / name).read_bytes()).hexdigest())
            env = dict(os.environ, SV_DOWNLOAD_BASE=(temp / "downloads").as_uri(), PYTHONDONTWRITEBYTECODE="1")

            def run(code):
                return subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0,'scripts'); "
                                       "import services; " + code], cwd=project, env=env,
                                      capture_output=True, text=True, timeout=120)
            try:
                for code in ("services.setup()", "services.start()"):
                    result = run(code)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                state = run("services.status()").stdout
                self.assertEqual(state.count("ready"), 4, state)
                self.assertEqual(run("services.stop()").returncode, 0)
                self.assertEqual(run("services.status()").stdout.count("stopped"), 4)
                self.assertFalse(any(services.port_busy(p) for p in services.PORTS.values()))
            finally:
                run("services.stop()")


if __name__ == "__main__":
    unittest.main()
