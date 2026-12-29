#!/usr/bin/env python3
"""SentinelView control command:  python3 sentinel.py <command>"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))

import kibana  # noqa: E402
import report  # noqa: E402
import services  # noqa: E402
import simulate  # noqa: E402
import verify  # noqa: E402

HELP = """Commands:
  setup              download Elasticsearch, Logstash and Kibana (once)
  start              start everything and load the dashboard
  simulate NAME      add events: %s
  verify             run end-to-end tests and save the results
  report             export the incident report (CSV and HTML)
  status             show what is running and its memory use
  logs               show the last log lines of each service
  stop               stop everything, keep data
  reset              stop and DELETE all collected data and logs""" % ", ".join(simulate.SCENARIOS)


def main(argv):
    command = argv[0] if argv else ""
    if command == "setup":
        services.setup()
    elif command == "start":
        services.start()
        kibana.import_dashboard()
        kibana.dark_mode()
        print("Open http://localhost:5601/app/dashboards#/view/sv-dashboard")
    elif command == "simulate" and len(argv) == 2 and argv[1] in simulate.SCENARIOS:
        simulate.run(argv[1])
    elif command == "verify":
        return 0 if verify.run() else 1
    elif command == "report":
        report.run()
    elif command == "status":
        services.status()
    elif command == "logs":
        services.logs()
    elif command == "stop":
        services.stop()
    elif command == "reset":
        if input("Delete all SentinelView data? Type yes: ").strip() != "yes":
            return 1
        services.erase()
    else:
        print(HELP)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        sys.exit("Error: %s\nCheck with: python3 sentinel.py status   and   python3 sentinel.py logs" % error)
