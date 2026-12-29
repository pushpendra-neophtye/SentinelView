"""Attack simulation: appends realistic sshd lines to data/auth.log. Nothing is attacked."""
import random
from datetime import timedelta

from common import ROOT, now

LOG_FILE = ROOT / "data" / "auth.log"
USERS = ["pushpendra", "alice", "bob", "carol"]
TRUSTED_IP = "192.168.1.%d"
ATTACKER_IP = "203.0.113.%d"  # reserved documentation ranges, never real hosts
REMOTE_IP = "198.51.100.%d"


def line(moment, ok, user, ip, invalid=False, method="password"):
    result = "%s %s for" % ("Accepted" if ok else "Failed", method)
    if invalid:
        result += " invalid user"
    suffix = ": RSA SHA256:SimulatedKeyFingerprint" if method == "publickey" else ""
    return "%s lab-server sshd[%d]: %s %s from %s port %d ssh2%s" % (
        moment.isoformat(timespec="microseconds"), random.randint(1000, 32000),
        result, user, ip, random.randint(20000, 60000), suffix)


def append(lines):
    LOG_FILE.parent.mkdir(exist_ok=True)
    with LOG_FILE.open("a") as handle:
        handle.write("".join(text + "\n" for text in lines))
    return len(lines)


def ago(**delta):
    return now() - timedelta(**delta)


def burst(start, user, ip, fails, success=False, invalid=False, method="password"):
    out = [line(start + timedelta(seconds=15 * i), False, user, ip, invalid, method) for i in range(fails)]
    if success:
        out.append(line(start + timedelta(seconds=15 * fails), True, user, ip))
    return out


def normal():
    return [line(ago(minutes=random.randint(1, 350)), True, random.choice(USERS), TRUSTED_IP % random.randint(10, 60))
            for _ in range(25)]


def failed():
    return [line(ago(minutes=m), False, random.choice(USERS), TRUSTED_IP % random.randint(10, 60))
            for m in random.sample(range(20, 350), 6)]


def bruteforce():
    return burst(ago(minutes=40), "oracle", ATTACKER_IP % 45, 12, invalid=True)


def unusual():
    return [line(ago(minutes=30), True, "alice", REMOTE_IP % 23)]


def privileged():
    return [line(ago(minutes=20), True, "admin", TRUSTED_IP % 5)]


def compromise():
    """The headline story: password guessing on root that eventually succeeds."""
    return burst(ago(minutes=10), "root", ATTACKER_IP % 77, 6, success=True)


def demo():
    out = []
    for scenario in (normal, failed, bruteforce, unusual, privileged, compromise):
        out += scenario()
    return sorted(out)


SCENARIOS = {f.__name__: f for f in (normal, failed, bruteforce, unusual, privileged, compromise, demo)}


def run(name):
    count = append(SCENARIOS[name]())
    print("Added %d '%s' events to %s. They appear in Kibana in about 15 seconds." % (count, name, LOG_FILE))
