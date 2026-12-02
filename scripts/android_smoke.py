"""Exercise an installed debug app and its companion instrumentation APK against the real bench."""
import argparse
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import time
from android_pair import read, write, issue, finish
from secure_lan import Bench, private_dir, require, uid


class Android:
    def __init__(self, serial):
        self.adb = ["adb", "-s", serial]

    def run(self, *args, data=None):
        p = subprocess.run([*self.adb, *args], input=data, capture_output=True, timeout=100)
        require(p.returncode == 0, "adb failed: " + p.stderr.decode(errors="replace")[-600:])
        return p.stdout

    def call(self, op, **fields):
        data = json.dumps({"op": op, **fields}).encode("utf-8")
        self.run("shell", "-T", "run-as org.spora.sec sh -c 'cat > cache/bench-command.json'", data=data)
        try:
            status = self.run("shell", "am", "instrument", "-w",
                              "org.spora.sec.test/org.spora.sec.BenchRunner").decode()
            require("INSTRUMENTATION_CODE: -1" in status, "Android command: " + status[-500:])
            return json.loads(self.run("exec-out", "run-as", "org.spora.sec", "cat", "cache/bench-result.json"))
        finally:
            self.run("shell", "run-as", "org.spora.sec", "rm", "-f",
                     "cache/bench-result.json", "cache/bench-command.json")

    def rejects(self, op, reason, **fields):
        try:
            self.call(op, **fields)
        except RuntimeError as err:
            require(reason in str(err), "unexpected reason: " + str(err))
            return
        raise RuntimeError("invalid input accepted")


def one(rows, mid):
    matches = [r for r in rows if r["id"] == mid]
    require(len(matches) == 1, "expected exactly one timeline row")
    return matches[0]


def check(phone, bench, root):
    identity = phone.call("identity")
    if not root.exists():
        private_dir(root)
        write(root / "identity.json", identity)
    require(read(root / "identity.json")["fingerprint"] == identity["fingerprint"], "different phone")
    pairing = root / "pairing"
    if not (pairing / "pair.json").exists():
        require(not identity["paired"], "use the matching private test directory for this phone")
        issue(bench, root / "identity.json", pairing)
    meta = read(pairing / "pair.json")
    bob = bench.cli("Pi", "identity")
    require(bob["fingerprint"] == meta["bob_fingerprint"], "Bob identity changed")
    fp = bob["fingerprint"]
    if not identity["paired"]:
        config = read(pairing / "setup.json")
        phone.rejects("pair", "fingerprint mismatch", setup=config, expected="0" * 64)
        wrong = copy.deepcopy(config)
        wrong["invitation"]["body"]["recipient_fingerprint"] = "0" * 64
        phone.rejects("pair", "another device", setup=wrong, expected=fp)
        phone.call("pair", setup=config, expected=fp)
    reply = root / "reply.json"
    if not reply.exists():
        write(reply, phone.call("reply"))
    finish(bench, reply, pairing)
    require(phone.call("identity")["paired"], "missing contact after reopening")
    peer = identity["device"]["id"]
    request = uid()
    greeting = "Привет, Боб! Проверяю Spora с Android."
    answer = "Привет! Raspberry Pi получил сообщение."
    mid = phone.call("send", request=request, text=greeting)["id"]
    phone.run("shell", "am", "force-stop", "org.spora.sec")
    require(phone.call("send", request=request, text=greeting)["id"] == mid, "send replay changed ID")
    queued = one(phone.call("timeline")["messages"], mid)
    require(queued["stage"] == "queued", "message was not durably queued")
    limit = time.monotonic() + 120
    stored = None
    while time.monotonic() < limit:
        stored = one(phone.call("sync")["messages"], mid)
        if stored["stored"] == stored["routes"] == 2:
            break
        time.sleep(1)
    require(stored["stored"] == stored["routes"] == 2, "did not store on both relays")
    received = None
    while time.monotonic() < limit:
        bench.cli("Pi", "tick")
        rows = bench.cli("Pi", "timeline", "--peer", peer)
        if any(r["id"] == mid for r in rows):
            received = one(rows, mid)
            break
    require(received and received["text"] == greeting and not received["outgoing"], "Bob did not receive")
    bid = bench.cli("Pi", "send", "--request", uid(), "--peers", peer, "--text", answer)
    limit = time.monotonic() + 120
    while time.monotonic() < limit:
        bench.cli("Pi", "tick")
        android = phone.call("sync")["messages"]
        pi = bench.cli("Pi", "timeline", "--peer", peer)
        if (any(r["id"] == bid for r in android) and one(android, mid)["stage"] == "device_processed"
                and one(pi, bid)["stage"] == "device_processed"):
            break
        time.sleep(1)
    phone.run("shell", "am", "force-stop", "org.spora.sec")
    android = phone.call("timeline")["messages"]
    a, b = one(android, mid), one(pi, bid)
    require(one(android, bid)["text"] == answer and one(pi, mid)["text"] == greeting, "reply lost")
    require(all(r["stage"] == "device_processed" and r["stored"] == r["routes"] == 2
                for r in (a, b)), "receipt or relay copy missing")
    require(phone.call("identity")["fingerprint"] == identity["fingerprint"], "device identity changed")
    report = {"completed_utc": datetime.now(timezone.utc).isoformat(),
              "model": phone.run("shell","getprop","ro.product.model").decode().strip(),
              "android": phone.run("shell","getprop","ro.build.version.release").decode().strip(),
              "android_sent": mid, "pi_sent": bid, "relay_copies_each": 2,
              "recipient_rows_each": 1, "stage_each": "device_processed",
              "android_before_first_sync": queued["stage"], "after_first_store": stored["stage"],
              "identity_and_chat_after_force_stop": True, "send_request_replayed": True}
    file = root / ("result-" + request + ".json")
    write(file, report)
    print("Round trip passed:", file)
    phone.run("shell", "am", "start", "-n", "org.spora.sec/.ChatActivity")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--bench", type=Path, required=True)
    parser.add_argument("--session", type=Path, required=True)
    parser.add_argument("--dir", type=Path, required=True)
    args = parser.parse_args()
    bench = Bench(read(args.bench), args.session)
    bench.info = read(bench.info_file)
    check(Android(args.serial), bench, args.dir)


if __name__ == "__main__":
    main()
