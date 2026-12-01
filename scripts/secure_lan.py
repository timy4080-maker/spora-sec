"""Physical SEC-01 acceptance. Run from Windows with pinned SSH host keys and a private lab CA."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import ssl
import subprocess
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(argv, *, data=None, timeout=45):
    p = subprocess.run(list(map(str, argv)), input=data, capture_output=True, timeout=timeout)
    if p.returncode:
        # Commands involving credentials pass them via files or stdin only.
        raise RuntimeError(
            f"{Path(str(argv[0])).name} exit {p.returncode}: "
            + p.stderr.decode(errors="replace")[-900:]
        )
    return p.stdout


def uid():
    return uuid.uuid4().hex


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Remote:
    def __init__(self, exe, target):
        self.argv = [
            exe,
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=5",
            *target,
        ]

    def shell(self, source, **kwargs):
        return run([*self.argv, source], **kwargs)

    def call(self, *args, **kwargs):
        return self.shell(shlex.join([str(a) for a in args]), **kwargs)

    def write(self, path, data, mode="600"):
        name = shlex.quote(path)
        self.shell(f"set -Ce; umask 077; cat > {name}; chmod {mode} {name}", data=data, timeout=120)


def private_dir(path):
    path.mkdir(mode=0o700)
    if os.name == "nt":
        sid = (
            run(["whoami", "/user", "/fo", "csv", "/nh"])
            .decode("ascii", errors="replace")
            .strip()
            .split(",")[-1]
            .strip('"')
        )
        require(
            sid.startswith("S-1-") and all(c in "0123456789-" for c in sid[2:]),
            "unknown Windows SID",
        )
        run(["icacls", path, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"])


def tls_probe(endpoint, ca):
    u = urlsplit(endpoint)
    require(u.scheme == "https" and u.hostname and u.port, "expected an HTTPS Relay")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(str(ca))
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((u.hostname, u.port), 4) as tcp:
        with ctx.wrap_socket(tcp, server_hostname=u.hostname) as sock:
            return sock.version()


class Bench:
    def __init__(self, config, directory):
        self.cfg = config
        self.root = directory.resolve()
        self.pi = Remote(config["ssh"], config["pi"])
        self.nodes = [(relay, Remote(config["ssh"], relay["ssh"])) for relay in config["relays"]]
        require(
            len(self.nodes) == 2 and len({r["endpoint"] for r, _ in self.nodes}) == 2,
            "two distinct relays required",
        )
        self.info_file = self.root / "session.json"

    def cli(self, side, *args):
        if side == "Windows":
            out = run(
                [
                    self.cfg["windows_bin"],
                    "--profile",
                    self.root / "alice",
                    "--ca",
                    self.cfg["ca"],
                    *args,
                ]
            )
        else:
            out = self.pi.call(self.info["pi_root"] + "/bob-client", *args)
        return json.loads(out)

    def prepare(self):
        private_dir(self.root)
        # mktemp allocates fresh private directories even when a previous run was interrupted.
        remote = (
            self.pi.shell(
                'umask 077; mkdir -p "$HOME/.local/share/spora-sec-lan" && mktemp -d "$HOME/.local/share/spora-sec-lan/run-XXXXXXXX"'
            )
            .decode()
            .strip()
        )
        self.info = {"pi_root": remote, "conversation": uid(), "devices": {}, "queues": {}}
        self.pi.write(remote + "/spora-sec", Path(self.cfg["pi_bin"]).read_bytes(), "700")
        self.pi.write(remote + "/ca.pem", Path(self.cfg["ca"]).read_bytes())
        binary_hash = self.pi.call("sha256sum", remote + "/spora-sec").decode().split()[0]
        require(binary_hash == sha(self.cfg["pi_bin"]), "Pi binary transfer mismatch")
        self.pi.shell(
            "set -eu; umask 077; head -c 32 /dev/urandom | sudo -n systemd-creds encrypt --name=spora-wrapping-key --with-key=host - "
            + shlex.quote(remote + "/wrapping.cred")
        )
        user = self.pi.call("id", "-un").decode().strip()
        q = shlex.quote
        wrapper = (
            "#!/bin/sh\nexec sudo -n systemd-run --quiet --pipe --wait --collect "
            + "-p "
            + q("User=" + user)
            + " -p "
            + q("LoadCredentialEncrypted=spora-wrapping-key:" + remote + "/wrapping.cred")
            + " "
            + q(remote + "/spora-sec")
            + " --profile "
            + q(remote + "/bob")
            + " --ca "
            + q(remote + "/ca.pem")
            + ' "$@"\n'
        )
        self.pi.write(remote + "/bob-client", wrapper.encode(), "700")
        identities = {s: self.cli(s, "init") for s in ("Windows", "Pi")}
        for side, ident in identities.items():
            self.info["devices"][side] = ident["device"]["id"]
            self.info["queues"][side] = []
            require(
                self.cli(side, "status")["test_key"] is False,
                side + " test key unexpectedly enabled",
            )
        for index, (relay, host) in enumerate(self.nodes):
            tls_probe(relay["endpoint"], self.cfg["ca"])
            # A new capability can provision exactly the two queues for this test.
            cred_dir = host.shell("umask 077; mktemp -d").decode().strip()
            issued = cred_dir + "/issued.json"
            local_token = self.root / f"provision-{index}"
            remote_token = remote + f"/provision-{index}"
            try:
                location = relay["directory"]
                host.call(
                    location + "/spora-relay",
                    "provision-principal",
                    "--data-dir",
                    location + "/store",
                    "--max-queues",
                    "2",
                    "--output",
                    issued,
                )
                token = json.loads(host.call("cat", issued))["provisioning_token"].encode("ascii")
                local_token.write_bytes(token)
                self.pi.write(remote_token, token)
                for side, tokenfile in (("Windows", str(local_token)), ("Pi", remote_token)):
                    queue = self.cli(
                        side,
                        "queue",
                        "--endpoint",
                        relay["endpoint"],
                        "--provisioning-token-file",
                        tokenfile,
                    )
                    self.info["queues"][side].append(queue)
            finally:
                local_token.unlink(missing_ok=True)
                self.pi.call("rm", "-f", "--", remote_token)
                host.call("rm", "-f", "--", issued)
                host.call("rmdir", "--", cred_dir)
        for sender, receiver in (("Windows", "Pi"), ("Pi", "Windows")):
            name = "invite-" + sender + ".json"
            local = self.root / name
            other = remote + "/" + name
            try:
                self.cli(
                    sender,
                    "invite",
                    "--request",
                    uid(),
                    "--for-fingerprint",
                    identities[receiver]["fingerprint"],
                    "--output",
                    str(local) if sender == "Windows" else other,
                )
                if sender == "Windows":
                    self.pi.write(other, local.read_bytes())
                else:
                    local.write_bytes(self.pi.call("cat", other))
                self.cli(
                    receiver,
                    "import",
                    "--invitation",
                    other if receiver == "Pi" else str(local),
                    "--expected-fingerprint",
                    identities[sender]["fingerprint"],
                    "--conversation",
                    self.info["conversation"],
                )
            finally:
                local.unlink(missing_ok=True)
                self.pi.call("rm", "-f", "--", other)
        self.info["base_commit"] = self.cfg["base_commit"]
        self.info["pi_user"] = user
        self.info["binary_sha256"] = {"Pi": binary_hash, "Windows": sha(self.cfg["windows_bin"])}
        self.info_file.write_text(json.dumps(self.info, indent=2), encoding="utf-8")

    def verify_build(self):
        require(
            self.info.get("base_commit") == self.cfg["base_commit"], "session/build commit mismatch"
        )
        installed = (
            self.pi.call("sha256sum", self.info["pi_root"] + "/spora-sec").decode().split()[0]
        )
        require(
            self.info["binary_sha256"]
            == {"Windows": sha(self.cfg["windows_bin"]), "Pi": installed},
            "installed binary differs from session",
        )
        require(
            installed == sha(self.cfg["pi_bin"]),
            "configured Pi binary differs from installed binary",
        )

    def message(self, side, mid):
        return [x for x in self.cli(side, "messages") if x["operation"]["message_id"] == mid]

    def record_counts(self, side):
        # Inspect only the two queues created for this profile. A moving fetch cursor
        # alone cannot prove that the relay removed its copy.
        query = """import sqlite3, sys
from pathlib import Path
db = Path(sys.argv[1]) / 'store' / 'relay.db'
with sqlite3.connect(db.as_uri() + '?mode=ro', uri=True) as conn:
    print(conn.execute('SELECT count(*) FROM records WHERE queue_id=? AND envelope IS NOT NULL', (sys.argv[2],)).fetchone()[0])
"""
        return [
            int(host.call("python3", "-c", query, relay["directory"], queue))
            for (relay, host), queue in zip(self.nodes, self.info["queues"][side], strict=True)
        ]

    def send(self, side, peer):
        req = uid()
        text = "Spora lab " + req
        argv = ["send", "--request", req, "--peers", self.info["devices"][peer], "--text", text]
        mid = self.cli(side, *argv)
        require(self.cli(side, *argv) == mid, "local request replay changed message ID")
        return mid, text, argv

    def apply_receipt(self, sender, receiver, mid):
        require(self.cli(receiver, "receipts") == 1, "expected one receipt prepared")
        require(self.cli(receiver, "dispatch") == 2, "receipt was not sent on both routes")
        require(
            self.cli(sender, "fetch") == 2 and self.cli(sender, "consume") == 2, "receipt copies"
        )
        require(self.cli(sender, "apply") == 1, "receipt must apply once")
        m = self.message(sender, mid)
        require(
            len(m) == 1 and m[0]["processed_by"] == [self.info["devices"][receiver]],
            "receipt device binding",
        )

    def delivery(self, sender, receiver, mode):
        mid, text, _ = self.send(sender, receiver)
        require(self.cli(sender, "dispatch") == 2, "expected two accepted routes")
        require(not self.message(sender, mid)[0]["processed_by"], "premature processing receipt")
        require(not self.message(receiver, mid), "receiver should be offline")
        require(self.cli(receiver, "fetch") == 2, "two local inbox copies expected")
        # Each CLI call opens the durable profile in a new OS process.
        status = self.cli(receiver, "status")
        require(
            status["pending_inbox"] == 2 and status["pending_consumption"] == 2,
            "TX1 lost on reopen",
        )
        before = self.record_counts(receiver)
        require(before == [1, 1], "expected a live copy in each test queue after reopen")
        if mode == "restart-before-consume":
            require(self.cli(receiver, "apply") == 1, "apply after process restart")
            require(self.cli(receiver, "consume") == 2, "release two relay copies")
        else:
            require(
                self.cli(receiver, "consume") == 2 and self.cli(receiver, "fetch") == 0,
                "relay copies still live",
            )
            require(
                self.record_counts(receiver) == [0, 0], "server copies still present before apply"
            )
            require(self.cli(receiver, "apply") == 1, "apply from local storage")
        after = self.record_counts(receiver)
        require(after == [0, 0], "relay bytes retained after consume")
        received = self.message(receiver, mid)
        require(
            len(received) == 1 and received[0]["operation"]["content"] == {"Text": text},
            "exactly one matching text",
        )
        require(not self.message(sender, mid)[0]["processed_by"], "reverse path was not yet run")
        self.apply_receipt(sender, receiver, mid)
        return {
            "from": sender,
            "to": receiver,
            "message_id": mid,
            "relay_copies": 2,
            "received_messages": len(received),
            "processed_before_return": False,
            "processed_after_return": True,
            "mode": mode,
            "copies_after_client_reopen": before,
            "copies_after_consume": after,
        }

    def fault(self, index):
        relay, host = self.nodes[index]
        side, peer = "Windows", "Pi"
        mid, text, argv = self.send(side, peer)

        def routes():
            return self.cli(side, "routes", "--message", mid)

        def binding(jobs):
            return sorted(
                (job["service"], job["delivery_id"], job["expires_at_ms"]) for job in jobs
            )

        before = routes()
        require(
            len(before) == 2 and len({j["service"] for j in before}) == 2,
            "expected two distinct routes",
        )
        helper = Path(__file__).with_name("relay_pause.py").read_bytes()

        def control(*action):
            return (
                host.call(
                    "python3",
                    "-",
                    relay["directory"],
                    urlsplit(relay["endpoint"]).netloc,
                    *action,
                    data=helper,
                )
                .decode()
                .strip()
            )

        token = control("pause")
        try:
            require(
                self.cli(side, "dispatch") == 1, "available relay did not accept exactly one copy"
            )
            during = routes()
            require(sum(j["stored"] for j in during) == 1, "unexpected accepted route count")
            require(self.cli(peer, "fetch") == 1, "recipient could not fetch from available relay")
            require(not self.message(side, mid)[0]["processed_by"], "premature processed status")
        finally:
            control("resume", token)
            tls_probe(relay["endpoint"], self.cfg["ca"])
        require(self.cli(side, *argv) == mid, "resending original request changed message ID")
        for stage, node in (("dispatch", side), ("fetch", peer)):
            deadline = time.monotonic() + 30
            while self.cli(node, stage) != 1:
                require(time.monotonic() < deadline, "second route did not recover: " + stage)
                time.sleep(0.25)
        after = routes()
        require(
            all(j["stored"] for j in after)
            and binding(before) == binding(during) == binding(after),
            "retry changed IDs, service or expiry",
        )
        require(
            self.cli(peer, "consume") == 2 and self.record_counts(peer) == [0, 0],
            "copy removal failed",
        )
        require(self.cli(peer, "apply") == 1, "duplicate application after recovery")
        received = self.message(peer, mid)
        require(
            len(received) == 1 and received[0]["operation"]["content"] == {"Text": text},
            "wrong history",
        )
        require(not self.message(side, mid)[0]["processed_by"], "premature receipt after recovery")
        self.apply_receipt(side, peer, mid)
        return {
            "paused_relay_index": index,
            "message_id": mid,
            "copies_while_paused": 1,
            "received_via_available_relay": True,
            "copies_after_recovery": 2,
            "same_request_id": True,
            "unchanged_route_ids_and_expiry": True,
            "received_messages": 1,
            "processed_after_return": True,
        }

    def report(self):
        return {
            "base_commit": self.cfg["base_commit"],
            "cargo_lock_sha256": self.cfg["cargo_lock_sha256"],
            "binary_sha256": self.info["binary_sha256"],
            "suite": self.cli("Windows", "status")["suite"],
            "pi_arch": self.pi.call("uname", "-m").decode().strip(),
            "keystore": {
                "Windows": "CurrentUser DPAPI",
                "Pi": "systemd host-encrypted service credential",
            },
            "tls": [tls_probe(r["endpoint"], self.cfg["ca"]) for r, _ in self.nodes],
            "deliveries": [
                self.delivery(side, other, mode)
                for mode in ("restart-before-consume", "consume-before-apply")
                for side, other in (("Windows", "Pi"), ("Pi", "Windows"))
            ],
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--directory", required=True, type=Path)
    p.add_argument(
        "--pause-relays",
        action="store_true",
        help="also pause each specified test-only relay briefly",
    )
    a = p.parse_args()
    bench = Bench(json.loads(a.config.read_text(encoding="utf-8-sig")), a.directory)
    if bench.info_file.exists():
        bench.info = json.loads(bench.info_file.read_text())
    else:
        bench.prepare()
    bench.verify_build()
    report = bench.report()
    if a.pause_relays:
        report["faults"] = [bench.fault(i) for i in range(len(bench.nodes))]
    report["completed_at"] = datetime.now(timezone.utc).isoformat()
    path = bench.root / ("faults-and-delivery.json" if a.pause_relays else "delivery.json")
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(path)


if __name__ == "__main__":
    main()
