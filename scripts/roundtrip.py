"""One artificial request/reply between two paired devices with running delivery workers."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import time
import uuid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["alice", "bob"])
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument(
        "--nonce", required=True, help="fresh 32 lowercase hex digits shared before the run"
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{32}", args.nonce) or not 1 <= args.timeout <= 1800:
        parser.error("invalid nonce or timeout (1..1800 seconds)")
    deadline = time.monotonic() + args.timeout
    command = [str(args.client.resolve()), "--profile", str(args.profile), "--ca", str(args.ca)]

    def call(*options, data=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for the peer or delivery worker")
        out = subprocess.run(
            [*command, *options], input=data, capture_output=True, timeout=min(remaining, 45)
        )
        if out.returncode:
            raise RuntimeError(out.stderr.decode("utf-8", "replace").strip())
        return json.loads(out.stdout)

    def send(text):
        request = uuid.uuid5(uuid.NAMESPACE_URL, f"spora/roundtrip/v1/{args.nonce}/{args.role}").hex
        return call(
            "send", "--request", request, "--peers", args.peer, "--text-stdin", data=text.encode()
        )

    def received(text):
        while True:
            rows = [
                r
                for r in call("timeline", "--peer", args.peer)
                if r["stage"] == "received" and r["text"] == text
            ]
            if len(rows) == 1:
                return rows[0]["id"]
            if rows:
                raise RuntimeError("duplicate incoming probe")
            time.sleep(1)

    request_text = "Spora probe " + args.nonce
    if args.role == "alice":
        sent = send(request_text)
        incoming = received(f"Spora reply {args.nonce} {sent}")
    else:
        incoming = received(request_text)
        sent = send(f"Spora reply {args.nonce} {incoming}")
    while True:
        row = next(
            r for r in call("timeline", "--peer", args.peer) if r["id"] == sent and r["outgoing"]
        )
        if row["stage"] == "device_processed" and row["stored"] == row["routes"] == 2:
            break
        if row["attention"] or row["stage"] == "expired_unconfirmed":
            raise RuntimeError("delivery needs attention")
        time.sleep(1)
    report = {
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "role": args.role,
        "nonce": args.nonce,
        "sent": sent,
        "received": incoming,
        "stored": row["stored"],
        "device_processed": True,
    }
    # A previous completed report is preserved on a repeated command.
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
