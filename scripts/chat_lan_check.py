"""Exercise the real Windows chat and a transient Pi worker on a prepared LAN bench."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import time
import tkinter as tk

from desktop_chat import Chat
from secure_lan import Bench, require, uid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--keep-bob-running", action="store_true")
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf-8-sig"))
    bench = Bench(cfg, args.directory)
    bench.info = json.loads(bench.info_file.read_text())
    bench.verify_build()
    pi_root = bench.info["pi_root"]
    devices = bench.info["devices"]
    unit = "spora-chat-bob-" + Path(pi_root).name
    command = [cfg["windows_bin"], "--profile", str(bench.root / "alice"), "--ca", cfg["ca"]]
    require(
        bench.pi.call("systemctl", "show", unit, "-p", "LoadState", "--value").strip()
        == b"not-found",
        "expected Bob's worker to be offline",
    )

    def open_chat():
        root = tk.Tk()
        root.withdraw()
        return Chat(root, command, devices["Pi"], "Боб")

    def wait_for(chat, fn, label):
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            chat.root.update()
            result = fn()
            if result:
                return result
            time.sleep(0.08)
        raise RuntimeError(label + ": " + chat.notice.get())

    chat = open_chat()
    started = False
    complete = False
    try:
        # Interrupt just this window's worker. The GUI can still durably enqueue.
        chat.worker.terminate()
        chat.worker.wait(timeout=10)
        value = "Алиса · " + uid()
        chat.entry.insert(0, value)
        chat.button.invoke()

        def rendered(stage):
            return next(
                (
                    row
                    for row in (chat.previous or [])
                    if row["text"] == value and row["stage"] == stage
                ),
                None,
            )

        queued = wait_for(chat, lambda: rendered("queued"), "local queue not shown")
        require("В очереди на отправку" in chat.history.get("1.0", "end"), "queued label missing")
        mid = queued["id"]
        chat.close()
        chat = open_chat()
        stored = wait_for(
            chat,
            lambda: rendered("relay_stored") and rendered("relay_stored")["stored"] == 2,
            "relay status not shown while Bob is offline",
        )
        require(
            stored and "Сохранено на реле (2/2)" in chat.history.get("1.0", "end"),
            "storage label missing",
        )
        require(not bench.message("Pi", mid), "offline Bob already processed message")
        chat.close()
        bench.pi.call(
            "sudo",
            "-n",
            "systemd-run",
            "--quiet",
            "--collect",
            "--unit",
            unit,
            "-p",
            "User=" + bench.info["pi_user"],
            "-p",
            "LoadCredentialEncrypted=spora-wrapping-key:" + pi_root + "/wrapping.cred",
            pi_root + "/spora-sec",
            "--profile",
            pi_root + "/bob",
            "--ca",
            pi_root + "/ca.pem",
            "watch",
        )
        started = True
        reply_id, reply, _ = bench.send("Pi", "Windows")
        chat = open_chat()
        processed = wait_for(
            chat, lambda: rendered("device_processed"), "no automatic receipt after reopen"
        )
        wait_for(
            chat,
            lambda: any(
                row["id"] == reply_id and row["stage"] == "received"
                for row in (chat.previous or [])
            ),
            "Bob's reply not shown",
        )
        require(
            processed["id"] == mid and "Обработано устройством" in chat.history.get("1.0", "end"),
            "processed label missing or wrong ID",
        )
        require(reply in chat.history.get("1.0", "end"), "incoming text missing")
        deadline = time.monotonic() + 40
        while not bench.message("Pi", reply_id)[0]["processed_by"]:
            require(time.monotonic() < deadline, "Alice's automatic receipt was not received")
            chat.root.update()
            time.sleep(0.3)
        require(
            bench.message("Pi", reply_id)[0]["processed_by"] == [devices["Windows"]],
            "receipt was not bound to Alice's device",
        )
        require(
            len(bench.message("Pi", mid)) == 1 and len(bench.message("Windows", reply_id)) == 1,
            "duplicate messages",
        )
        report = {
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "base_commit": cfg["base_commit"],
            "windows_to_pi": mid,
            "pi_to_windows": reply_id,
            "stages_shown": ["queued", "relay_stored 2/2", "device_processed"],
            "window_reopens": 2,
            "messages_per_device": 1,
            "both_receipts_verified": True,
            "bob_offline_until_both_relays_stored": True,
        }
        (bench.root / "chat.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        complete = True
        print(bench.root / "chat.json")
    finally:
        chat.close()
        if started and not (complete and args.keep_bob_running):
            bench.pi.call("sudo", "-n", "systemctl", "stop", unit)


if __name__ == "__main__":
    main()
