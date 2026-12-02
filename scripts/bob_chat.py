"""Operate the paired Raspberry Pi chat from the bench workstation over pinned SSH."""
import argparse
import json
from pathlib import Path
import time
import tkinter as tk
from tkinter import messagebox

from android_pair import read
from desktop_chat import Chat
from secure_lan import Remote


class BobClient:
    def __init__(self, config, session, pairing):
        self.remote = Remote(config["ssh"], config["pi"])
        self.executable = session["pi_root"] + "/bob-client"
        self.peer = pairing["device"]
        self.next_sync = 0
        identity = self.call(["identity"])
        if identity["fingerprint"] != pairing["bob_fingerprint"]:
            raise ValueError("Отпечаток Боба отличается от сохранённого при подключении телефона")

    def call(self, args, data=None):
        if args[0] == "timeline" and time.monotonic() >= self.next_sync:
            self.remote.call(self.executable, "tick")
            self.next_sync = time.monotonic() + 4
        return json.loads(self.remote.call(self.executable, *args, data=data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("bench", "session", "pair"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    root = tk.Tk()
    root.withdraw()
    try:
        bob = BobClient(read(args.bench), read(args.session / "session.json"), read(args.pair))
    except Exception as error:
        messagebox.showerror("Spora · Raspberry Pi", str(error), parent=root)
        root.destroy()
        return
    Chat(root, None, bob.peer, "Android", remote_call=bob.call)
    root.title("Spora · Боб на Raspberry Pi")
    root.deiconify()
    root.mainloop()


if __name__ == "__main__":
    main()
