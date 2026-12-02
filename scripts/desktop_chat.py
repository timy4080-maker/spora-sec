"""Windows chat for one paired SEC-01 peer. Python 3 with Tk is required."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import tkinter as tk
from tkinter import ttk
import uuid

FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
STAGES = {
    "queued": "В очереди на отправку",
    "relay_stored": "Сохранено на реле",
    "device_processed": "Обработано устройством",
    "expired_unconfirmed": "Срок истёк без подтверждения",
    "attention": "Требуется проверка доставки",
    "unknown": "Статус маршрута неизвестен",
}


class Chat:
    def __init__(self, root, command, peer, name, *, remote_call=None):
        self.root, self.command, self.peer, self.name = root, command, peer, name
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.pending = self.reading = self.request = self.previous = None
        self.closed = False
        root.title("Spora · " + name)
        root.geometry("580x490")
        frame = ttk.Frame(root, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=name, font=("Segoe UI", 16)).pack(anchor="w")
        self.history = tk.Text(frame, state="disabled", wrap="word", padx=8, pady=8)
        scroll = ttk.Scrollbar(frame, command=self.history.yview)
        self.history.configure(yscrollcommand=scroll.set)
        bar = ttk.Frame(frame)
        bar.pack(side="bottom", fill="x", pady=(8, 0))
        self.notice = tk.StringVar()
        ttk.Label(frame, textvariable=self.notice, wraplength=520).pack(side="bottom", anchor="w")
        scroll.pack(side="right", fill="y")
        self.history.pack(fill="both", expand=True)
        self.entry = ttk.Entry(bar)
        self.entry.pack(side="left", fill="x", expand=True, ipady=4)
        self.button = ttk.Button(bar, text="Отправить", command=self.send)
        self.button.pack(side="left", padx=(8, 0))
        self.entry.bind("<Return>", lambda event: self.send())
        self.entry.focus_set()
        self.worker = None
        if remote_call is None:
            self.worker = subprocess.Popen([*command, "watch"], stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                           creationflags=FLAGS)
        else:
            self.call = remote_call
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(0, self.refresh)

    def call(self, args, data=None):
        result = subprocess.run([*self.command, *args], input=data, capture_output=True,
                                creationflags=FLAGS, timeout=45)
        if result.returncode:
            raise RuntimeError(result.stderr.decode("utf-8", "replace").strip() or "Ошибка клиента")
        return json.loads(result.stdout)

    def send(self):
        value = self.entry.get()
        if self.pending or not value.strip():
            return
        if len(value.encode("utf-8")) > 4096:
            self.notice.set("Максимум 4096 байт UTF-8 на сообщение.")
            return
        if self.request is None or self.request[0] != value:
            self.request = (value, uuid.uuid4().hex)
        self.entry.configure(state="disabled")
        self.button.configure(state="disabled")
        self.pending = self.pool.submit(self.call, ["send", "--peers", self.peer, "--request",
                                        self.request[1], "--text-stdin"], value.encode("utf-8"))

    def render(self, rows):
        if rows == self.previous:
            return
        bottom = self.history.yview()[1] >= 0.999
        self.history.configure(state="normal")
        self.history.delete("1.0", "end")
        for row in rows:
            author = "Вы" if row["outgoing"] else self.name
            self.history.insert("end", author + "\n" + row["text"] + "\n")
            if row["outgoing"]:
                status = STAGES[row["stage"]]
                if row["stage"] == "relay_stored":
                    status += f' ({row["stored"]}/{row["routes"]})'
                if row["attention"] and row["stage"] == "relay_stored":
                    status += " · проверьте другой маршрут"
                self.history.insert("end", status + "\n")
            self.history.insert("end", "\n")
        self.history.configure(state="disabled")
        if bottom:
            self.history.see("end")
        self.previous = rows

    def refresh(self):
        if self.pending and self.pending.done():
            self.entry.configure(state="normal")
            self.button.configure(state="normal")
            try:
                self.pending.result()
                self.entry.delete(0, "end")
                self.request = None
                self.notice.set("")
            except Exception as error:
                self.notice.set(str(error))
            self.pending = None
            self.entry.focus_set()
        if self.reading and self.reading.done():
            try:
                self.render(self.reading.result())
            except Exception as error:
                self.notice.set(str(error))
            self.reading = None
        if self.reading is None:
            self.reading = self.pool.submit(self.call, ["timeline", "--peer", self.peer])
        if self.worker and self.worker.poll() is not None and self.worker.stderr:
            error = self.worker.stderr.read().decode("utf-8", "replace").strip()
            self.worker.stderr.close()
            self.worker.stderr = None
            self.notice.set("Автодоставка остановлена. " + error)
        self.root.after(750, self.refresh)

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.worker:
            if self.worker.poll() is None:
                self.worker.terminate()
            self.worker.wait()
            if self.worker.stderr:
                self.worker.stderr.close()
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser()
    for option in ("client", "profile", "ca"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--name", required=True)
    args = parser.parse_args()
    root = tk.Tk()
    Chat(root, [str(args.client.resolve()), "--profile", str(args.profile.resolve()),
                "--ca", str(args.ca.resolve())], args.peer, args.name)
    root.mainloop()


if __name__ == "__main__":
    main()
