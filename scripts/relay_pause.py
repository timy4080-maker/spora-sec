"""Short fail-safe suspension of the exact standalone Linux test Relay for a LAN test."""

import os
from pathlib import Path
import signal
import sys
import time


def identify(directory, address):
    directory = Path(directory).resolve(strict=True)
    matches = []
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (
                proc.stat().st_uid != os.getuid()
                or (proc / "exe").readlink() != directory / "spora-relay"
            ):
                continue
            args = (proc / "cmdline").read_bytes().decode().strip("\0").split("\0")[1:]
            if (
                (proc / "cwd").readlink() == directory
                and args[:1] == ["serve"]
                and "--test-only" in args
            ):
                if args[args.index("--listen") + 1] == address:
                    matches.append(proc)
        except (FileNotFoundError, PermissionError, ValueError, IndexError):
            continue
    if len(matches) != 1:
        raise RuntimeError("expected exactly one matching lab Relay")
    return matches[0]


def state(proc):
    return (proc / "stat").read_text().rsplit(")", 1)[1].split()


def main():
    directory, address, action, *expected = sys.argv[1:]
    proc = identify(directory, address)
    fd = os.pidfd_open(int(proc.name))
    fields = state(proc)
    identity = proc.name + "-" + fields[19]
    if action == "resume" and expected == [identity]:
        signal.pidfd_send_signal(fd, signal.SIGCONT)
        return
    if action != "pause" or expected or fields[0] in ("T", "t"):
        raise RuntimeError("unexpected process state or identity")
    # Start an independent watchdog before stopping the process. Holding a pidfd
    # prevents any later signal from targeting a reused PID.
    ready, writer = os.pipe()
    if os.fork() == 0:
        os.close(ready)
        os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        for std in (0, 1, 2):
            os.dup2(null, std)
        try:
            signal.pidfd_send_signal(fd, signal.SIGSTOP)
            deadline = time.monotonic() + 2
            while state(proc)[0] != "T":
                if time.monotonic() > deadline:
                    raise RuntimeError("could not suspend relay")
                time.sleep(0.02)
            os.write(writer, b"1")
            deadline = time.monotonic() + 45
            while state(proc)[0] == "T" and time.monotonic() < deadline:
                time.sleep(0.25)
        finally:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
            os._exit(0)
    os.close(writer)
    if os.read(ready, 1) != b"1":
        raise RuntimeError("watchdog could not suspend relay")
    print(identity)


if __name__ == "__main__":
    main()
