"""Pair one Android installation with the existing Raspberry Pi client over the private bench."""
import argparse
import json
from pathlib import Path
import re
from secure_lan import Bench, private_dir, require, tls_probe, uid


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def write(path, value):
    with path.open("x", encoding="utf-8") as file:
        json.dump(value, file, ensure_ascii=False)


def issue(bench, identity, directory):
    phone = read(identity)
    fp = phone["fingerprint"]
    require(re.fullmatch(r"[a-f0-9]{64}", fp), "invalid phone fingerprint")
    require(re.fullmatch(r"[a-f0-9]{32}", phone["device"]["id"]), "invalid phone ID")
    bob = bench.cli("Pi", "identity")
    require(fp != bob["fingerprint"], "choose the phone identity")
    for node, _ in bench.nodes:
        tls_probe(node["endpoint"], bench.cfg["ca"])
    private_dir(directory)
    conv = uid()
    meta = {"conversation": conv, "fingerprint": fp, "device": phone["device"]["id"],
            "bob_fingerprint": bob["fingerprint"], "bob_device": bob["device"]["id"]}
    remote = bench.pi.shell("umask 077; mktemp -d").decode().strip()
    invite = remote + "/invite"
    token_file = remote + "/token"
    relays, queues = [], []
    try:
        for node, host in bench.nodes:
            tmp = host.shell("umask 077; mktemp -d").decode().strip()
            issued = tmp + "/token.json"
            try:
                base = node["directory"]
                host.call(base + "/spora-relay", "provision-principal", "--data-dir",
                          base + "/store", "--max-queues", "2", "--output", issued)
                token = json.loads(host.call("cat", issued))["provisioning_token"]
                bench.pi.write(token_file, token.encode("ascii"))
                queue = bench.cli("Pi", "queue", "--endpoint", node["endpoint"],
                                  "--provisioning-token-file", token_file)
                relays.append({"endpoint": node["endpoint"], "token": token})
                queues.append(queue)
            finally:
                bench.pi.call("rm", "-f", "--", token_file)
                host.call("rm", "-f", "--", issued)
                host.call("rmdir", "--", tmp)
        bench.cli("Pi", "invite", "--request", uid(), "--for-fingerprint", fp,
                  "--queues", ",".join(queues), "--output", invite)
        invitation = json.loads(bench.pi.call("cat", invite))
        require(invitation["body"]["device"]["id"] == meta["bob_device"], "wrong invitation")
        write(directory / "pair.json", meta)
        write(directory / "setup.json", {
            "format": "spora-android-1", "conversation": conv,
            "ca_pem": Path(bench.cfg["ca"]).read_text(encoding="ascii"),
            "relays": relays, "invitation": invitation,
        })
    finally:
        bench.pi.call("rm", "-f", "--", invite)
        bench.pi.call("rmdir", "--", remote)
    print("Bob fingerprint:", meta["bob_fingerprint"])
    print("Transfer privately to the phone:", directory / "setup.json")


def finish(bench, invitation, directory):
    meta = read(directory / "pair.json")
    bob = bench.cli("Pi", "identity")
    require(bob["fingerprint"] == meta["bob_fingerprint"], "Bob identity changed")
    raw = Path(invitation).read_bytes()
    require(len(raw) <= 131072, "invitation too large")
    body = json.loads(raw)["body"]
    require(body["device"]["id"] == meta["device"] and
            body["recipient_fingerprint"] == bob["fingerprint"], "wrong return invitation")
    remote = bench.pi.shell("umask 077; mktemp -d").decode().strip()
    path = remote + "/reply"
    try:
        bench.pi.write(path, raw)
        peer = bench.cli("Pi", "import", "--invitation", path, "--expected-fingerprint",
                         meta["fingerprint"], "--conversation", meta["conversation"])
        require(peer == meta["device"], "unexpected peer")
    finally:
        bench.pi.call("rm", "-f", "--", path)
        bench.pi.call("rmdir", "--", remote)
    print("Bob paired with Android device", peer)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", type=Path, required=True, help="existing bench.json")
    parser.add_argument("--session", type=Path, required=True, help="directory with the active session.json")
    parser.add_argument("--dir", type=Path, required=True, help="private pairing directory (new for issue)")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("issue").add_argument("identity", type=Path)
    sub.add_parser("finish").add_argument("invitation", type=Path)
    args = parser.parse_args()
    bench = Bench(read(args.bench), args.session)
    bench.info = read(bench.info_file)
    if args.action == "issue":
        issue(bench, args.identity, args.dir)
    else:
        finish(bench, args.invitation, args.dir)


if __name__ == "__main__":
    main()
