"""Issue device-bound invitation links and suspend a pilot pair's dedicated queues."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import secrets
import ssl
import urllib.request
from urllib.error import HTTPError

from secure_lan import Remote, private_dir, uid


def link(packet):
    compressed = gzip.compress(json.dumps(packet,separators=(",",":")).encode())
    return "spora://pilot/v1#" + base64.urlsafe_b64encode(compressed).decode().rstrip("=")


def secret():
    raw = secrets.token_bytes(32)
    return base64.urlsafe_b64encode(raw).decode().rstrip("="), hashlib.sha256(raw).hexdigest()


def request(bench, endpoint, path, token, body):
    ctx = ssl.create_default_context(cafile=bench["ca"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(endpoint+path,data=json.dumps(body).encode(),
        headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
    with client.open(req,timeout=12) as res:
        return json.load(res)


def provision_token(bench, relay, max_queues):
    host = Remote(bench["ssh"], relay["ssh"])
    work = host.shell("umask 077; mktemp -d").decode().strip()
    try:
        host.call(relay["directory"] + "/spora-relay", "provision-principal", "--data-dir",
                  relay["directory"] + "/store", "--max-queues", str(max_queues), "--output", work + "/token")
        return json.loads(host.call("cat", work + "/token"))["provisioning_token"]
    finally:
        host.call("rm", "-f", "--", work + "/token")
        host.call("rmdir", "--", work)


def access_codes(bench, directory, count, allowance):
    if not 1 <= count <= 16 or len(bench["relays"]) != 2:
        raise ValueError("choose 1–16 codes and exactly two pilot Relays")
    private_dir(directory)
    codes = []
    for index in range(1, count + 1):
        scoped = []
        for relay in bench["relays"]:
            bearer = provision_token(bench, relay, allowance)
            endpoint = relay["endpoint"]
            if allowance == 2:
                # The deployed operator wrapper may only issue two-slot principals.
                # Reserve the spare slot with discarded capabilities before sharing.
                request(bench, endpoint, "/v1/queues", bearer, dict(
                    queue_id=uid(), generation=uid(), read_token_hash=secret()[1],
                    write_token_hash=secret()[1], admin_token_hash=secret()[1],
                ))
            scoped.append({"endpoint": endpoint, "token": bearer})
        packet = {"format": "spora-access-2", "relays": scoped}
        (directory / f"access-{index}.txt").write_text(link(packet), encoding="ascii")
        codes.append(packet)
    pool = {"format": "spora-access-pool-2", "codes": codes}
    (directory / "access-pool.txt").write_text(link(pool), encoding="ascii")


def issue(bench, directory, fingerprints):
    if len(set(fingerprints)) != len(fingerprints) or not all(re.fullmatch("[a-f0-9]{64}",fp) for fp in fingerprints):
        raise ValueError("use distinct verified device fingerprints")
    private_dir(directory)
    conv=uid()
    packets=[dict(format="spora-ticket-1",conversation=conv,fingerprint=fp,relays=[]) for fp in fingerprints]
    for i,r in enumerate(bench["relays"]):
        principal = provision_token(bench, r, 2)
        for j,packet in enumerate(packets):
            read,rh=secret(); write,wh=secret(); admin,ah=secret()
            q=uid(); gen=uid(); endpoint=r["endpoint"]
            (directory/f"admin-{i}-{j}.json").write_text(json.dumps(dict(endpoint=endpoint,id=q,generation=gen,admin=admin)))
            request(bench,endpoint,"/v1/queues",principal,dict(queue_id=q,generation=gen,read_token_hash=rh,write_token_hash=wh,admin_token_hash=ah))
            packet["relays"].append(dict(endpoint=endpoint,reservation=dict(id=q,generation=gen,read=read,write=write,admin_hash=ah)))
    for i,packet in enumerate(packets):
        (directory/f"activation-{i+1}.txt").write_text(link(packet),encoding="ascii")
    return conv


def revoke(bench,directory):
    entries=list(directory.glob("admin-*.json"))
    if not entries: raise ValueError("no recorded queues")
    failed = []
    for path in entries:
        q=json.loads(path.read_text())
        try:
            response=request(bench,q["endpoint"],"/v1/queues/"+q["id"]+"/suspend",q["admin"],{"generation":q["generation"]})
            if not response.get("suspended"): raise RuntimeError("queue suspension not confirmed")
        except Exception as error:
            failed.append(f"{path.name}: {error}")
    if failed:
        raise RuntimeError("Incomplete revocation; retry using the same directory: " + ", ".join(failed))
    print("Suspended queues:",len(entries))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bench",required=True,type=Path)
    p.add_argument("--dir",required=True,type=Path)
    sub=p.add_subparsers(dest="action",required=True)
    sub.add_parser("issue").add_argument("fingerprints",nargs="+")
    codes = sub.add_parser("access-codes")
    codes.add_argument("count", type=int)
    codes.add_argument("--relay-allowance", type=int, choices=(1, 2), default=1)
    sub.add_parser("revoke")
    args=p.parse_args()
    bench=json.loads(args.bench.read_text(encoding="utf-8-sig"))
    if args.action=="issue":
        if len(args.fingerprints)!=2: p.error("two fingerprints required")
        issue(bench,args.dir,args.fingerprints)
        print("Private activation links:",args.dir)
    elif args.action == "access-codes":
        access_codes(bench, args.dir, args.count, args.relay_allowance)
        print("Private access codes:", args.dir)
    else: revoke(bench,args.dir)
