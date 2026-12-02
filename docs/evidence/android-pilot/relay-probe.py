import base64,hashlib,json,secrets,shutil,ssl,socket,sys,time,urllib.request,uuid
from pathlib import Path
base=Path("/var/lib/spora-internet")
cfg=json.loads((base/"probe.json").read_text())
ctx=ssl.create_default_context(cafile=str(base/"pilot-ca.pem"))
ctx.minimum_version=ssl.TLSVersion.TLSv1_3
host=cfg["ip"]
with socket.create_connection((host,19443),5) as raw,ctx.wrap_socket(raw,server_hostname=host) as s:
 if ssl.cert_time_to_seconds(s.getpeercert()["notAfter"])-time.time()<14*86400:raise RuntimeError("certificate expires within 14 days")
if shutil.disk_usage(base).free<512*1024**2:raise RuntimeError("disk free below 512 MiB")
op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
def call(method,path,token,body=None):
 req=urllib.request.Request("https://"+host+":19443/v1/queues/"+cfg["id"]+"/messages"+path,data=json.dumps(body).encode() if body is not None else None,headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method=method)
 with op.open(req,timeout=6) as res:return json.loads(res.read() or b"null")
mid=uuid.uuid4().hex; data=secrets.token_bytes(32); encoded=base64.urlsafe_b64encode(data).decode().rstrip("=")
body=dict(generation=cfg["gen"],envelope_b64url=encoded,envelope_sha256=hashlib.sha256(data).hexdigest(),expires_at_ms=int(time.time()*1000)+60000)
result=call("PUT","/"+mid,cfg["write"],body)
assert result["state"]=="stored"
items=call("GET","?generation="+cfg["gen"],cfg["read"])["items"]
assert [item["envelope_b64url"] for item in items if item["receipt"]["delivery_id"]==mid]==[encoded]
call("PUT","/"+mid+"/consumption",cfg["read"],{"generation":cfg["gen"]})
assert call("PUT","/"+mid,cfg["write"],body)["state"]=="consumed"
print("TLS 1.3, expiry, disk, write, read and consumption OK",host)
