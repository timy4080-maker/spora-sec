"""Private fixture for the opt-in Rust internet integration test."""
import base64,gzip,json,sys
from pathlib import Path
from pilot_access import issue,revoke

path=Path(sys.argv[2])
bench=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
if sys.argv[3]=="revoke":
    revoke(bench,path)
else:
    issue(bench,path,sys.argv[3:])
    for i in (1,2):
        data=(path/f"activation-{i}.txt").read_text().split("#")[1]
        (path/f"test-{i}.json").write_bytes(gzip.decompress(base64.urlsafe_b64decode(data+"===")))
