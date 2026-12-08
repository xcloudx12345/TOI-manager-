#!/usr/bin/env python3
"""Sign the device denylist for the GGBH DeviceGate.

Usage: sign_denylist.py <private-key.pem> <devices.txt> <denylist.json>

devices.txt: one device ID (12 hex chars) per line; blank lines and
# comments are ignored. IDs are uppercased, deduplicated and sorted.
Any other non-empty line aborts the run so typos never ship silently.

Canonical payload (must match the gate in BridgeRuntime):
  "v1\n" + updated + "\n" + "\n".join(sorted_ids)     (UTF-8, no trailing NL)
Signature: ECDSA P-256 / SHA-256 via openssl, ASN.1 DER, base64.
"""
import base64
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    key_path, src_path, out_path = sys.argv[1:4]

    ids = []
    for raw in Path(src_path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().upper()
        if not line:
            continue
        if not re.fullmatch(r"[0-9A-F]{12}", line):
            print(f"ERROR: invalid device ID line: {raw!r}", file=sys.stderr)
            return 1
        ids.append(line)
    ids = sorted(set(ids))

    updated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = ("v1\n" + updated + "\n" + "\n".join(ids)).encode("utf-8")

    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=payload, capture_output=True)
    if proc.returncode != 0:
        print(proc.stderr.decode("utf-8", "replace"), file=sys.stderr)
        return 1
    signature = base64.b64encode(proc.stdout).decode("ascii")

    doc = {"version": 1, "updated": updated, "devices": ids, "signature": signature}
    Path(out_path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"denylist.json signed: {len(ids)} device(s), updated {updated}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
