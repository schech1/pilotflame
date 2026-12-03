#!/usr/bin/env python3
"""Line protocol test harness around the FIRMWARE unlock responder (C, ctypes).
Prints one JSON line with keys, then reads hex frames from stdin and answers
with hex frames; prints 'DONE <secret hex>' when unlocked. EMULATED."""
import json, os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests/security"), str(ROOT / "tests/integration"), str(ROOT / "tools/ghclient")]
from test_vault_unlock import Device  # noqa: E402
from ghclient.noise import x25519_keypair  # noqa: E402
osk, opk = x25519_keypair()
dev = Device(opk)
print(json.dumps({"owner_sk": osk.hex(), "unlock_pk": dev.unlock_pk.hex(), "inst": dev.inst.hex()}), flush=True)
for line in sys.stdin:
    r, out = dev.handle(bytes.fromhex(line.strip()))
    print(out.hex() if out else "7f", flush=True)
    if r == 1:
        print("DONE " + dev.secret()[0].hex(), flush=True)
