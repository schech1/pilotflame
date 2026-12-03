"""Owner Unlock client (reference implementation, see firmware gh_vault.h)."""
from __future__ import annotations
import json
from .noise import HandshakeIK
from .proto import b64u, unb64u

PROLOGUE = b"Pilotflame-Unlock/1"


class UnlockClient:
    def __init__(self, inst: bytes, unlock_pk: bytes, holder_sk: bytes, holder_secret: bytes):
        self.hs = HandshakeIK(True, PROLOGUE + inst, holder_sk, rs=unlock_pk)
        self.secret = holder_secret
        self.tx = self.rx = None
        self.boot: bytes | None = None

    def msg1(self) -> bytes:
        return bytes([0x01, 1]) + self.hs.write_msg1(b"")

    def msg3(self, resp2: bytes) -> bytes:
        if not resp2 or resp2[0] != 0x02:
            raise ValueError("unlock rejected")
        info = json.loads(self.hs.read_msg2(resp2[1:]))
        self.tx, self.rx, _ = self.hs.split()
        self.boot = unb64u(info["boot"])
        body = json.dumps({"boot": info["boot"], "secret": b64u(self.secret)}).encode()
        return bytes([0x03]) + self.tx.encrypt(b"", body)

    def finish(self, resp3: bytes) -> bool:
        return bool(resp3) and resp3[0] == 0x03 and json.loads(self.rx.decrypt(b"", resp3[1:])).get("ok") is True
