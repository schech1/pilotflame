"""Pilotflame client protocol (transport independent).

Implements protocol/specification.md:
  * Noise IK session to the hub (hub static key pinned from the invite)
  * session leases (challenge/response, client-side monotonic clock)
  * end-to-end encrypted peer sessions (Noise IK) relayed through the hub
  * fail-closed: without a valid lease no message is sent and all peer
    session keys are wiped.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable

from .noise import HandshakeIK, CipherState, NoiseError, x25519_keypair

F_HS1, F_HS2, F_DATA, F_ERR = 0x01, 0x02, 0x03, 0x7F
PROTOCOL_VERSION = 1
HUB_PROLOGUE = b"Pilotflame/1"
P2P_PROLOGUE = b"Pilotflame-P2P/1"
LEASE_TTL_MAX_MS = 15000


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mono_ms() -> int:
    return time.monotonic_ns() // 1_000_000


@dataclass
class Invite:
    addr: str            # ws URL of the hub on the local network
    transport: str       # "gw" | "local" | "cf" | "tor"
    inst: bytes          # 16 bytes
    x_pk: bytes          # hub Noise static key
    ed_pk: bytes         # hub Ed25519 identity
    tok: bytes | None    # one-time token
    name: str = ""

    def to_uri(self) -> str:
        q = {"v": "1", "a": self.addr, "tr": self.transport, "i": b64u(self.inst),
             "x": b64u(self.x_pk), "ed": b64u(self.ed_pk), "n": self.name}
        if self.tok:
            q["tok"] = b64u(self.tok)
        return "pilotflame://join?" + urllib.parse.urlencode(q)

    @staticmethod
    def from_uri(uri: str) -> "Invite":
        u = urllib.parse.urlparse(uri)
        if u.scheme != "pilotflame" or u.netloc != "join":
            raise ValueError("not a pilotflame invite")
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if q.get("v") != "1":
            raise ValueError("unsupported invite version")
        inv = Invite(addr=q["a"], transport=q.get("tr", "gw"), inst=unb64u(q["i"]),
                     x_pk=unb64u(q["x"]), ed_pk=unb64u(q["ed"]),
                     tok=unb64u(q["tok"]) if "tok" in q else None, name=q.get("n", ""))
        if len(inv.inst) != 16 or len(inv.x_pk) != 32 or len(inv.ed_pk) != 32:
            raise ValueError("bad key length")
        from hashlib import sha256
        if sha256(b"Pilotflame-Instance-v1" + inv.ed_pk).digest()[:16] != inv.inst:
            raise ValueError("instance id does not match identity key")
        return inv


def verify_cert(cert_b64: str, inst: bytes, ed_pk: bytes, member_pk: bytes) -> dict:
    """Verify a membership certificate signed by the hub (Ed25519)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    c = unb64u(cert_b64)
    if len(c) != 121 or c[:4] != b"GHC1":
        raise ValueError("bad cert")
    Ed25519PublicKey.from_public_bytes(ed_pk).verify(c[57:], c[:57])
    if c[4:20] != inst or c[20:52] != member_pk:
        raise ValueError("cert does not match")
    return {"role": "owner" if c[52] == 1 else "member", "serial": int.from_bytes(c[53:57], "little")}


class Lease:
    """Client-side lease state. Validity is measured from the moment the
    challenge was SENT (monotonic), so a delaying relay can only shorten it."""

    def __init__(self):
        self.pending: dict[str, int] = {}   # challenge -> send time
        self.valid_until = 0
        self.boot: bytes | None = None
        self.last_seq = 0

    def challenge(self) -> str:
        c = b64u(os.urandom(16))
        self.pending = {c: mono_ms()}       # only the newest challenge is accepted
        return c

    def accept(self, msg: dict, boot: bytes) -> bool:
        sent = self.pending.pop(msg.get("c", ""), None)
        if sent is None:
            return False                     # unknown / replayed challenge
        if unb64u(msg.get("boot", "")) != boot:
            return False                     # hub rebooted -> new session required
        seq = int(msg.get("seq", 0))
        if seq <= self.last_seq:
            return False
        self.last_seq = seq
        ttl = min(int(msg.get("ttl", 0)), LEASE_TTL_MAX_MS)
        self.valid_until = max(self.valid_until, sent + ttl)
        return True

    def valid(self) -> bool:
        return mono_ms() < self.valid_until

    def expire(self) -> None:
        self.valid_until = 0
        self.pending.clear()


class PeerSession:
    """E2E Noise IK session between two members, carried in hub 'fwd' messages."""

    def __init__(self, my_sk: bytes, peer_pk: bytes, inst: bytes):
        self.peer_pk = peer_pk
        self.my_sk = my_sk
        self.my_pk = x25519_keypair(my_sk)[1]
        self.prologue = P2P_PROLOGUE + inst
        self.hs: HandshakeIK | None = None
        self.tx: CipherState | None = None
        self.rx: CipherState | None = None
        self.outbox: list[bytes] = []

    @property
    def ready(self) -> bool:
        return self.tx is not None

    def start(self) -> bytes:
        self.hs = HandshakeIK(True, self.prologue, self.my_sk, rs=self.peer_pk)
        return bytes([F_HS1, PROTOCOL_VERSION]) + self.hs.write_msg1(b"")

    def on_frame(self, f: bytes) -> tuple[bytes | None, bytes | None]:
        """Returns (reply_frame, plaintext)."""
        if not f:
            raise NoiseError("empty")
        if f[0] == F_HS1:
            if len(f) < 2 or f[1] != PROTOCOL_VERSION:
                raise NoiseError("version")
            if self.hs is not None and self.my_pk < self.peer_pk:
                return None, None              # simultaneous open: lower key stays initiator
            self.hs = None
            hs = HandshakeIK(False, self.prologue, self.my_sk)
            hs.read_msg1(f[2:])
            if hs.rs != self.peer_pk:
                raise NoiseError("peer static key mismatch")   # MITM by hub
            reply = bytes([F_HS2]) + hs.write_msg2(b"")
            self.tx, self.rx, _ = hs.split()
            return reply, None
        if f[0] == F_HS2 and self.hs is not None:
            self.hs.read_msg2(f[1:])
            self.tx, self.rx, _ = self.hs.split()
            self.hs = None
            return None, None
        if f[0] == F_DATA and self.rx is not None:
            return None, self.rx.decrypt(b"", f[1:])
        raise NoiseError("unexpected frame")

    def seal(self, pt: bytes) -> bytes:
        return bytes([F_DATA]) + self.tx.encrypt(b"", pt)

    def wipe(self) -> None:
        for c in (self.tx, self.rx):
            if c:
                c.wipe()
        self.tx = self.rx = self.hs = None
        self.outbox.clear()


@dataclass
class ClientState:
    online: bool = False
    status: str = "offline"
    roster: list = field(default_factory=list)
    role: str = "guest"


class HubClient:
    """Sans-IO client: feed received frames into on_frame(); send frames via `send`."""

    def __init__(self, invite: Invite, my_sk: bytes, send: Callable[[bytes], None],
                 on_chat: Callable[[str, dict], None] | None = None, name: str = "anon"):
        self.inv = invite
        self.my_sk, self.my_pk = x25519_keypair(my_sk)
        self.send_raw = send
        self.on_chat = on_chat or (lambda frm, msg: None)
        self.name = name
        self.hs: HandshakeIK | None = None
        self.tx = self.rx = None
        self.boot: bytes | None = None
        self.lease = Lease()
        self.peers: dict[bytes, PeerSession] = {}
        self.state = ClientState()
        self.events: list[dict] = []
        self.cert: str | None = None

    # ---- hub link ----
    def connect(self) -> None:
        self.hs = HandshakeIK(True, HUB_PROLOGUE + self.inv.inst, self.my_sk, rs=self.inv.x_pk)
        self.send_raw(bytes([F_HS1, PROTOCOL_VERSION]) + self.hs.write_msg1(json.dumps({"v": 1}).encode()))

    def send_json(self, obj: dict) -> None:
        if self.tx is None:
            raise NoiseError("not connected")
        self.send_raw(bytes([F_DATA]) + self.tx.encrypt(b"", json.dumps(obj, separators=(",", ":")).encode()))

    def on_frame(self, f: bytes) -> None:
        if not f:
            return
        if f[0] == F_HS2 and self.hs is not None:
            info = json.loads(self.hs.read_msg2(f[1:]))
            self.tx, self.rx, _ = self.hs.split()
            self.hs = None
            boot = unb64u(info["boot"])
            if unb64u(info["inst"]) != self.inv.inst:
                raise NoiseError("instance mismatch")
            if self.boot is not None and boot != self.boot:
                self.drop_peers()            # hub rebooted: old sessions invalid
            self.boot = boot
            self.state.role = info.get("st", "guest")
            self.events.append({"t": "hello", **info})
            return
        if f[0] == F_DATA and self.rx is not None:
            msg = json.loads(self.rx.decrypt(b"", f[1:]))
            self._on_msg(msg)
            return
        if f[0] == F_ERR:
            self.events.append({"t": "link_err", "code": f[1] if len(f) > 1 else 0})
            return
        raise NoiseError("unexpected frame")

    def _on_msg(self, m: dict) -> None:
        t = m.get("t")
        if t == "lease":
            if self.lease.accept(m, self.boot):
                self.state.online = True
        elif t == "roster":
            self.state.roster = m.get("m", [])
        elif t == "joined":
            self.cert = m["cert"]
            verify_cert(self.cert, self.inv.inst, self.inv.ed_pk, self.my_pk)
            self.state.role = "owner" if m.get("r") == "o" else "member"
        elif t == "fwd":
            self._on_fwd(m)
        elif t == "bye":
            self.close()
        self.events.append(m)

    # ---- lease ----
    def heartbeat(self) -> None:
        if self.tx is not None and self.state.role != "guest":
            self.send_json({"t": "lease", "c": self.lease.challenge()})

    def check_lease(self) -> bool:
        """Must be called periodically (and after app resume). Fail closed."""
        if not self.lease.valid():
            if self.state.online or self.peers:
                self.state.online = False
                self.drop_peers()
            return False
        return True

    def drop_peers(self) -> None:
        for p in self.peers.values():
            p.wipe()
        self.peers.clear()

    def close(self) -> None:
        self.lease.expire()
        self.drop_peers()
        for c in (self.tx, self.rx):
            if c:
                c.wipe()
        self.tx = self.rx = None
        self.state.online = False

    # ---- member operations ----
    def join(self, tok: bytes) -> None:
        self.send_json({"t": "join", "tok": b64u(tok), "name": self.name})

    def claim(self, code: str) -> None:
        self.send_json({"t": "claim", "code": code, "name": self.name})

    # ---- e2e chat ----
    def _peer(self, pk: bytes) -> PeerSession:
        if pk not in self.peers:
            self.peers[pk] = PeerSession(self.my_sk, pk, self.inv.inst)
        return self.peers[pk]

    def send_chat(self, to_pk: bytes, text: str) -> None:
        if not self.check_lease():
            raise PermissionError("hub offline / lease expired – sending disabled")
        p = self._peer(to_pk)
        body = json.dumps({"t": "chat", "id": b64u(os.urandom(8)), "body": text}).encode()
        if p.ready:
            self._fwd(to_pk, p.seal(body))
        else:
            p.outbox.append(body)
            if p.hs is None:
                self._fwd(to_pk, p.start())

    def _fwd(self, to_pk: bytes, frame: bytes) -> None:
        self.send_json({"t": "fwd", "to": b64u(to_pk), "k": "p2p", "d": b64u(frame)})

    def _on_fwd(self, m: dict) -> None:
        if not self.check_lease():
            return                            # fail closed: no receive without lease
        frm = unb64u(m["from"])
        p = self._peer(frm)
        try:
            reply, pt = p.on_frame(unb64u(m["d"]))
        except NoiseError:
            p.wipe()
            self.peers.pop(frm, None)
            return
        if reply:
            self._fwd(frm, reply)
        if p.ready:
            while p.outbox:
                self._fwd(frm, p.seal(p.outbox.pop(0)))
        if pt is not None:
            self.on_chat(m["from"], json.loads(pt))
