"""Host simulator: runs the REAL firmware hub core (ghcore, C) via ctypes.

Emulated test – no ESP32 involved. Frames from the hub are queued per
(transport, conn) so tests can play relay / attacker.
"""
from __future__ import annotations

import ctypes as C
import os
import platform
import sys
from collections import defaultdict, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "ghclient"))

LIB = ROOT.parent / "build" / "host" / ("libghcore.dylib" if platform.system() == "Darwin" else "libghcore.so")

NOW_CB = C.CFUNCTYPE(C.c_uint64)
RND_CB = C.CFUNCTYPE(None, C.c_void_p, C.c_size_t)
SEND_CB = C.CFUNCTYPE(C.c_int, C.c_uint8, C.c_uint32, C.POINTER(C.c_uint8), C.c_size_t)
CLOSE_CB = C.CFUNCTYPE(None, C.c_uint8, C.c_uint32)
PERSIST_CB = C.CFUNCTYPE(C.c_int, C.POINTER(C.c_uint8), C.c_size_t)
ADMIN_CB = C.CFUNCTYPE(C.c_void_p, C.POINTER(C.c_char), C.c_size_t, C.POINTER(C.c_uint8))
libc = C.CDLL(None)
libc.malloc.restype = C.c_void_p
libc.malloc.argtypes = [C.c_size_t]
EVENT_CB = C.CFUNCTYPE(None, C.c_int, C.c_uint32)
PRESENCE_CB = C.CFUNCTYPE(C.c_bool)
PUSH_CB = C.CFUNCTYPE(None, C.c_char_p)


class Platform(C.Structure):
    _fields_ = [("now_ms", NOW_CB), ("random", RND_CB), ("send", SEND_CB), ("close", CLOSE_CB),
                ("persist_members", PERSIST_CB), ("admin_cfg", ADMIN_CB), ("event", EVENT_CB),
                ("presence", PRESENCE_CB), ("push", PUSH_CB)]


class Identity(C.Structure):
    _fields_ = [("ed_sk", C.c_uint8 * 64), ("ed_pk", C.c_uint8 * 32), ("x_sk", C.c_uint8 * 32),
                ("x_pk", C.c_uint8 * 32), ("name", C.c_char * 25)]


class HubSim:
    """One simulated ESP32 boot. Create a new HubSim to simulate a reboot."""

    def __init__(self, identity: dict | None = None, members_blob: bytes | None = None,
                 stable: bool = True, headless: bool = False):
        if not LIB.exists():
            raise RuntimeError("run dev/tests/host/build.sh first")
        self.lib = C.CDLL(str(LIB))
        self.lib.gh_hub_claim_code.restype = C.c_char_p
        self.lib.gh_hub_boot_id.restype = C.POINTER(C.c_uint8)
        self.t = 1_000
        self.out: dict = defaultdict(deque)
        self.closed: set = set()
        self.persisted: list[bytes] = []
        self.admin: list[bytes] = []
        self.events: list = []
        self.stable = stable
        self.admin_handler = None
        self.button_pressed = False  # headless boards: physical presence instead of claim code
        self.pushes: list[str] = []   # push URLs the hub asked the platform to notify
        self._cbs = Platform(
            NOW_CB(lambda: self.t),
            RND_CB(lambda p, n: C.memmove(p, os.urandom(n), n)),
            SEND_CB(self._send),
            CLOSE_CB(lambda tr, c: self.closed.add((tr, c))),
            PERSIST_CB(self._persist) if stable else C.cast(None, PERSIST_CB),
            ADMIN_CB(self._admin),
            EVENT_CB(lambda e, a: self.events.append((e, a))),
            PRESENCE_CB(lambda: self.button_pressed) if headless else C.cast(None, PRESENCE_CB),
            PUSH_CB(lambda u: self.pushes.append(u.decode())),
        )
        if identity is None:
            identity = new_identity()
        self.identity = identity
        ident = Identity()
        C.memmove(ident.ed_sk, identity["ed_sk"], 64)
        C.memmove(ident.ed_pk, identity["ed_pk"], 32)
        C.memmove(ident.x_sk, identity["x_sk"], 32)
        C.memmove(ident.x_pk, identity["x_pk"], 32)
        ident.name = b"TestHub"
        self._ident = ident
        blob = members_blob or b""
        self._blob = (C.c_uint8 * max(1, len(blob))).from_buffer_copy(blob or b"\0")
        assert self.lib.gh_hub_init(C.byref(self._cbs), C.byref(ident), self._blob if blob else None, len(blob)) == 0

    def _send(self, tr, conn, data, n):
        # fail_plan: one entry per upcoming send, True = transport refuses it
        # (e.g. relay send queue full)
        plan = getattr(self, "fail_plan", None)
        if plan:
            if plan.pop(0):
                return -1
        self.out[(tr, conn)].append(bytes(data[:n]))
        return 0

    def _persist(self, data, n):
        self.persisted.append(bytes(data[:n]))
        return 0

    def _admin(self, js, n, pk):
        req = bytes(js[:n])
        self.admin.append(req)
        import json as _j
        resp = (self.admin_handler(_j.loads(req), bytes(pk[:32])) if self.admin_handler
                else {"t": "ok"})
        data = _j.dumps(resp).encode() + b"\0"
        p = libc.malloc(len(data))          # freed by the hub core
        C.memmove(p, data, len(data))
        return p

    # --- driving ---
    def frame(self, tr: int, conn: int, data: bytes) -> None:
        buf = (C.c_uint8 * len(data)).from_buffer_copy(data)
        self.lib.gh_hub_on_frame(tr, conn, buf, len(data))

    def close(self, tr: int, conn: int) -> None:
        self.lib.gh_hub_on_close(tr, conn)

    def tick(self, ms: int = 1000) -> None:
        self.t += ms
        self.lib.gh_hub_tick()

    def claim_code(self) -> str | None:
        c = self.lib.gh_hub_claim_code()
        return c.decode() if c else None

    def boot_id(self) -> bytes:
        return bytes(self.lib.gh_hub_boot_id()[:16])

    def shutdown(self) -> None:
        self.lib.gh_hub_shutdown()


def new_identity() -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as S
    from ghclient.noise import x25519_keypair
    k = Ed25519PrivateKey.generate()
    seed = k.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())
    pk = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
    xsk, xpk = x25519_keypair()
    return {"ed_sk": seed + pk, "ed_pk": pk, "x_sk": xsk, "x_pk": xpk}


class Link:
    """Connects a HubClient to a HubSim on (transport, conn). Optionally passes
    frames through a `tamper` hook acting as malicious relay."""

    def __init__(self, hub: HubSim, tr: int, conn: int, client_factory, tamper=None):
        self.hub, self.tr, self.conn = hub, tr, conn
        self.tamper = tamper
        self.client = client_factory(self._to_hub)

    def _to_hub(self, f: bytes) -> None:
        if self.tamper:
            f = self.tamper("up", f)
            if f is None:
                return
        self.hub.frame(self.tr, self.conn, f)

    def pump(self) -> int:
        n = 0
        q = self.hub.out[(self.tr, self.conn)]
        while q:
            f = q.popleft()
            if self.tamper:
                f = self.tamper("down", f)
                if f is None:
                    continue
            self.client.on_frame(f)
            n += 1
        return n
