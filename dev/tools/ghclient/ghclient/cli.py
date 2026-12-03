"""Pilotflame reference client (CLI). Development/testing tool – the end-user
client is the Flutter app in mobile/.

Profiles are stored in ~/.pilotflame/<profile>.json (mode 0600): the client's
private X25519 key never leaves this machine.

  ghclient claim  --profile owner --url ws://192.168.1.50:8080/v1/ws --x <x> --ed <ed> --code 123456
  ghclient invite --profile owner [--addr wss://gw.example/v1/c/<inst>] [--ttl 3600]
  ghclient join   --profile alice "pilotflame://join?..."
  ghclient roster --profile alice
  ghclient chat   --profile alice            (interactive: "@name text")
  ghclient cfg    --profile owner '{"gw":"wss://gw.example/v1/device","gwtok":"..."}'
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from hashlib import sha256
from pathlib import Path

import websockets

from .noise import x25519_keypair
from .proto import HubClient, Invite, b64u, unb64u, PROTOCOL_VERSION

HOME = Path(os.environ.get("PILOTFLAME_HOME", Path.home() / ".pilotflame"))


def load_profile(name: str) -> dict:
    p = HOME / f"{name}.json"
    if not p.exists():
        sys.exit(f"profile {name} not found")
    return json.loads(p.read_text())


def save_profile(name: str, d: dict) -> None:
    HOME.mkdir(mode=0o700, exist_ok=True)
    p = HOME / f"{name}.json"
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)


def invite_from_profile(d: dict) -> Invite:
    return Invite(addr=d["addr"], transport=d.get("tr", "local"), inst=unb64u(d["inst"]),
                  x_pk=unb64u(d["x"]), ed_pk=unb64u(d["ed"]), tok=None, name=d.get("name", ""))


class Session:
    def __init__(self, inv: Invite, sk: bytes, name: str, on_chat=None):
        self.inv = inv
        self.q: asyncio.Queue = asyncio.Queue(maxsize=64)
        self.client = HubClient(inv, sk, self.q.put_nowait, on_chat=on_chat, name=name)
        self.ws = None
        self.closed = asyncio.Event()

    async def __aenter__(self):
        self.ws = await websockets.connect(self.inv.addr, max_size=8192, open_timeout=10)
        self.client.connect()
        self._tasks = [asyncio.create_task(self._tx()), asyncio.create_task(self._rx()),
                       asyncio.create_task(self._heartbeat())]
        await self.wait_for(lambda e: e.get("t") == "hello", 10)
        return self

    async def __aexit__(self, *a):
        for t in self._tasks:
            t.cancel()
        self.client.close()
        await self.ws.close()

    async def _tx(self):
        while True:
            f = await self.q.get()
            await self.ws.send(f)

    async def _rx(self):
        try:
            async for f in self.ws:
                if isinstance(f, bytes):
                    self.client.on_frame(f)
        finally:
            self.client.close()
            self.closed.set()

    async def _heartbeat(self):
        n = 0
        while True:
            if n % 5 == 0:
                self.client.heartbeat()
            if not self.client.check_lease() and n > 3:
                print("[!] hub offline – lease expired, sending disabled", file=sys.stderr)
            n += 1
            await asyncio.sleep(1)

    async def wait_for(self, pred, timeout=10.0) -> dict:
        start = len(self.client.events)
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        seen = 0
        while loop.time() < end:
            evs = self.client.events
            for e in evs[seen:]:
                if pred(e):
                    return e
            seen = len(evs)
            if self.closed.is_set():
                break
            await asyncio.sleep(0.05)
        raise TimeoutError("no matching event")

    async def request(self, obj: dict, reply_types: tuple, timeout=10.0) -> dict:
        n = len(self.client.events)
        self.client.send_json(obj)
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while loop.time() < end:
            for e in self.client.events[n:]:
                if e.get("t") in reply_types + ("err",):
                    return e
            await asyncio.sleep(0.05)
        raise TimeoutError(obj.get("t"))


async def cmd_claim(a):
    sk, pk = x25519_keypair()
    ed = unb64u(a.ed)
    inst = sha256(b"Pilotflame-Instance-v1" + ed).digest()[:16]
    prof = {"sk": b64u(sk), "addr": a.url, "tr": "local", "inst": b64u(inst), "x": a.x, "ed": a.ed, "name": a.name}
    async with Session(invite_from_profile(prof), sk, a.name) as s:
        r = await s.request({"t": "claim", "code": a.code, "name": a.name}, ("joined",))
        if r.get("t") != "joined":
            sys.exit(f"claim failed: {r}")
        prof["cert"] = r["cert"]
        save_profile(a.profile, prof)
        print(f"claimed {s.client.events[0].get('name')} as owner; profile '{a.profile}' saved")


async def cmd_join(a):
    inv = Invite.from_uri(a.uri)
    sk, pk = x25519_keypair()
    async with Session(inv, sk, a.name) as s:
        r = await s.request({"t": "join", "tok": b64u(inv.tok), "name": a.name}, ("joined", "pending"))
        if r.get("t") == "pending":
            print("waiting for operator approval ...")
            r = await s.wait_for(lambda e: e.get("t") in ("joined", "err"), 120)
        if r.get("t") != "joined":
            sys.exit(f"join failed: {r}")
        save_profile(a.profile, {"sk": b64u(sk), "addr": inv.addr, "tr": inv.transport, "inst": b64u(inv.inst),
                                 "x": b64u(inv.x_pk), "ed": b64u(inv.ed_pk), "name": a.name, "cert": r["cert"]})
        print(f"joined '{inv.name}'; profile '{a.profile}' saved")


async def cmd_invite(a):
    p = load_profile(a.profile)
    async with Session(invite_from_profile(p), unb64u(p["sk"]), p["name"]) as s:
        r = await s.request({"t": "invite", "ttl": a.ttl, "appr": a.approval}, ("invite",))
        if r.get("t") != "invite":
            sys.exit(f"invite failed: {r}")
        addr = a.addr or p["addr"]
        tr = "gw" if "/v1/c/" in addr else "local"
        inv = Invite(addr=addr, transport=tr, inst=unb64u(r["inst"]), x_pk=unb64u(r["x"]),
                     ed_pk=unb64u(r["ed"]), tok=unb64u(r["tok"]), name=r.get("name", ""))
        print(inv.to_uri())


async def cmd_roster(a):
    p = load_profile(a.profile)
    async with Session(invite_from_profile(p), unb64u(p["sk"]), p["name"]) as s:
        r = await s.request({"t": "roster"}, ("roster",))
        for m in r.get("m", []):
            print(f"{'*' if m['on'] else ' '} {m['n']:<24} {m['r']} {m['id']}")


async def cmd_cfg(a):
    p = load_profile(a.profile)
    async with Session(invite_from_profile(p), unb64u(p["sk"]), p["name"]) as s:
        print(await s.request({"t": "cfg", **json.loads(a.json)}, ("ok",)))


async def cmd_chat(a):
    p = load_profile(a.profile)

    def on_chat(frm, msg):
        names = {m["id"]: m["n"] for m in s.client.state.roster}
        print(f"\r<{names.get(frm, frm[:8])}> {msg.get('body')}\n> ", end="", flush=True)

    async with Session(invite_from_profile(p), unb64u(p["sk"]), p["name"], on_chat=on_chat) as s:
        await s.request({"t": "roster"}, ("roster",))
        print("connected. '@name text' sends E2E-encrypted, '/who' lists members, Ctrl-D quits")
        loop = asyncio.get_running_loop()
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            line = line.strip()
            if line == "/who":
                for m in s.client.state.roster:
                    print(f"{'*' if m['on'] else ' '} {m['n']}")
            elif line.startswith("@"):
                name, _, text = line[1:].partition(" ")
                tgt = [m for m in s.client.state.roster if m["n"] == name and m["on"]]
                if not tgt:
                    print("unknown or offline")
                    continue
                try:
                    s.client.send_chat(unb64u(tgt[0]["id"]), text)
                except PermissionError as e:
                    print(f"[!] {e}")
            if s.closed.is_set():
                print("[!] connection closed")
                break


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ghclient")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("claim"); c.add_argument("--profile", default="owner"); c.add_argument("--url", required=True)
    c.add_argument("--x", required=True); c.add_argument("--ed", required=True); c.add_argument("--code", required=True)
    c.add_argument("--name", default="Owner")
    j = sub.add_parser("join"); j.add_argument("uri"); j.add_argument("--profile", required=True); j.add_argument("--name", default="Friend")
    i = sub.add_parser("invite"); i.add_argument("--profile", default="owner"); i.add_argument("--ttl", type=int, default=3600)
    i.add_argument("--addr"); i.add_argument("--approval", action="store_true")
    r = sub.add_parser("roster"); r.add_argument("--profile", required=True)
    ch = sub.add_parser("chat"); ch.add_argument("--profile", required=True)
    cf = sub.add_parser("cfg"); cf.add_argument("--profile", default="owner"); cf.add_argument("json")
    a = ap.parse_args(argv)
    asyncio.run({"claim": cmd_claim, "join": cmd_join, "invite": cmd_invite, "roster": cmd_roster,
                 "chat": cmd_chat, "cfg": cmd_cfg}[a.cmd](a))


if __name__ == "__main__":
    main()
