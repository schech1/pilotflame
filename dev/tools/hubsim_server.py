#!/usr/bin/env python3
"""Runs the REAL firmware hub core (C, via ctypes) behind a local WebSocket
server exactly like the ESP32 local transport (ws://host:port/v1/ws).
For app development in the iOS simulator and for integration tests. EMULATED.

  python dev/tools/hubsim_server.py [--port 8080] [--json] [--mailbox]
Prints the claim code and the public identity (inst/x/ed) on start.
"""
import argparse, asyncio, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests/integration"), str(ROOT / "tools/ghclient")]
import websockets  # noqa: E402
from hubsim import HubSim  # noqa: E402
from ghclient.proto import b64u  # noqa: E402
from hashlib import sha256  # noqa: E402


async def main(port: int, as_json: bool, mailbox: bool = False):
    hub = HubSim()
    if mailbox:  # group rule the owner sets on a real hub (Hub settings > Offline messages)
        hub.lib.gh_hub_set_mailbox(True)
    conns: dict = {}
    nxt = [1]

    async def handler(ws):
        if ws.request.path != "/v1/ws":
            await ws.close(); return
        cid = nxt[0]; nxt[0] += 1
        conns[cid] = ws
        try:
            async for m in ws:
                if isinstance(m, bytes):
                    hub.frame(0, cid, m)
        finally:
            conns.pop(cid, None)
            hub.close(0, cid)

    async def pump():
        while True:
            for (tr, cid), q in list(hub.out.items()):
                while q:
                    f = q.popleft()
                    if cid in conns:
                        try:
                            await conns[cid].send(f)
                        except Exception:
                            pass
            while hub.pushes:  # what the hub would hand to ntfy
                print(json.dumps({"push": hub.pushes.pop(0)}), flush=True)
            for key in list(hub.closed):
                hub.closed.discard(key)
                if key[1] in conns:
                    await conns[key[1]].close()
            await asyncio.sleep(0.01)

    async def tick():
        while True:
            await asyncio.sleep(1)
            hub.tick(1000)

    ed = hub.identity["ed_pk"]
    info = {"port": port, "claim": hub.claim_code(), "inst": b64u(sha256(b"Pilotflame-Instance-v1" + ed).digest()[:16]),
            "x": b64u(hub.identity["x_pk"]), "ed": b64u(ed)}
    async with websockets.serve(handler, "0.0.0.0", port, max_size=8192):
        print(json.dumps(info) if as_json else f"hubsim ready: {info}", flush=True)
        await asyncio.gather(pump(), tick())

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--port", type=int, default=8080); ap.add_argument("--json", action="store_true")
    ap.add_argument("--mailbox", action="store_true")
    a = ap.parse_args()
    asyncio.run(main(a.port, a.json, a.mailbox))
