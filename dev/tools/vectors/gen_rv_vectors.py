"""Rendezvous channel vectors from the firmware C code (ghcore via ctypes)."""
import ctypes as C, json, os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
from hubsim import LIB  # noqa
lib = C.CDLL(str(LIB)); lib.gh_noise_global_init()
out = []
for i in range(4):
    inst, x, ed, sid = os.urandom(16), os.urandom(32), os.urandom(32), os.urandom(8)
    k = C.create_string_buffer(32); lib.gh_rv_key(inst, x, ed, k)
    e = 5_000_000 + i * 7919
    d = C.create_string_buffer(33); lib.gh_rv_device_topic(k, C.c_uint64(e), d)
    c = C.create_string_buffer(33); lib.gh_rv_client_topic(k, sid, C.c_uint64(e), c)
    out.append({"inst": inst.hex(), "x": x.hex(), "ed": ed.hex(), "sid": sid.hex(), "epoch": e,
                "key": k.raw.hex(), "device": d.value.decode(), "client": c.value.decode()})
Path(sys.argv[1]).write_text(json.dumps(out, indent=1)); print("wrote", len(out))
