"""Noise IK test vectors produced by the FIRMWARE C implementation (ghcore via ctypes).
Used by mobile/test/noise_test.dart to prove byte-exact interoperability."""
import json, os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests/security"), str(ROOT / "tests/integration"), str(ROOT / "tools/ghclient")]
from test_noise_interop import _c_handshake_vectors  # noqa: E402
out = []
for i in range(6):
    i_s, r_s, i_e, r_e = (os.urandom(32) for _ in range(4))
    pro, p1, p2 = b"Pilotflame/1" + os.urandom(16), os.urandom(i * 7), os.urandom(40 + i)
    m1, m2, hh, ct = _c_handshake_vectors(i_s, r_s, i_e, r_e, pro, p1, p2)
    out.append({k: v.hex() for k, v in dict(i_s=i_s, r_s=r_s, i_e=i_e, r_e=r_e, prologue=pro, p1=p1, p2=p2,
                                             msg1=m1, msg2=m2, hh=hh, transport_ct=ct).items()})
Path(sys.argv[1]).write_text(json.dumps(out, indent=1))
print("wrote", len(out))
