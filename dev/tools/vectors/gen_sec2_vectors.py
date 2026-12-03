"""Generate ESP protocomm Security-2 (SRP6a-3072/SHA-512 + AES-GCM) test vectors.

Client side: Espressif's reference implementation (esp-idf/tools/esp_prov/security/srp6a.py).
Server side: mirrors esp-idf/components/protocomm/src/crypto/srp6a/esp_srp.c.
Used by mobile/test/sec2_test.dart.
"""
import hashlib, json, os, sys
from pathlib import Path
idf = Path(os.environ.get("IDF_PATH", Path.home() / ".espressif/v5.5.1/esp-idf"))
sys.path.insert(0, str(idf / "tools/esp_prov/security")); sys.path.insert(0, str(idf / "tools/esp_prov"))
import srp6a  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def l2b(n): return n.to_bytes((n.bit_length() + 7) // 8, "big")
def sha(*p): return hashlib.sha512(b"".join(p)).digest()

N, g = srp6a.get_ng(srp6a.NG_3072)
LN = 384
out = []
for i in range(4):
    user, pw = "wifiprov", ["a2b3c4d5e6", "x7y8z9k2m3", "pilotflame01", "pw" + "9" * 8][i]
    salt = os.urandom(16) if i else b"\x00" + os.urandom(15)  # leading zero edge case
    x = int.from_bytes(sha(salt, sha(user.encode() + b":" + pw.encode())), "big")
    v = pow(g, x, N)
    cli = srp6a.Srp6a(user, pw)
    a = cli.a
    A = pow(g, a, N)
    A_bytes = A.to_bytes(LN, "big")          # device requires 384 bytes
    k = int.from_bytes(sha(l2b(N), bytes(LN - 1) + l2b(g)), "big")
    b = int.from_bytes(os.urandom(32), "big")
    B = (k * v + pow(g, b, N)) % N
    B_bytes = l2b(B)
    u = int.from_bytes(sha(A_bytes.rjust(LN, b"\0"), B_bytes.rjust(LN, b"\0")), "big")
    S = pow(A * pow(v, u, N), b, N)
    K = sha(l2b(S))
    hn, hg = sha(l2b(N)), sha(bytes(LN - 1) + l2b(g))
    M = sha(bytes(x ^ y for x, y in zip(hn, hg)), sha(user.encode()), salt, A_bytes, B_bytes, K)
    HAMK = sha(A_bytes, M, K)
    # cross-check with Espressif's reference client (it uses minimal encodings)
    ref_M = cli.process_challenge(salt, B_bytes)
    if len(l2b(A)) == LN and salt[0] != 0:
        assert ref_M == M and cli.K == K, "reference mismatch"
    nonce = os.urandom(8) + (1).to_bytes(4, "big")
    req = b"\x08\x02\x62\x0a\x0a\x04test\x12\x02pw"
    ct = AESGCM(K[:32]).encrypt(nonce, req, None)
    nonce2 = nonce[:8] + (2).to_bytes(4, "big")
    resp = b"\x08\x03\x6a\x00"
    ct2 = AESGCM(K[:32]).encrypt(nonce2, resp, None)
    out.append({k2: v2.hex() if isinstance(v2, bytes) else v2 for k2, v2 in dict(
        username=user, password=pw, salt=salt, a=l2b(a), A=A_bytes, B=B_bytes, M=M, HAMK=HAMK, K=K,
        nonce=nonce, plain1=req, cipher1=ct, plain2=resp, cipher2=ct2).items()})
Path(sys.argv[1]).write_text(json.dumps(out, indent=1))
print("wrote", len(out), "vectors")
