"""Noise IK interoperability: reference client (Python) <-> independent `noiseprotocol`
package <-> firmware C implementation (via ctypes). EMULATED – host only."""
import ctypes as C
import os

from noise.connection import NoiseConnection, Keypair

from ghclient.noise import HandshakeIK, x25519_keypair, CipherState
from hubsim import LIB

NAME = b"Noise_IK_25519_ChaChaPoly_SHA256"


def lib_side():
    lib = C.CDLL(str(LIB))
    lib.gh_noise_global_init()
    return lib


def test_python_initiator_vs_noiseprotocol_responder():
    r_sk, r_pk = x25519_keypair()
    i_sk, _ = x25519_keypair()
    resp = NoiseConnection.from_name(NAME)
    resp.set_as_responder()
    resp.set_keypair_from_private_bytes(Keypair.STATIC, r_sk)
    resp.set_prologue(b"pro")
    resp.start_handshake()
    ini = HandshakeIK(True, b"pro", i_sk, rs=r_pk)
    assert resp.read_message(ini.write_msg1(b"hello")) == b"hello"
    assert ini.read_msg2(resp.write_message(b"world")) == b"world"
    tx, rx, hh = ini.split()
    assert hh == resp.get_handshake_hash()
    assert resp.decrypt(tx.encrypt(b"", b"ping")) == b"ping"
    assert rx.decrypt(b"", resp.encrypt(b"pong")) == b"pong"


def test_noiseprotocol_initiator_vs_python_responder():
    r_sk, r_pk = x25519_keypair()
    i_sk, _ = x25519_keypair()
    ini = NoiseConnection.from_name(NAME)
    ini.set_as_initiator()
    ini.set_keypair_from_private_bytes(Keypair.STATIC, i_sk)
    ini.set_keypair_from_public_bytes(Keypair.REMOTE_STATIC, r_pk)
    ini.start_handshake()
    resp = HandshakeIK(False, b"", r_sk)
    assert resp.read_msg1(ini.write_message(b"a")) == b"a"
    assert ini.read_message(resp.write_msg2(b"b")) == b"b"
    tx, rx, _ = resp.split()
    assert ini.decrypt(tx.encrypt(b"", b"x" * 1000)) == b"x" * 1000


def _c_handshake_vectors(i_s, r_s, i_e, r_e, prologue, p1, p2):
    """Run initiator and responder in C with fixed ephemerals; return (msg1, msg2, hh)."""
    lib = lib_side()
    HS = C.c_uint8 * 2048  # opaque, larger than sizeof(gh_hs_t)
    ini, rsp = HS(), HS()
    r_pk = x25519_keypair(r_s)[1]
    pro = C.create_string_buffer(prologue, len(prologue))
    assert lib.gh_hs_init(ini, True, pro, len(prologue), i_s, r_pk) == 0
    assert lib.gh_hs_init(rsp, False, pro, len(prologue), r_s, None) == 0
    lib.gh_hs_set_ephemeral_for_test(ini, i_e)
    lib.gh_hs_set_ephemeral_for_test(rsp, r_e)
    out = C.create_string_buffer(4096); ol = C.c_size_t()
    pay = C.create_string_buffer(4096); pl = C.c_size_t()
    assert lib.gh_hs_write_msg1(ini, p1, len(p1), out, 4096, C.byref(ol)) == 0
    m1 = out.raw[:ol.value]
    assert lib.gh_hs_read_msg1(rsp, m1, len(m1), pay, 4096, C.byref(pl)) == 0
    assert pay.raw[:pl.value] == p1
    assert lib.gh_hs_write_msg2(rsp, p2, len(p2), out, 4096, C.byref(ol)) == 0
    m2 = out.raw[:ol.value]
    assert lib.gh_hs_read_msg2(ini, m2, len(m2), pay, 4096, C.byref(pl)) == 0
    assert pay.raw[:pl.value] == p2
    CS = C.c_uint8 * 64
    tx, rx, hh = CS(), CS(), C.create_string_buffer(32)
    assert lib.gh_hs_split(ini, tx, rx, hh) == 0
    ct = C.create_string_buffer(64)
    assert lib.gh_cipher_encrypt(tx, None, 0, b"transport", 9, ct) == 0
    return m1, m2, hh.raw, ct.raw[:25]


def test_c_implementation_matches_python_byte_for_byte():
    for _ in range(20):
        i_s, r_s, i_e, r_e = (os.urandom(32) for _ in range(4))
        pro, p1, p2 = os.urandom(26), os.urandom(50), os.urandom(70)
        m1, m2, hh, ct = _c_handshake_vectors(i_s, r_s, i_e, r_e, pro, p1, p2)
        r_pk = x25519_keypair(r_s)[1]
        ini = HandshakeIK(True, pro, i_s, rs=r_pk, e_sk=i_e)
        rsp = HandshakeIK(False, pro, r_s, e_sk=r_e)
        assert ini.write_msg1(p1) == m1
        assert rsp.read_msg1(m1) == p1
        assert rsp.write_msg2(p2) == m2
        assert ini.read_msg2(m2) == p2
        tx, _, h = ini.split()
        assert h == hh
        assert tx.encrypt(b"", b"transport") == ct


def test_rekey_matches_noiseprotocol_definition():
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    k = os.urandom(32)
    c = CipherState(k)
    c.rekey()
    assert c.k == ChaCha20Poly1305(k).encrypt(b"\0" * 4 + b"\xff" * 8, bytes(32), b"")[:32]
