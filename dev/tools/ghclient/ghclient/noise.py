"""Noise_IK_25519_ChaChaPoly_SHA256 (Noise spec rev. 34) on top of `cryptography`.

Reference-client implementation. Cross-checked against the independent
`noiseprotocol` package and against the firmware C implementation
(dev/tests/security/test_noise_interop.py).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

PROTOCOL_NAME = b"Noise_IK_25519_ChaChaPoly_SHA256"
TAGLEN = 16
MAX_NONCE = 2**64 - 1


class NoiseError(Exception):
    pass


def x25519_keypair(sk: bytes | None = None) -> tuple[bytes, bytes]:
    priv = X25519PrivateKey.from_private_bytes(sk) if sk else X25519PrivateKey.generate()
    sk_b = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())
    pk_b = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk_b, pk_b


def _dh(sk: bytes, pk: bytes) -> bytes:
    out = X25519PrivateKey.from_private_bytes(bytes(sk)).exchange(X25519PublicKey.from_public_bytes(bytes(pk)))
    if out == bytes(32):
        raise NoiseError("low-order point")
    return out


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _hkdf2(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    temp = _hmac(ck, ikm)
    o1 = _hmac(temp, b"\x01")
    o2 = _hmac(temp, o1 + b"\x02")
    return o1, o2


def _nonce(n: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack("<Q", n)


class CipherState:
    def __init__(self, k: bytes | None = None):
        self.k = k
        self.n = 0

    def has_key(self) -> bool:
        return self.k is not None

    def encrypt(self, ad: bytes, pt: bytes) -> bytes:
        if self.k is None:
            return pt
        if self.n >= MAX_NONCE:
            raise NoiseError("nonce exhausted")
        ct = ChaCha20Poly1305(self.k).encrypt(_nonce(self.n), pt, ad)
        self.n += 1
        return ct

    def decrypt(self, ad: bytes, ct: bytes) -> bytes:
        if self.k is None:
            return ct
        if self.n >= MAX_NONCE:
            raise NoiseError("nonce exhausted")
        try:
            pt = ChaCha20Poly1305(self.k).decrypt(_nonce(self.n), ct, ad)
        except Exception as e:  # InvalidTag
            raise NoiseError("decrypt failed") from e
        self.n += 1
        return pt

    def rekey(self) -> None:
        self.k = ChaCha20Poly1305(self.k).encrypt(_nonce(MAX_NONCE), bytes(32), b"")[:32]

    def wipe(self) -> None:
        self.k = None
        self.n = 0


class HandshakeIK:
    """Pattern IK:  <- s  ...  -> e, es, s, ss   <- e, ee, se"""

    def __init__(self, initiator: bool, prologue: bytes, s_sk: bytes, rs: bytes | None = None,
                 e_sk: bytes | None = None):
        if initiator and rs is None:
            raise NoiseError("initiator needs responder static key")
        self.initiator = initiator
        self.h = PROTOCOL_NAME  # len == 32
        self.ck = self.h
        self.cs = CipherState()
        self.s_sk, self.s_pk = x25519_keypair(s_sk)
        self._e_fixed = e_sk
        self.e_sk = self.e_pk = None
        self.rs = rs
        self.re = None
        self._mix_hash(prologue)
        self._mix_hash(rs if initiator else self.s_pk)
        self.done = False

    # symmetric state
    def _mix_hash(self, data: bytes) -> None:
        self.h = hashlib.sha256(self.h + data).digest()

    def _mix_key(self, ikm: bytes) -> None:
        self.ck, tk = _hkdf2(self.ck, ikm)
        self.cs = CipherState(tk)

    def _enc_hash(self, pt: bytes) -> bytes:
        ct = self.cs.encrypt(self.h, pt)
        self._mix_hash(ct)
        return ct

    def _dec_hash(self, ct: bytes) -> bytes:
        pt = self.cs.decrypt(self.h, ct)
        self._mix_hash(ct)
        return pt

    def _gen_e(self) -> None:
        self.e_sk, self.e_pk = x25519_keypair(self._e_fixed)

    # messages
    def write_msg1(self, payload: bytes = b"") -> bytes:
        assert self.initiator
        self._gen_e()
        out = self.e_pk
        self._mix_hash(self.e_pk)
        self._mix_key(_dh(self.e_sk, self.rs))
        out += self._enc_hash(self.s_pk)
        self._mix_key(_dh(self.s_sk, self.rs))
        out += self._enc_hash(payload)
        return out

    def read_msg1(self, msg: bytes) -> bytes:
        assert not self.initiator
        msg = bytes(msg)
        if len(msg) < 96:
            raise NoiseError("short msg1")
        self.re = msg[:32]
        self._mix_hash(self.re)
        self._mix_key(_dh(self.s_sk, self.re))
        self.rs = self._dec_hash(msg[32:80])
        self._mix_key(_dh(self.s_sk, self.rs))
        return self._dec_hash(msg[80:])

    def write_msg2(self, payload: bytes = b"") -> bytes:
        assert not self.initiator
        self._gen_e()
        out = self.e_pk
        self._mix_hash(self.e_pk)
        self._mix_key(_dh(self.e_sk, self.re))
        self._mix_key(_dh(self.e_sk, self.rs))
        out += self._enc_hash(payload)
        self.done = True
        return out

    def read_msg2(self, msg: bytes) -> bytes:
        assert self.initiator
        msg = bytes(msg)
        if len(msg) < 48:
            raise NoiseError("short msg2")
        self.re = msg[:32]
        self._mix_hash(self.re)
        self._mix_key(_dh(self.e_sk, self.re))
        self._mix_key(_dh(self.s_sk, self.re))
        pt = self._dec_hash(msg[32:])
        self.done = True
        return pt

    def split(self) -> tuple[CipherState, CipherState, bytes]:
        """Returns (send, recv, handshake_hash)."""
        k1, k2 = _hkdf2(self.ck, b"")
        c1, c2 = CipherState(k1), CipherState(k2)
        hh = self.h
        self.s_sk = self.e_sk = None
        self.ck = None
        return (c1, c2, hh) if self.initiator else (c2, c1, hh)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)
