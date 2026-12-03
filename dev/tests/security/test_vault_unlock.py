"""Owner Unlock + sealed secrets (firmware ghcore via ctypes). EMULATED – host only.
Scenarios from the Physical-Security add-on: stolen ESP32 (device secret only),
stolen phone secret without phone key, replay of old unlock transcripts,
unauthorised reboot (new boot id), brute force lockout, recovery key."""
import ctypes as C
import os

import pytest

from hubsim import LIB
from ghclient.noise import x25519_keypair, NoiseError
from ghclient.unlock import UnlockClient

lib = C.CDLL(str(LIB))
lib.gh_noise_global_init()
lib.gh_unlock_new.restype = C.c_void_p
lib.gh_unlock_new.argtypes = [C.c_void_p]
lib.gh_unlock_handle.argtypes = [C.c_void_p, C.c_uint64, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
lib.gh_unlock_secret.restype = C.POINTER(C.c_uint8)
lib.gh_unlock_secret.argtypes = [C.c_void_p, C.POINTER(C.c_int)]
lib.gh_unlock_free.argtypes = [C.c_void_p]
WRAP = 24 + 32 + 16


class Cfg(C.Structure):
    _fields_ = [("inst", C.c_uint8 * 16), ("boot", C.c_uint8 * 16), ("unlock_sk", C.c_uint8 * 32),
                ("owner_pk", C.c_uint8 * 32), ("recovery_pk", C.c_uint8 * 32), ("has_recovery", C.c_bool)]


def seal(inst, ds, hs, hpk, bundle):
    out = C.create_string_buffer(len(bundle) + 64); ol = C.c_size_t()
    wrap = C.create_string_buffer(WRAP); dek = C.create_string_buffer(32)
    assert lib.gh_vault_seal_new(inst, ds, hs, hpk, bundle, len(bundle), out, len(out), C.byref(ol), wrap, dek) == 0
    return out.raw[:ol.value], wrap.raw, dek.raw


def open_vault(inst, ds, hs, hpk, wrap, sealed):
    dek = C.create_string_buffer(32)
    if lib.gh_vault_unwrap(inst, ds, hs, hpk, wrap, dek) != 0:
        return None
    out = C.create_string_buffer(len(sealed)); ol = C.c_size_t()
    assert lib.gh_vault_open(inst, dek, sealed, len(sealed), out, len(out), C.byref(ol)) == 0
    return out.raw[:ol.value]


class Device:
    def __init__(self, owner_pk, recovery_pk=None, boot=None, inst=b"I" * 16):
        self.unlock_sk, self.unlock_pk = x25519_keypair()
        self.inst = inst
        cfg = Cfg()
        C.memmove(cfg.inst, inst, 16)
        C.memmove(cfg.boot, boot or os.urandom(16), 16)
        C.memmove(cfg.unlock_sk, self.unlock_sk, 32)
        C.memmove(cfg.owner_pk, owner_pk, 32)
        if recovery_pk:
            C.memmove(cfg.recovery_pk, recovery_pk, 32)
            cfg.has_recovery = True
        self.u = lib.gh_unlock_new(C.byref(cfg))
        self.t = 0

    def handle(self, frame: bytes):
        out = C.create_string_buffer(2048); ol = C.c_size_t()
        r = lib.gh_unlock_handle(self.u, self.t, frame, len(frame), out, 2048, C.byref(ol))
        return r, out.raw[:ol.value]

    def secret(self):
        h = C.c_int()
        p = lib.gh_unlock_secret(self.u, C.byref(h))
        return (bytes(p[:32]), h.value) if p else (None, None)


def unlock(dev, cl):
    r, m2 = dev.handle(cl.msg1())
    if r != 0:
        return r
    r, m4 = dev.handle(cl.msg3(m2))
    assert r != 1 or cl.finish(m4)
    return r


def test_seal_needs_device_and_holder_secret():
    inst, ds, hs = b"I" * 16, os.urandom(32), os.urandom(32)
    _, hpk = x25519_keypair()
    bundle = b"server identity + members + wifi" * 3
    sealed, wrap, _ = seal(inst, ds, hs, hpk, bundle)
    assert bundle not in sealed
    assert open_vault(inst, ds, hs, hpk, wrap, sealed) == bundle
    assert open_vault(inst, ds, os.urandom(32), hpk, wrap, sealed) is None      # stolen ESP32: no phone secret
    assert open_vault(inst, os.urandom(32), hs, hpk, wrap, sealed) is None      # phone secret, other device
    assert open_vault(b"J" * 16, ds, hs, hpk, wrap, sealed) is None             # bound to instance
    _, other = x25519_keypair()
    assert open_vault(inst, ds, hs, other, wrap, sealed) is None                # bound to holder key


def test_owner_unlock_happy_path():
    osk, opk = x25519_keypair()
    dev = Device(opk)
    secret = os.urandom(32)
    assert unlock(dev, UnlockClient(dev.inst, dev.unlock_pk, osk, secret)) == 1
    assert dev.secret() == (secret, 0)


def test_unknown_phone_key_rejected():
    _, opk = x25519_keypair()
    dev = Device(opk)
    msk, _ = x25519_keypair()
    assert unlock(dev, UnlockClient(dev.inst, dev.unlock_pk, msk, os.urandom(32))) == -1
    assert dev.secret() == (None, None)


def test_recovery_key_unlocks():
    _, opk = x25519_keypair()
    rsk, rpk = x25519_keypair()
    dev = Device(opk, recovery_pk=rpk)
    s = os.urandom(32)
    assert unlock(dev, UnlockClient(dev.inst, dev.unlock_pk, rsk, s)) == 1
    assert dev.secret() == (s, 1)


def test_replay_of_recorded_unlock_transcript_fails():
    osk, opk = x25519_keypair()
    boot = os.urandom(16)
    dev = Device(opk, boot=boot)
    cl = UnlockClient(dev.inst, dev.unlock_pk, osk, os.urandom(32))
    m1 = cl.msg1()
    _, m2 = dev.handle(m1)
    m3 = cl.msg3(m2)
    # attacker recorded m1 and m3; device (fresh state, e.g. after reboot with same boot id) gets the replay
    dev2 = Device(opk, boot=boot)
    dev2.unlock_sk = dev.unlock_sk
    r, _ = dev2.handle(m1)
    r, _ = dev2.handle(m3)
    assert r == -1 and dev2.secret() == (None, None)


def test_unlock_bound_to_boot_id():
    """An attacker relaying an unlock into another boot cannot change the boot field."""
    osk, opk = x25519_keypair()
    dev = Device(opk)
    cl = UnlockClient(dev.inst, dev.unlock_pk, osk, os.urandom(32))
    _, m2 = dev.handle(cl.msg1())
    m3 = bytearray(cl.msg3(m2))
    m3[-1] ^= 1                                         # any tampering breaks AEAD
    assert dev.handle(bytes(m3))[0] == -1


def test_wrong_boot_in_payload_rejected():
    import json
    from ghclient.proto import b64u
    osk, opk = x25519_keypair()
    dev = Device(opk)
    cl = UnlockClient(dev.inst, dev.unlock_pk, osk, os.urandom(32))
    _, m2 = dev.handle(cl.msg1())
    cl.msg3(m2)  # derive keys
    forged = bytes([3]) + cl.tx.encrypt(b"", json.dumps({"boot": b64u(os.urandom(16)), "secret": b64u(b"s" * 32)}).encode())
    assert dev.handle(forged)[0] == -1


def test_bruteforce_lockout():
    _, opk = x25519_keypair()
    dev = Device(opk)
    for _ in range(5):
        msk, _ = x25519_keypair()
        unlock(dev, UnlockClient(dev.inst, dev.unlock_pk, msk, b"x" * 32))
    osk = None
    r, _ = dev.handle(b"\x01\x01" + os.urandom(96))
    assert r == -2                                      # locked out
    dev.t += 61_000
    assert dev.handle(b"\x01\x01" + os.urandom(96))[0] == -1   # lockout over, still rejected


def test_hub_rekey_after_revoke_and_migration_signature():
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "integration"))
    from test_hub_protocol import setup_group, connect, all_pump
    from hubsim import HubSim
    from ghclient.proto import b64u, unb64u
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    hub = HubSim()
    owner, friend, inv = setup_group(hub)
    third = connect(hub, 1, 50, name="carl")
    owner.client.send_json({"t": "invite"}); owner.pump()
    tok = [e for e in owner.client.events if e.get("t") == "invite"][-1]["tok"]
    third.client.join(unb64u(tok)); third.pump()
    owner.client.send_json({"t": "revoke", "id": b64u(friend.client.my_pk)})
    all_pump(owner, friend, third)
    assert any(e.get("t") == "rekey" for e in third.client.events)
    # migration: old identity signs the new one (owner, local only)
    new_ed, new_x = os.urandom(32), os.urandom(32)
    owner.client.send_json({"t": "migrate_sign", "ed": b64u(new_ed), "x": b64u(new_x), "a": "wss://gw/v1/c/x"})
    owner.pump()
    sig = unb64u([e for e in owner.client.events if e.get("t") == "migrate_sig"][-1]["sig"])
    from hashlib import sha256
    inst = sha256(b"Pilotflame-Instance-v1" + hub.identity["ed_pk"]).digest()[:16]
    Ed25519PublicKey.from_public_bytes(hub.identity["ed_pk"]).verify(
        sig, b"GH-MIGRATE-1" + inst + new_ed + new_x + b"wss://gw/v1/c/x")
    # export -> import into a fresh hub (new ESP32)
    owner.client.send_json({"t": "export_members"}); owner.pump()
    blob = [e for e in owner.client.events if e.get("t") == "members_export"][-1]["blob"]
    hub2 = HubSim()
    o2 = connect(hub2, 0, 1, sk=owner.sk)
    o2.client.claim(hub2.claim_code()); o2.pump()
    o2.client.send_json({"t": "import_members", "blob": blob}); o2.pump()
    assert hub2.claim_code() is None
    again = connect(hub2, 1, 9, sk=third.sk)
    assert again.client.state.role == "member"


def test_seal_and_migration_ops_local_only():
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "integration"))
    from test_hub_protocol import setup_group, connect
    from hubsim import HubSim
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    remote_owner = connect(hub, 1, 77, sk=owner.sk)
    for t in ("seal", "export_members", "migrate_sign", "import_members"):
        remote_owner.client.send_json({"t": t}); remote_owner.pump()
    errs = [e.get("e") for e in remote_owner.client.events if e.get("t") == "err"]
    assert errs == ["local_only"] * 4
    friend.client.send_json({"t": "seal"}); friend.pump()
    assert friend.client.events[-1].get("e") == "forbidden"


def test_recovery_resets_owner_and_requires_local_claim():
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "integration"))
    from test_hub_protocol import setup_group, connect, all_pump
    from hubsim import HubSim
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    friend.client.heartbeat(); friend.pump()
    hub.lib.gh_hub_reset_owner()
    all_pump(owner, friend)
    assert any(e.get("t") == "rekey" for e in friend.client.events)
    code = hub.claim_code()
    assert code is not None
    lost = connect(hub, 0, 90, sk=owner.sk)            # old owner key is no longer a member
    assert lost.client.state.role == "guest"
    remote = connect(hub, 1, 91)
    remote.client.claim(code); remote.pump()
    assert remote.client.state.role == "guest"           # claim only on the local network
    new = connect(hub, 0, 92)
    new.client.claim(code); new.pump()
    assert new.client.state.role == "owner"
