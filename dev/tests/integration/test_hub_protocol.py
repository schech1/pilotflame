"""Protocol & security tests against the real hub core (C, via ctypes). EMULATED – no hardware."""
from __future__ import annotations

import json
import time

import pytest

from hubsim import HubSim, Link, new_identity
from ghclient.proto import HubClient, Invite, b64u, unb64u, F_DATA
from ghclient.noise import x25519_keypair, NoiseError
from ghclient import proto

LOCAL, REMOTE = 0, 2  # local WebSocket, MQTT/Nostr relay


def make_invite(hub: HubSim, tok: bytes | None = None) -> Invite:
    from hashlib import sha256
    ed = hub.identity["ed_pk"]
    return Invite(addr="ws://test", transport="local", inst=sha256(b"Pilotflame-Instance-v1" + ed).digest()[:16],
                  x_pk=hub.identity["x_pk"], ed_pk=ed, tok=tok, name="TestHub")


def connect(hub, tr, conn, sk=None, name="c", tamper=None, inv=None):
    sk = sk or x25519_keypair()[0]
    inv = inv or make_invite(hub)
    chats = []
    link = Link(hub, tr, conn, lambda send: HubClient(inv, sk, send, on_chat=lambda f, m: chats.append((f, m)), name=name), tamper)
    link.client.connect()
    link.pump()
    link.chats = chats
    link.sk = sk
    return link


def all_pump(*links):
    for _ in range(10):
        if sum(l.pump() for l in links) == 0:
            return


def setup_group(hub):
    owner = connect(hub, LOCAL, 1, name="owner")
    owner.client.claim(hub.claim_code())
    owner.pump()
    assert owner.client.state.role == "owner"
    owner.client.send_json({"t": "invite", "ttl": 600})
    owner.pump()
    inv_msg = [e for e in owner.client.events if e.get("t") == "invite"][-1]
    friend = connect(hub, REMOTE, 7, name="friend")
    friend.client.join(unb64u(inv_msg["tok"]))
    friend.pump()
    assert friend.client.state.role == "member"
    return owner, friend, inv_msg


def lease_up(*links):
    for l in links:
        l.client.heartbeat()
    all_pump(*links)
    for l in links:
        assert l.client.check_lease()


# ------------------------------------------------------------------ tests

def test_claim_only_local_with_code():
    hub = HubSim()
    code = hub.claim_code()
    assert code and len(code) == 6
    remote = connect(hub, REMOTE, 3)
    remote.client.claim(code)
    remote.pump()
    assert remote.client.state.role == "guest"
    assert any(e.get("e") == "local_only" for e in remote.client.events)
    bad = connect(hub, LOCAL, 4)
    bad.client.claim("000000" if code != "000000" else "111111")
    bad.pump()
    assert bad.client.state.role == "guest"
    ok = connect(hub, LOCAL, 5)
    ok.client.claim(code)
    ok.pump()
    assert ok.client.state.role == "owner"
    assert hub.claim_code() is None


def test_claim_code_rotates_after_3_failures():
    hub = HubSim()
    code = hub.claim_code()
    l = connect(hub, LOCAL, 1)
    for _ in range(3):
        l.client.claim("999999" if code != "999999" else "888888")
        l.pump()
    assert hub.claim_code() != code


def test_invite_join_is_one_time_and_cert_valid():
    hub = HubSim()
    owner, friend, inv = setup_group(hub)
    assert friend.client.cert
    # reuse of the token by a third device fails
    third = connect(hub, REMOTE, 9)
    third.client.join(unb64u(inv["tok"]))
    third.pump()
    assert third.client.state.role == "guest"


def test_guest_cannot_use_member_functions():
    hub = HubSim()
    setup_group(hub)
    g = connect(hub, REMOTE, 20)
    for msg in ({"t": "lease", "c": b64u(b"x" * 16)}, {"t": "roster"}, {"t": "invite"},
                {"t": "fwd", "to": b64u(b"a" * 32), "k": "p2p", "d": "AA"}):
        g.client.send_json(msg)
        g.pump()
    errs = [e.get("e") for e in g.client.events if e.get("t") == "err"]
    assert errs and set(errs) == {"unauthorized"}
    assert not g.client.lease.valid()


def test_member_cannot_admin():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    friend.client.send_json({"t": "invite"})
    friend.pump()
    assert any(e.get("e") == "forbidden" for e in friend.client.events)


def test_e2e_chat_relay_hub_sees_only_ciphertext():
    hub = HubSim()
    seen = []

    def spy(direction, f):
        seen.append(f)
        return f
    owner = connect(hub, LOCAL, 1, name="owner", tamper=spy)
    owner.client.claim(hub.claim_code()); owner.pump()
    owner.client.send_json({"t": "invite"}); owner.pump()
    tok = [e for e in owner.client.events if e.get("t") == "invite"][-1]["tok"]
    friend = connect(hub, REMOTE, 2, name="friend", tamper=spy)
    friend.client.join(unb64u(tok)); friend.pump()
    lease_up(owner, friend)
    secret = "top secret 4711"
    owner.client.send_chat(friend.client.my_pk, secret)
    all_pump(owner, friend)
    assert friend.chats and friend.chats[-1][1]["body"] == secret
    friend.client.send_chat(owner.client.my_pk, "antwort")
    all_pump(owner, friend)
    assert owner.chats[-1][1]["body"] == "antwort"
    # what passed the relay never contains the plaintext
    assert all(secret.encode() not in f for f in seen)


def test_lease_replay_and_unknown_challenge_rejected():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    captured = []
    friend.tamper = lambda d, f: (captured.append(f) or f) if d == "down" else f
    friend.client.heartbeat()
    friend.pump()
    assert friend.client.check_lease()
    # second heartbeat; then replay the first (captured, still valid ciphertext) frame
    friend.client.heartbeat()
    friend.pump()
    seq_before = friend.client.lease.last_seq
    with pytest.raises(NoiseError):
        friend.client.on_frame(captured[0])     # Noise nonce already used -> rejected
    assert friend.client.lease.last_seq == seq_before


def test_lease_unknown_challenge_ignored():
    l = proto.Lease()
    c = l.challenge()
    assert not l.accept({"c": b64u(b"z" * 16), "boot": b64u(b"b" * 16), "seq": 1, "ttl": 15000}, b"b" * 16)
    assert l.accept({"c": c, "boot": b64u(b"b" * 16), "seq": 1, "ttl": 15000}, b"b" * 16)
    assert not l.accept({"c": c, "boot": b64u(b"b" * 16), "seq": 2, "ttl": 15000}, b"b" * 16)  # one-time


def test_lease_ttl_is_capped_and_measured_from_send(monkeypatch):
    clock = [1_000_000]
    monkeypatch.setattr(proto, "mono_ms", lambda: clock[0])
    l = proto.Lease()
    c = l.challenge()
    clock[0] += 12_000                                    # relay delays response by 12 s
    assert l.accept({"c": c, "boot": b64u(b"b" * 16), "seq": 1, "ttl": 999_999}, b"b" * 16)
    assert l.valid()
    clock[0] += 3_001                                     # 15 s after SENDING the challenge
    assert not l.valid()


def test_hub_offline_disables_sending_and_wipes_keys(monkeypatch):
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    owner.client.send_chat(friend.client.my_pk, "hi")
    all_pump(owner, friend)
    assert owner.client.peers and friend.client.peers
    # power loss: no more lease responses. Advance client clock past the lease.
    real = proto.mono_ms
    monkeypatch.setattr(proto, "mono_ms", lambda: real() + 16_000)
    with pytest.raises(PermissionError):
        owner.client.send_chat(friend.client.my_pk, "still there?")
    assert not owner.client.peers                         # session keys discarded
    assert not owner.client.state.online


def test_reboot_invalidates_sessions_and_boot_id_changes():
    ident = new_identity()
    hub1 = HubSim(identity=ident)
    owner, friend, _ = setup_group(hub1)
    lease_up(owner, friend)
    boot1 = hub1.boot_id()
    blob = hub1.persisted[-1]
    hub1.shutdown()
    hub2 = HubSim(identity=ident, members_blob=blob)       # stable identity mode
    assert hub2.boot_id() != boot1
    # old ciphertext session cannot continue on the new boot
    owner.hub = hub2
    owner.client.heartbeat()
    owner.pump()
    assert (LOCAL, 1) in hub2.closed or not hub2.out[(LOCAL, 1)]
    # a fresh handshake works and the client notices the new boot id
    o2 = connect(hub2, LOCAL, 11, sk=owner.sk)
    assert o2.client.state.role == "owner"
    assert o2.client.boot == hub2.boot_id()


def test_ephemeral_membership_mode_persists_nothing():
    hub = HubSim(stable=False)
    setup_group(hub)
    assert hub.persisted == []


def test_old_lease_from_previous_boot_rejected():
    l = proto.Lease()
    c = l.challenge()
    assert not l.accept({"c": c, "boot": b64u(b"OLD" + b"\0" * 13), "seq": 5, "ttl": 15000}, b"NEW" + b"\0" * 13)


def test_relay_cannot_forge_or_flip_frames():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)

    def flip(direction, f):
        if direction == "down" and f[0] == F_DATA:
            f = bytearray(f); f[-1] ^= 1; return bytes(f)
        return f
    friend.tamper = flip
    friend.client.heartbeat()
    with pytest.raises(NoiseError):
        friend.pump()
    assert not friend.client.lease.valid()


def test_hub_mitm_of_peer_key_detected():
    """A malicious hub relays a handshake from a different key than the roster says."""
    from ghclient.proto import PeerSession
    inst = b"i" * 16
    a_sk, a_pk = x25519_keypair()
    b_sk, b_pk = x25519_keypair()
    m_sk, m_pk = x25519_keypair()
    mallory_as_a = PeerSession(m_sk, b_pk, inst)
    bob_expects_a = PeerSession(b_sk, a_pk, inst)
    with pytest.raises(NoiseError):
        bob_expects_a.on_frame(mallory_as_a.start())


def test_revoke_member_closes_session_and_denies_reconnect():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    owner.client.send_json({"t": "revoke", "id": b64u(friend.client.my_pk)})
    all_pump(owner, friend)
    assert any(e.get("t") == "bye" for e in friend.client.events)
    again = connect(hub, REMOTE, 30, sk=friend.sk)
    assert again.client.state.role == "guest"


def test_join_bruteforce_lockout():
    hub = HubSim()
    setup_group(hub)
    g = connect(hub, REMOTE, 40)
    for _ in range(5):
        g.client.join(b"\x00" * 16); g.pump()
    g.client.join(b"\x01" * 16); g.pump()
    assert g.client.events[-1].get("e") == "locked"


def test_rate_limit_drops_flood():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    for _ in range(200):
        friend.client.send_json({"t": "ping"})
    friend.pump()
    pongs = sum(1 for e in friend.client.events if e.get("t") == "pong")
    assert pongs <= 45
    assert (REMOTE, 7) in hub.closed  # persistent flooding closes the session


def test_session_limit_and_guest_eviction():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    links = []
    for i in range(40):
        hub.tick(300)  # stay below handshake rate limit
        links.append(connect(hub, REMOTE, 100 + i))
        if i % 10 == 9:  # members keep heartbeating (every 3 s, like the app)
            owner.client.heartbeat(); friend.client.heartbeat()
            all_pump(owner, friend)
    # owner and friend (members) must never be evicted by guests
    owner.client.heartbeat(); friend.client.heartbeat()
    all_pump(owner, friend)
    assert owner.client.check_lease() and friend.client.check_lease()


def test_handshake_rate_limit():
    hub = HubSim()
    ok = 0
    for i in range(30):
        l = connect(hub, REMOTE, 500 + i)
        ok += l.client.tx is not None
    assert ok <= 9


def test_oversized_and_garbage_frames():
    hub = HubSim()
    hub.frame(REMOTE, 1, b"\x03" * 5000)
    assert (REMOTE, 1) in hub.closed
    hub.frame(REMOTE, 2, b"\x01\x02" + b"\x00" * 100)  # wrong version
    assert (REMOTE, 2) in hub.closed
    hub.frame(REMOTE, 3, b"\x01\x01" + b"\x00" * 10)   # short msg1
    assert (REMOTE, 3) in hub.closed


def test_idle_session_closed_after_missing_heartbeats():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    for _ in range(25):
        hub.tick(1000)
    assert (REMOTE, 7) in hub.closed and (LOCAL, 1) in hub.closed


def test_owner_cfg_local_only():
    hub = HubSim()
    owner, friend, inv = setup_group(hub)
    owner.client.send_json({"t": "cfg", "name": "x"}); owner.pump()
    assert hub.admin
    # same owner key over a relay is refused
    o2 = connect(hub, REMOTE, 60, sk=owner.sk)
    o2.client.send_json({"t": "cfg", "name": "y"}); o2.pump()
    assert any(e.get("e") == "local_only" for e in o2.client.events)
    assert len(hub.admin) == 1


def test_invite_uri_roundtrip_and_tamper_detection():
    hub = HubSim()
    inv = make_invite(hub, tok=b"t" * 16)
    assert Invite.from_uri(inv.to_uri()).x_pk == inv.x_pk
    bad = inv.to_uri().replace("i=" + b64u(inv.inst), "i=" + b64u(b"x" * 16))
    with pytest.raises(ValueError):
        Invite.from_uri(bad)


def test_authenticated_setup_claim_is_retryable_and_cannot_replace_owner():
    import ctypes as C
    hub = HubSim()
    claim = hub.lib.gh_hub_setup_claim
    claim.argtypes = [C.POINTER(C.c_uint8), C.c_char_p, C.c_char_p]
    claim.restype = C.c_int
    sk, pk = x25519_keypair()
    key = (C.c_uint8 * 32).from_buffer_copy(pk)
    code = hub.claim_code().encode()
    assert claim(key, b"bad", b"owner") == -1
    assert claim(key, code, b"owner") == 0
    assert hub.claim_code() is None
    assert claim(key, None, b"owner") == 0  # lost acknowledgement, same phone
    other = (C.c_uint8 * 32).from_buffer_copy(x25519_keypair()[1])
    assert claim(other, code, b"other") == -1
    owner = connect(hub, REMOTE, 17, sk=sk)
    owner.client.heartbeat()
    owner.pump()
    assert owner.client.state.role == "owner"
    assert owner.client.check_lease()


def test_parallel_handshake_does_not_evict_active_member():
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    probe = connect(hub, REMOTE, 23, sk=owner.sk)
    # A probe (or replayable HS1) must not evict an active session.
    assert (LOCAL, 1) not in hub.closed
    owner.client.heartbeat()
    owner.pump()
    assert owner.client.check_lease()
    # The new connection replaces the old one only after proving receipt of HS2.
    probe.client.heartbeat()
    probe.pump()
    assert (LOCAL, 1) in hub.closed
    assert probe.client.check_lease()


def test_headless_claim_needs_button_instead_of_code():
    hub = HubSim(headless=True)
    o = connect(hub, LOCAL, 1, name="owner")
    o.client.claim("")                                    # no display: no code to type
    o.pump()
    assert o.client.state.role != "owner"                 # refused without the button
    hub.button_pressed = True
    o.client.claim("")
    o.pump()
    assert o.client.state.role == "owner"


def test_board_with_display_ignores_presence():
    hub = HubSim()                                       # no presence callback
    o = connect(hub, LOCAL, 1, name="owner")
    o.client.claim("")
    o.pump()
    assert o.client.state.role != "owner"
