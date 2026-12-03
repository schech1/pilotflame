"""Offline mailbox in the real hub core (C, via ctypes): prekeys are handed out
once, queued ciphertext is delivered with the recipient's next lease, and
revocation, expiry and limits drop it. EMULATED – no hardware."""
from __future__ import annotations

from test_hub_protocol import LOCAL, REMOTE, connect, lease_up, setup_group, all_pump
from hubsim import HubSim
from ghclient.proto import b64u


def mailbox_hub() -> HubSim:
    """Hub with the owner's group rule "offline messages" switched on."""
    hub = HubSim()
    hub.lib.gh_hub_set_mailbox(True)
    return hub


def events(link, t):
    return [e for e in link.client.events if e.get("t") == t]


def test_prekey_once_and_delivery_on_next_lease():
    hub = mailbox_hub()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    friend_id = b64u(friend.client.my_pk)
    keys = [b64u(bytes([i]) * 32) for i in range(1, 4)]
    friend.client.send_json({"t": "prekeys", "k": keys}); friend.pump()
    assert events(friend, "prekeys_ok")[-1]["n"] == 3

    # each prekey is handed out exactly once, then none are left
    got = []
    for _ in range(4):
        owner.client.send_json({"t": "prekey", "for": friend_id}); owner.pump()
        got.append(events(owner, "prekey")[-1].get("k"))
    assert sorted(g for g in got if g) == sorted(keys) and got[-1] is None

    # friend goes offline; owner queues opaque ciphertext
    hub.close(REMOTE, 7)
    owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"}); owner.pump()
    assert events(owner, "mbox_ok")[-1]["queued"] is True

    # friend returns: nothing before a lease, delivery with the lease
    back = connect(hub, REMOTE, 8, sk=friend.sk, name="friend")
    assert not events(back, "mbox")
    lease_up(back)
    msgs = events(back, "mbox")
    assert len(msgs) == 1 and msgs[0]["d"] == "QUJD" and msgs[0]["from"] == b64u(owner.client.my_pk)
    # delivered once only
    lease_up(back)
    assert len(events(back, "mbox")) == 1


def test_revocation_drops_queue_and_limits_hold():
    hub = mailbox_hub()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    friend_id = b64u(friend.client.my_pk)
    hub.close(REMOTE, 7)
    for _ in range(12):
        owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"})
    owner.pump()
    assert len(events(owner, "mbox_ok")) == 10           # per-recipient limit
    assert any(e.get("e") == "mbox_full" for e in owner.client.events)
    owner.client.send_json({"t": "revoke", "id": friend_id}); owner.pump()
    back = connect(hub, REMOTE, 9, sk=friend.sk, name="friend")
    back.client.heartbeat(); all_pump(back)
    assert not events(back, "mbox")                       # removed member gets nothing


def test_queue_expires_and_rejects_garbage():
    hub = mailbox_hub()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    friend_id = b64u(friend.client.my_pk)
    hub.close(REMOTE, 7)
    owner.client.send_json({"t": "mbox", "to": friend_id, "d": "not base64!"}); owner.pump()
    assert events(owner, "err")[-1]["e"] == "bad_mbox"
    owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"}); owner.pump()
    hub.tick(25 * 3600 * 1000)                            # past the 24 h lifetime
    back = connect(hub, REMOTE, 10, sk=friend.sk, name="friend")
    lease_up(back)
    assert not events(back, "mbox")


def test_failed_handover_keeps_message_and_paces_burst():
    """Relay send queue full while the recipient returns: the message must stay
    queued (it used to be freed before the send), and delivery is paced."""
    hub = mailbox_hub()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    friend_id = b64u(friend.client.my_pk)
    hub.close(REMOTE, 7)
    for i in range(3):
        owner.client.send_json({"t": "mbox", "to": friend_id, "d": f"TVNH{i}"}); owner.pump()
    assert all(e["queued"] for e in events(owner, "mbox_ok"))

    back = connect(hub, REMOTE, 8, sk=friend.sk, name="friend")
    hub.fail_plan = [False, True]  # lease goes out, first mailbox frame is refused
    back.client.heartbeat()
    all_pump(back)
    assert (REMOTE, 8) in hub.closed and not events(back, "mbox")
    hub.fail_plan = None

    # reconnect: everything still there, at most 2 per lease, in order
    again = connect(hub, REMOTE, 9, sk=friend.sk, name="friend")
    lease_up(again)
    first = [m["d"] for m in events(again, "mbox")]
    assert len(first) == 2
    lease_up(again)
    got = [m["d"] for m in events(again, "mbox")]
    assert got == ["TVNH0", "TVNH1", "TVNH2"]


def test_rule_off_rejects_and_switching_off_drops_queue():
    hub = HubSim()  # default: offline messages off
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    friend_id = b64u(friend.client.my_pk)
    owner.client.send_json({"t": "roster"}); owner.pump()
    assert events(owner, "roster")[-1]["mbox"] is False
    friend.client.send_json({"t": "prekeys", "k": [b64u(b"\x01" * 32)]}); friend.pump()
    owner.client.send_json({"t": "prekey", "for": friend_id}); owner.pump()
    owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"}); owner.pump()
    assert not events(friend, "prekeys_ok") and not events(owner, "prekey") and not events(owner, "mbox_ok")
    assert sum(e.get("e") == "mbox_off" for e in owner.client.events) == 2

    # owner turns it on: members learn it from the roster, queueing works
    hub.lib.gh_hub_set_mailbox(True)
    all_pump(owner, friend)
    assert events(owner, "roster")[-1]["mbox"] is True
    hub.close(REMOTE, 7)
    owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"}); owner.pump()
    assert events(owner, "mbox_ok")[-1]["queued"] is True

    # and off again: whatever waited is gone
    hub.lib.gh_hub_set_mailbox(False)
    back = connect(hub, REMOTE, 8, sk=friend.sk, name="friend")
    lease_up(back)
    assert not events(back, "mbox")


def a_minute_later(hub, *links):
    for _ in range(31):
        hub.tick(2_000)
        for l in links:
            l.client.heartbeat(); l.pump()


def test_push_is_generic_rate_limited_and_cleared_on_revoke():
    hub = mailbox_hub()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    friend_id = b64u(friend.client.my_pk)
    topic = "https://ntfy.sh/gh-" + "a1" * 16
    for bad in ["http://ntfy.sh/gh-" + "a1" * 16, "https://ntfy.sh/news", "https://ntfy.sh/gh-short",
                "https://user@ntfy.sh/gh-" + "a1" * 16, "https://ntfy.sh/gh-" + "a1" * 16 + "?x=1"]:
        friend.client.send_json({"t": "push", "url": bad}); friend.pump()
    assert sum(e.get("e") == "bad_push" for e in friend.client.events) == 5
    friend.client.send_json({"t": "push", "url": topic}); friend.pump()
    assert events(friend, "push_ok")

    # friend is away: a queued message triggers one push, carrying nothing but the topic
    hub.close(REMOTE, 7)
    for _ in range(3):
        owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"})
    owner.pump()
    assert hub.pushes == [topic]                       # one per minute, however many messages
    a_minute_later(hub, owner)
    owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"}); owner.pump()
    assert hub.pushes == [topic, topic]

    # removed member: the hub forgets the topic
    owner.client.send_json({"t": "revoke", "id": friend_id}); owner.pump()
    a_minute_later(hub, owner)
    owner.client.send_json({"t": "mbox", "to": friend_id, "d": "QUJD"}); owner.pump()
    assert hub.pushes == [topic, topic]


def test_no_push_when_delivered_directly():
    hub = mailbox_hub()
    owner, friend, _ = setup_group(hub)
    lease_up(owner, friend)
    friend.client.send_json({"t": "push", "url": "https://ntfy.sh/gh-" + "b2" * 16}); friend.pump()
    owner.client.send_json({"t": "mbox", "to": b64u(friend.client.my_pk), "d": "QUJD"}); owner.pump()
    assert events(owner, "mbox_ok")[-1]["queued"] is False and hub.pushes == []
