"""Actual firmware notification policy/validation on the host (no live pushes)."""
import ctypes as C
import pytest
from hubsim import LIB

lib = C.CDLL(str(LIB))


class Config(C.Structure):
    _fields_ = [("enabled", C.c_bool), ("url", C.c_char * 256), ("token", C.c_char * 160)]


class State(C.Structure):
    _fields_ = [("online", C.c_bool), ("pending", C.c_bool), ("boot_pending", C.c_bool), ("sent", C.c_bool),
                ("offline_since", C.c_uint64), ("next_attempt", C.c_uint64), ("last_sent", C.c_uint64), ("retries", C.c_uint)]


lib.gh_ntfy_config_valid.argtypes = [C.POINTER(Config)]
lib.gh_ntfy_config_valid.restype = C.c_bool
lib.gh_notify_init.argtypes = [C.POINTER(State), C.c_bool, C.c_bool, C.c_uint64]
lib.gh_notify_update.argtypes = [C.POINTER(State), C.c_bool, C.c_uint64]
lib.gh_notify_due.argtypes = [C.POINTER(State), C.c_uint64]
lib.gh_notify_due.restype = C.c_bool
lib.gh_notify_result.argtypes = [C.POINTER(State), C.c_bool, C.c_uint64]


def init(boot=True, online=False, now=0):
    s = State()
    lib.gh_notify_init(C.byref(s), boot, online, now)
    return s


def update(s, online, now): lib.gh_notify_update(C.byref(s), online, now)
def due(s, now): return lib.gh_notify_due(C.byref(s), now)
def result(s, success, now): lib.gh_notify_result(C.byref(s), success, now)


def test_boot_waits_for_unlock_reachability_and_stability_then_sends_once():
    s = init()
    assert not due(s, 600_000)  # locked / offline, irrespective of time
    update(s, True, 600_000)
    assert not due(s, 609_999)
    assert due(s, 610_000)
    result(s, True, 610_000)
    for now in (620_000, 900_000, 1_000_000):
        update(s, True, now)
        assert not due(s, now)


def test_outage_and_cooldown_deduplicate_repeated_network_events():
    s = init(online=True)
    result(s, True, 10_000)
    update(s, False, 20_000)
    update(s, False, 32_000)  # repeated offline event must not reset the clock
    update(s, True, 35_000)
    assert not due(s, 45_000)  # 60 s cooldown after last success
    assert due(s, 70_000)
    result(s, True, 70_000)
    update(s, False, 80_000)
    update(s, True, 94_999)  # brief flap < 15 s
    assert not due(s, 200_000)


def test_failed_push_retries_with_backoff_and_stops_while_offline():
    s = init(online=True)
    now = 10_000
    for delay in (30_000, 60_000, 120_000, 240_000, 300_000, 300_000):
        assert due(s, now)
        result(s, False, now)
        assert not due(s, now + delay - 1)
        now += delay
        assert due(s, now)
    update(s, False, now)
    assert not due(s, now + 600_000)
    update(s, True, now + 600_000)
    assert due(s, now + 610_000)
    result(s, True, now + 610_000)
    assert not due(s, now + 1_000_000)


def test_saving_configuration_does_not_send_a_return_notification():
    s = init(boot=False, online=True, now=600_000)
    assert not due(s, 900_000)
    update(s, False, 900_000)
    update(s, True, 920_000)
    assert due(s, 930_000)


@pytest.mark.parametrize("url,token,enabled,valid", [
    (b"", b"", False, True), (b"", b"", True, False),
    (b"https://ntfy.sh/a_random-Topic123", b"", True, True),
    (b"https://push.example.org:8443/topic", b"tk_secret", True, True),
    (b"http://ntfy.sh/topic", b"", True, False),
    (b"https://user:pass@ntfy.sh/topic", b"", True, False),
    (b"https://ntfy.sh/topic?token=secret", b"", True, False),
    (b"https://ntfy.sh/topic/json", b"", True, False),
    (b"https://ntfy.sh/app", b"", True, False),
    (b"https://ntfy.sh/topic", b"secret\r\nX-Header: injected", True, False),
    (b"https://ntfy.sh/topic", b"with space", True, False),
])
def test_notification_endpoint_and_token_validation(url, token, enabled, valid):
    assert lib.gh_ntfy_config_valid(C.byref(Config(enabled, url, token))) == valid


def test_subscription_endpoint_shared_only_with_authenticated_members():
    from test_hub_protocol import setup_group, connect, all_pump
    from hubsim import HubSim
    hub = HubSim()
    owner, friend, _ = setup_group(hub)
    url = b"https://ntfy.sh/random-subscription"
    hub.lib.gh_hub_set_ntfy.argtypes = [C.c_char_p]
    hub.lib.gh_hub_set_ntfy(url)
    all_pump(owner, friend)
    assert owner.client.events[-1]["ntfy"] == url.decode()
    assert friend.client.events[-1]["ntfy"] == url.decode()
    guest = connect(hub, 2, 987)
    guest.client.send_json({"t": "roster"}); guest.pump()
    assert guest.client.events[-1]["e"] == "unauthorized"
    friend.client.send_json({"t": "cfg", "ntfy": {"enabled": False}}); friend.pump()
    assert friend.client.events[-1]["e"] == "forbidden"
    hub.lib.gh_hub_set_ntfy(b"")
    all_pump(owner, friend)
    assert friend.client.events[-1]["ntfy"] == ""
