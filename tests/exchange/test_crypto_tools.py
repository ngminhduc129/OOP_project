"""Standalone operations use real sessions, historic keys and the shared audit log."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.services.exchange import Exchange

LOGIN = "login-secret-for-test"

KEY = b"test-protection-secret"
OTHER_KEY = b"separate-version-secret"


class Clock:
    def __init__(self):
        self.now = datetime(2030, 1, 1, tzinfo=UTC)

    def __call__(self):
        return self.now

    def advance(self, **kwargs):
        self.now += timedelta(**kwargs)


@pytest.fixture
def portal(tmp_path):
    clock = Clock()
    x = Exchange(tmp_path / "isolated.sqlite3", clock=clock)
    x.accounts.bootstrap_admin("admin", "Admin", LOGIN)
    return x, clock


def signup(exchange, account_id):
    exchange.accounts.register(account_id, account_id.title(), LOGIN)
    return exchange.accounts.login(account_id, LOGIN).token


def admin(exchange):
    return exchange.accounts.login("admin", LOGIN).token


def key(exchange, token, algo="ECC", password=KEY, days=365):
    return exchange.keys.generate(token, algo, password, password, days=days)


def pair(exchange, *, alice_algorithm="ECC", bob_algorithm="ECC", days=365):
    alice, bob = signup(exchange, "alice"), signup(exchange, "bobby")
    ak = key(exchange, alice, alice_algorithm, days=days)
    bk = key(exchange, bob, bob_algorithm, days=days)
    return alice, bob, ak, bk


@pytest.fixture(scope="module")
def users(tmp_path_factory):
    x = Exchange(tmp_path_factory.mktemp("standalone") / "test.sqlite3")
    x.accounts.bootstrap_admin("admin", "Admin", LOGIN)
    root = admin(x)
    return x, root, *pair(x, alice_algorithm="RSA")


@pytest.mark.parametrize("body", ["Chào bạn!".encode(), bytes(range(256)) * 128], ids=["short", "32KiB"])
@pytest.mark.parametrize(
    ("algo", "size"),
    [("AES", 16), ("AES", 24), ("AES", 32), ("CHACHA20", 32), ("RSA", 0), ("ECC", 0)],
)
def test_roundtrip(users, body, algo, size):
    x, root, a, b, *_ = users
    owner, token = ("alice", a) if algo == "RSA" else ("bobby", b)
    key = b"K" * size
    package = x.tools.encrypt(a, algo, body, key=key, recipient=owner)
    assert x.tools.decrypt(token, package, key=key, password=KEY) == body
    if size:
        with pytest.raises(CryptoException):
            x.tools.decrypt(b, package, key=b"X" * size)
    else:
        with pytest.raises(PermissionError):
            x.tools.decrypt(root, package, password=KEY)
        with pytest.raises(CryptoException):
            x.tools.decrypt(token, package, password=OTHER_KEY)
    meta = json.loads(package)
    meta["created_at"] = meta["created_at"][:19] + ".000001+00:00"
    with pytest.raises(CryptoException):
        x.tools.decrypt(token, json.dumps(meta), key=key, password=KEY)
    assert x.documents.list_sent(a) == [] and x.documents.list_inbox(b) == []


@pytest.mark.parametrize("body", [b"report", bytes(range(256))])
def test_detached_sign_and_verify(users, body):
    x, root, a, b, ak, bk = users
    for token, own, other in [(a, ak, bk), (b, bk, ak)]:
        sig = x.tools.sign(token, body, KEY)
        assert x.tools.verify(root, body, sig)
        assert x.tools.verify(root, body, sig, public_der=own.public_der)
        assert not x.tools.verify(root, body, sig, public_der=other.public_der)
        assert not x.tools.verify(root, body + b"!", sig)
        meta = json.loads(sig)
        meta["key_id"] = "0" * 32
        assert not x.tools.verify(root, body, json.dumps(meta), public_der=own.public_der)
        with pytest.raises(CryptoException):
            x.tools.verify(root, body, json.dumps(meta))
        with pytest.raises(CryptoException):
            x.tools.sign(token, body, OTHER_KEY)
    logs = x.audit.read_all(root)
    assert any(e.action == "tool_verify" and e.result == "invalid" for e in logs)
    assert KEY.decode() not in str(logs)
    assert sig not in str(logs)


def test_historical_recheck(portal):
    x, clock = portal
    root = admin(x)
    a, b, ak, bk = pair(x, days=1)
    sig = x.tools.sign(a, b"x", KEY)
    enc = x.tools.encrypt(a, "ECC", b"x", recipient="bobby")
    clock.advance(seconds=1)
    x.keys.replace(b, "RSA", OTHER_KEY, OTHER_KEY)
    assert x.tools.decrypt(b, enc, password=KEY) == b"x"
    clock.advance(days=2)
    a, b, root = [x.accounts.login(owner, LOGIN).token for owner in ("alice", "bobby", "admin")]
    with pytest.raises(KeyExpiredException):
        x.tools.sign(a, b"x", KEY)
    assert x.tools.verify(b, b"x", sig)
    x.keys.revoke(root, "alice", ak.id)
    x.keys.revoke(root, "bobby", bk.id)
    with pytest.raises(KeyRevokedException):
        x.tools.verify(b, b"x", sig)
    with pytest.raises(KeyRevokedException):
        x.tools.decrypt(b, enc, password=KEY)
    with pytest.raises(KeyRevokedException):
        x.tools.sign(a, b"x", KEY)
    x.accounts.set_status(root, "alice", False)
    with pytest.raises(PermissionError):
        x.tools.encrypt(a, "AES", b"x", key=bytes(16))


def test_size_algorithm_and_json(users):
    x, _, a, b, *_ = users
    with pytest.raises(CryptoException):
        x.tools.encrypt(a, "ECC", b"hello", recipient="alice")
    with pytest.raises(CryptoException):
        x.tools.encrypt(a, "AES", b"x" * 8388609, key=bytes(32))
    with pytest.raises(CryptoException):
        x.tools.encrypt(a, "CHACHA20", b"x", key=bytes(16))
    for invalid in ("{}", '{"field":2,"field":3}', "[]", "broken"):
        with pytest.raises(CryptoException):
            x.tools.decrypt(b, invalid)
        with pytest.raises(CryptoException):
            x.tools.verify(b, b"x", invalid)
