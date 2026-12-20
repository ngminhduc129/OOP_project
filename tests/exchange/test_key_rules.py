"""SD02/SD06: versioning, access checks and the SQLite audit boundary."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest

from secure_messaging.entities.keys import PrivateKey
from secure_messaging.entities.multiuser import stamp
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.services.access_service import ROLES, Permission
from secure_messaging.services.exchange import Exchange

LOGIN = "test-account-password"
KEY = b"test-private-password"


class Clock:
    now = datetime(2030, 1, 1, 10, 30, 0, 123456, tzinfo=UTC)

    def __call__(self):
        return self.now


@pytest.fixture
def portal(tmp_path):
    clock = Clock()
    x = Exchange(tmp_path / "keys.sqlite3", clock=clock)
    x.accounts.bootstrap_admin("admin", "Admin", LOGIN)
    x.accounts.register("alice", "Alice", LOGIN)
    admin = x.accounts.login("admin", LOGIN).token
    alice = x.accounts.login("alice", LOGIN).token
    return x, clock, admin, alice


def test_tc15_save_metadata_and_encrypted_material_separately(portal, monkeypatch):
    x, _, admin, alice = portal
    key = x.keys.generate(alice, "ECC", KEY, KEY)
    repo = x.keys._versions
    with x.database.transaction() as conn:
        assert repo.find_latest(conn, "alice") == repo.find(conn, "alice", key.id) == key
        assert repo.find(conn, "admin", key.id) is None
        with pytest.raises(CryptoException):
            repo.read_private(conn, "admin", key.id)
        pem = repo.read_private(conn, "alice", key.id)
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    with (
        x.database.transaction(write=True) as conn,
        pytest.raises(CryptoException, match="vừa thay đổi"),
    ):
        repo.save(conn, key, pem, expected_latest_id=None)
    pair = x.keys.unlock(key, pem, KEY)
    try:
        assert pair.public.export() == key.public_der
    finally:
        pair.private.wipe()

    def private_read(*args):
        pytest.fail("Public lookup accessed private material")

    monkeypatch.setattr(repo, "read_private", private_read)
    assert x.keys.lookup_public(admin, "Alice") == key


def test_tc16_revoke_keeps_history_with_actor_subject_time_and_result(portal):
    x, clock, admin, alice = portal
    x.keys.generate(alice, "ECC", KEY, KEY)
    clock.now += timedelta(minutes=5)
    key = x.keys.replace(alice, "ECC", KEY, KEY)
    old = x.keys.list_own(alice)[1]
    clock.now += timedelta(minutes=5)
    x.keys.revoke(admin, "Alice", key.id)
    with x.database.transaction() as conn:
        latest = x.keys._versions.find_latest(conn, "alice")
        assert latest == x.keys._versions.find(conn, "alice", key.id)
        assert latest.revoked and latest.revoked_at == latest.retired_at == stamp(clock())
        assert x.keys._versions.current(conn, "alice", at=stamp(clock())) is None
        assert x.keys._versions.find(conn, "alice", old.id) == old
        for purpose in ("sign", "encrypt", "verify", "decrypt"):
            with pytest.raises(KeyRevokedException):
                x.keys.resolve(conn, "alice", key.id, purpose=purpose, sent_at=key.starts)
    with pytest.raises(CryptoException):
        x.keys.revoke(admin, "alice", key.id)
    events = [e for e in x.audit.read_all(admin) if e.action == "revoke_key"]
    assert len(events) == 2 and events[0].result == "ok" and events[1].result != "ok"
    assert (events[0].actor, events[0].subject, events[0].at) == (
        "admin",
        f"alice:{key.id}",
        stamp(clock()),
    )


def test_tc24_denied_revoke_is_logged_without_changing_key(portal):
    x, _, admin, alice = portal
    key = x.keys.generate(alice, "ECC", KEY, KEY)
    with pytest.raises(PermissionError):
        x.keys.revoke(alice, "alice", key.id)
    assert x.keys.list_own(alice) == [key]
    events = [e for e in x.audit.read_all(admin) if e.action == "revoke_key"]
    assert [(e.actor, e.subject, e.result) for e in events] == [
        ("alice", f"alice:{key.id}", "denied")
    ]


def test_tc31_wrong_password_never_unlocks_private_material(portal):
    x, _, admin, alice = portal
    key = x.keys.generate(alice, "ECC", KEY, KEY)
    with x.database.transaction() as conn:
        pem = x.keys._private_reader.read_private(conn, "alice", key.id)
    with pytest.raises(CryptoException, match="Không mở được khóa riêng"):
        x.keys.unlock(key, pem, LOGIN.encode())
    package = x.tools.encrypt(admin, "ECC", b"document", recipient="alice")
    with pytest.raises(CryptoException, match="Không mở được khóa riêng"):
        x.tools.sign(alice, b"document", LOGIN.encode())
    with pytest.raises(CryptoException, match="Không mở được khóa riêng"):
        x.tools.decrypt(alice, package, password=LOGIN.encode())
    logs = str(x.audit.read_all(admin))
    assert all(secret not in logs for secret in (LOGIN, KEY.decode(), "PRIVATE KEY", alice))
    assert x.keys.list_own(alice) == [key]


@pytest.mark.parametrize("replace", [False, True])
def test_tc59_tc60_own_keys_required_before_any_key_read_or_generation(
    portal, monkeypatch, replace
):
    x, _, admin, alice = portal
    if replace:
        x.keys.generate(alice, "ECC", KEY, KEY)

    def unexpected(*args, **kwargs):
        pytest.fail("Denied operation reached key lookup, generation or persistence")

    monkeypatch.setitem(ROLES, "user", ROLES["user"] - {Permission.OWN_KEYS})
    monkeypatch.setattr(
        "secure_messaging.services.versioned_key_service.generate_key_pair", unexpected
    )
    for method in ("find_latest", "list_versions", "save"):
        monkeypatch.setattr(x.keys._versions, method, unexpected)
    with pytest.raises(PermissionError):
        (x.keys.replace if replace else x.keys.generate)(alice, "ECC", KEY, KEY)
    with pytest.raises(PermissionError):
        x.keys.list_own(alice)
    denied = [
        e.action for e in x.audit.read_all(admin) if e.actor == "alice" and e.result == "denied"
    ]
    assert denied == ["replace_key" if replace else "create_key", "list_own_keys"]


def test_tc60_lost_session_after_export_prevents_save_and_wipes_key(portal, monkeypatch):
    x, _, admin, alice = portal
    old = x.keys.generate(alice, "ECC", KEY, KEY)
    export = PrivateKey.export_encrypted
    generated = []

    def invalidate(key, password):
        pem = export(key, password)
        generated.append(key)
        x.accounts.logout(alice)
        return pem

    monkeypatch.setattr(PrivateKey, "export_encrypted", invalidate)
    with pytest.raises(PermissionError):
        x.keys.replace(alice, "ECC", KEY, KEY)
    with pytest.raises(CryptoException):
        generated[0]._get_material()
    assert x.keys.list_for_revocation(admin, "alice") == [old]
    events = [e for e in x.audit.read_all(admin) if e.action == "replace_key"]
    assert [(e.actor, e.result) for e in events] == [("alice", "denied")]


def test_tc62_revoked_latest_requires_replacement_and_does_not_reactivate(portal):
    x, _, admin, alice = portal
    old = x.keys.generate(alice, "ECC", KEY, KEY)
    x.keys.revoke(admin, "alice", old.id)
    with pytest.raises(KeyRevokedException):
        x.keys.lookup_public(admin, "alice")
    with pytest.raises(CryptoException, match="thay cặp khóa"):
        x.keys.generate(alice, "ECC", KEY, KEY)
    new = x.keys.replace(alice, "ECC", KEY, KEY)
    assert new.id != old.id and x.keys.lookup_public(admin, "alice") == new
    assert x.keys.list_own(alice)[1].revoked
    with x.database.transaction() as conn, pytest.raises(KeyRevokedException):
        x.keys.get_public_key(conn, "alice", old.id, purpose="verify", sent_at=old.starts)


def test_tc63_expired_latest_requires_replacement_and_preserves_old_document(portal):
    x, clock, admin, alice = portal
    old = x.keys.generate(alice, "ECC", KEY, KEY, days=1)
    x.keys.generate(admin, "ECC", KEY, KEY)
    tx = x.documents.send(admin, "alice", "old.txt", b"history", KEY)
    signed = x.documents.send(alice, "admin", "signed.txt", b"old signature", KEY)
    assert tx.status == "SENT" and tx.recipient_key_id == old.id
    clock.now += timedelta(days=2)
    alice = x.accounts.login("alice", LOGIN).token
    admin = x.accounts.login("admin", LOGIN).token
    with pytest.raises(KeyExpiredException):
        x.keys.lookup_public(alice, "alice")
    with pytest.raises(CryptoException, match="thay cặp khóa"):
        x.keys.generate(alice, "ECC", KEY, KEY)
    new = x.keys.replace(alice, "ECC", KEY, KEY)
    assert new.id != old.id and x.keys.lookup_public(alice, "alice") == new
    assert x.documents.receive(alice, tx.id, KEY).content == b"history"
    assert x.documents.receive(admin, signed.id, KEY).content == b"old signature"
    with x.database.transaction() as conn:
        for purpose in ("sign", "encrypt"):
            with pytest.raises(CryptoException):
                x.keys.resolve(conn, "alice", old.id, purpose=purpose)


def test_rotation_and_revocation_roll_back_when_success_audit_fails(portal):
    x, _, admin, alice = portal
    old = x.keys.generate(alice, "ECC", KEY, KEY)
    with x.database.transaction(write=True) as conn:
        conn.execute("""CREATE TRIGGER fail_key_log BEFORE INSERT ON exchange_audit
            WHEN NEW.action IN ('replace_key','revoke_key') AND NEW.result='ok'
            BEGIN SELECT RAISE(ABORT, 'audit failure'); END""")
    with pytest.raises(CryptoException):
        x.keys.replace(alice, "ECC", KEY, KEY)
    with pytest.raises(CryptoException):
        x.keys.revoke(admin, "alice", old.id)
    assert x.keys.list_own(alice) == [old]
    errors = [e for e in x.audit.read_all(admin) if e.action in {"replace_key", "revoke_key"}]
    assert len(errors) == 2 and all(e.result != "ok" for e in errors)


def test_only_one_competing_rotation_can_replace_the_same_latest_id(portal, monkeypatch):
    x, _, _, alice = portal
    old = x.keys.generate(alice, "ECC", KEY, KEY)
    both_ready = Barrier(2, timeout=10)
    export = PrivateKey.export_encrypted

    def synchronized_export(key, password):
        pem = export(key, password)
        both_ready.wait()
        return pem

    monkeypatch.setattr(PrivateKey, "export_encrypted", synchronized_export)
    with ThreadPoolExecutor(max_workers=2) as workers:
        jobs = [workers.submit(x.keys.replace, alice, "ECC", KEY, KEY) for _ in range(2)]
    winners = [job.result() for job in jobs if job.exception() is None]
    failures = [job.exception() for job in jobs if job.exception() is not None]
    assert len(winners) == len(failures) == 1
    assert isinstance(failures[0], CryptoException) and "vừa thay đổi" in str(failures[0])
    versions = x.keys.list_own(alice)
    assert len(versions) == 2 and versions[0] == winners[0] and versions[1].id == old.id

@pytest.mark.parametrize("rotate", [False, True])
def test_t70_recheck_own_keys_immediately_before_version_write(portal, monkeypatch, rotate):
    x, _, _, token = portal
    if rotate:
        x.keys.generate(token, "ECC", KEY, KEY)
    before = x.keys.list_own(token)
    checks = []
    original = x.access.require_permission

    def lose_grant(conn, session, permission):
        if permission == Permission.OWN_KEYS:
            checks.append(conn.in_transaction)
            if len(checks) == 2:
                raise PermissionError("grant changed")
        return original(conn, session, permission)

    with monkeypatch.context() as patch:
        patch.setattr(x.access, "require_permission", lose_grant)
        patch.setattr(x.keys._versions, "save", lambda *a, **kw: pytest.fail("unauthorized save"))
        with pytest.raises(PermissionError, match="grant changed"):
            (x.keys.replace if rotate else x.keys.generate)(token, "ECC", KEY, KEY)
    assert checks == [True, True]
    assert x.keys.list_own(token) == before
