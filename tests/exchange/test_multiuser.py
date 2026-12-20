"""Acceptance checks traced one-to-one to the expanded plan TC37–TC56."""

import sqlite3
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization

from secure_messaging.entities.multiuser import InboxEntry, stamp
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.services.exchange import Exchange
from secure_messaging.services.messenger import SecureMessenger

LOGIN = "login-secret-for-test"
NEW_LOGIN = "new-login-secret"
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
    exchange = Exchange(tmp_path / "isolated.sqlite3", clock=clock)
    exchange.accounts.bootstrap_admin("admin", "Admin", LOGIN)
    return exchange, clock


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


def send(exchange, alice, recipient="bobby", body=b"noi dung", password=KEY):
    return exchange.documents.send(alice, recipient, "tai-lieu.txt", body, password)


def test_tc37_register_unique_login_and_no_plain_password(portal):
    x, clock = portal
    alice = signup(x, "alice")
    with pytest.raises(CryptoException):
        x.accounts.register("Alice", "Other", LOGIN)
    with pytest.raises(PermissionError):
        x.accounts.login("alice", "not-the-password")
    assert x.accounts.validate_session(alice).id == "alice"
    with x.database.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM account WHERE id='alice'").fetchone()[0] == 1
        encoded = conn.execute("SELECT password_hash FROM account WHERE id='alice'").fetchone()[0]
        assert len(encoded.split(":")[0]) == 32 and LOGIN not in encoded
        digest = conn.execute("SELECT token_hash FROM session").fetchone()[0]
        assert len(digest) == 64 and digest != alice
    clock.advance(hours=8)
    with pytest.raises(PermissionError):
        x.accounts.validate_session(alice)


def test_tc38_password_change_uses_current_password_and_confirmation(portal):
    x, _ = portal
    a = signup(x, "alice")
    with pytest.raises(PermissionError):
        x.accounts.change_password(a, "wrong", NEW_LOGIN, NEW_LOGIN)
    assert x.accounts.login("alice", LOGIN).account.id == "alice"
    with pytest.raises(CryptoException):
        x.accounts.change_password(a, LOGIN, NEW_LOGIN, "mismatch")
    x.accounts.change_password(a, LOGIN, NEW_LOGIN, NEW_LOGIN)
    with pytest.raises(PermissionError):
        x.accounts.login("alice", LOGIN)
    with pytest.raises(PermissionError):
        x.accounts.validate_session(a)
    assert x.accounts.login("alice", NEW_LOGIN).account.id == "alice"


def test_tc39_logout_invalidates_only_current_session(portal):
    x, _ = portal
    a = signup(x, "alice")
    second = x.accounts.login("alice", LOGIN).token
    x.accounts.logout(a)
    with pytest.raises(PermissionError):
        x.documents.list_inbox(a)
    assert x.documents.list_inbox(second) == []


def test_tc40_roles_account_status_and_no_escalation(portal):
    x, _ = portal
    root = admin(x)
    a = signup(x, "alice")
    b = signup(x, "bobby")
    with pytest.raises(PermissionError):
        x.accounts.assign_roles(a, "alice", ["admin"])
    with pytest.raises(PermissionError):
        x.accounts.set_status(a, "bobby", False)
    x.accounts.assign_roles(root, "alice", ["admin", "admin"])
    fresh = x.accounts.login("alice", LOGIN).token
    assert x.accounts.validate_session(fresh).roles == {"user", "admin"}
    assert {"view_audit", "assign_roles"} <= x.accounts.effective_permissions(fresh)
    with pytest.raises(PermissionError):
        x.accounts.validate_session(a)
    with pytest.raises(CryptoException, match="Vai trò không hợp lệ"):
        x.accounts.assign_roles(fresh, "bobby", ["role_manager"])
    assert x.accounts.validate_session(b).roles == {"user"}
    x.accounts.update_profile(root, "alice", "Alice Renamed")
    x.accounts.set_status(root, "alice", False)
    listed = {u.id: u for u in x.accounts.list_accounts(root)}
    assert not listed["alice"].active and listed["alice"].name == "Alice Renamed"
    assert listed["alice"].roles == {"user", "admin"}
    with pytest.raises(PermissionError):
        x.accounts.login("alice", LOGIN)


def test_tc41_first_key_atomic_and_encrypted_private(portal):
    x, _ = portal
    a = signup(x, "alice")
    v = key(x, a)
    with pytest.raises(CryptoException):
        key(x, a)
    with x.database.transaction() as conn:
        row = conn.execute("SELECT owner,encrypted_pem FROM key_version").fetchone()
        assert row["owner"] == "alice" and row["encrypted_pem"].startswith(
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
        )
        with pytest.raises(TypeError):
            serialization.load_pem_private_key(row["encrypted_pem"], None)
    assert x.keys.list_own(a) == [v]


def test_tc42_rotation_rolls_back_on_save_failure(portal, monkeypatch):
    x, clock = portal
    a = signup(x, "alice")
    old = key(x, a)
    activate = x.keys._versions.activate

    def broken(*args, **kwargs):
        activate(*args, **kwargs)
        raise sqlite3.OperationalError("synthetic write failure")

    clock.advance(seconds=1)
    with monkeypatch.context() as patch:
        patch.setattr(x.keys._versions, "activate", broken)
        with pytest.raises(CryptoException):
            x.keys.replace(a, "RSA", OTHER_KEY, OTHER_KEY)
    assert x.keys.list_own(a) == [old]
    new = x.keys.replace(a, "RSA", OTHER_KEY, OTHER_KEY)
    assert x.keys.list_own(a)[0] == new
    assert x.keys.list_own(a)[1].retired_at == stamp(clock())
    with x.database.transaction() as conn:
        assert (
            conn.execute("SELECT count(*) FROM key_version WHERE retired_at IS NULL").fetchone()[0]
            == 1
        )


def test_tc43_send_creates_one_encrypted_delivery_without_recipient_private_key(
    portal, monkeypatch
):
    x, _ = portal
    a, b, ak, bk = pair(x)
    original = x.keys._versions.encrypted_private

    def sender_only(conn, owner, key_id):
        assert owner == "alice"
        return original(conn, owner, key_id)

    with monkeypatch.context() as patch:
        patch.setattr(x.keys._versions, "encrypted_private", sender_only)
        tx = send(x, a, body=b"verifiable plaintext")
    assert tx.status == "SENT" and (tx.signing_key_id, tx.recipient_key_id) == (ak.id, bk.id)
    assert x.documents.list_inbox(b) == [InboxEntry(tx.id, tx.sender, tx.sent_at)]
    assert x.documents.list_sent(a) == [tx]
    with x.database.transaction() as conn:
        assert (
            b"verifiable plaintext"
            not in conn.execute("SELECT envelope FROM transfer").fetchone()[0]
        )


def test_tc44_historical_sender_public_key_not_private_or_new_key(portal, monkeypatch):
    x, clock = portal
    a, b, ak, _ = pair(x)
    tx = send(x, a)
    clock.advance(seconds=1)
    x.keys.replace(a, "RSA", OTHER_KEY, OTHER_KEY)
    original = x.keys._versions.encrypted_private

    def recipient_only(conn, owner, key_id):
        assert owner == "bobby"
        return original(conn, owner, key_id)

    monkeypatch.setattr(x.keys._versions, "encrypted_private", recipient_only)
    assert tx.signing_key_id == ak.id
    assert x.documents.receive(b, tx.id, KEY).content == b"noi dung"


def test_tc45_every_failure_one_outcome_no_envelope_and_precheck_before_sign(portal, monkeypatch):
    x, _ = portal
    root = admin(x)
    a, b, *_ = pair(x)
    signup(x, "carol")
    x.accounts.set_status(root, "bobby", False)
    calls = []
    original = SecureMessenger.sign

    def counted(self, *args, **kwargs):
        calls.append(True)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(SecureMessenger, "sign", counted)
    results = [send(x, a, recipient) for recipient in ("nobody", "bobby", "carol")]
    assert not calls
    x.accounts.set_status(root, "bobby", True)
    b = x.accounts.login("bobby", LOGIN).token
    results.append(send(x, a, password=b"wrong"))
    assert not calls
    assert [r.status for r in results] == ["FAILED"] * 4
    assert results[-1].reason == "signing_failed"
    assert set(results) == set(x.documents.list_sent(a))
    assert x.documents.list_inbox(b) == []
    with x.database.transaction() as conn:
        assert (
            conn.execute("SELECT count(*) FROM transfer WHERE envelope IS NOT NULL").fetchone()[0]
            == 0
        )


def test_tc46_recipient_decrypts_and_verifies_exact_bytes(portal):
    x, _ = portal
    a, b, *_ = pair(x)
    tx = send(x, a, body=b"document\x00\xff")
    doc = x.documents.receive(b, tx.id, KEY)
    assert (doc.name, doc.content) == ("tai-lieu.txt", b"document\x00\xff")


def test_tc47_invalid_signature_is_never_returned_after_decryption(portal, monkeypatch):
    x, _ = portal
    a, b, *_ = pair(x)
    sign = SecureMessenger.sign

    def bad_signature(self, *args, **kwargs):
        out = sign(self, *args, **kwargs)
        return replace(out, value=out.value[:-1] + bytes([out.value[-1] ^ 1]))

    with monkeypatch.context() as patch:
        patch.setattr(SecureMessenger, "sign", bad_signature)
        tx = send(x, a)
    assert tx.status == "SENT"
    with pytest.raises(CryptoException, match="Chữ ký không hợp lệ"):
        x.documents.receive(b, tx.id, KEY)


def test_tc48_owner_isolation_even_for_admin_and_before_decryption(portal, monkeypatch):
    x, _ = portal
    root = admin(x)
    a, b, *_ = pair(x)
    c = signup(x, "carol")
    tx = send(x, a)

    def unexpected(*args, **kwargs):
        pytest.fail("A cross-account request reached decryption/private key")

    monkeypatch.setattr(x.keys, "private_material", unexpected)
    for token in (c, root, a):
        assert x.documents.list_inbox(token) == []
        with pytest.raises(PermissionError):
            x.documents.receive(token, tx.id, KEY)
    assert x.documents.list_sent(c) == []
    assert x.documents.list_sent(root) == []
    assert x.documents.list_sent(b) == []
    assert x.documents.list_inbox(b) == [InboxEntry(tx.id, tx.sender, tx.sent_at)]


@pytest.mark.parametrize("revoked_owner", ["alice", "bobby"])
def test_tc49_expired_historical_allowed_revoked_blocked(portal, revoked_owner):
    x, clock = portal
    root = admin(x)
    a, b, ak, bk = pair(x, days=1)
    tx = send(x, a)
    clock.advance(days=2)
    a = x.accounts.login("alice", LOGIN).token
    b = x.accounts.login("bobby", LOGIN).token
    root = x.accounts.login("admin", LOGIN).token
    assert x.documents.receive(b, tx.id, KEY).content == b"noi dung"
    with x.database.transaction() as conn, pytest.raises(KeyExpiredException):
        x.keys.get_public_key(conn, "alice", purpose="sign")
    assert send(x, a).status == "FAILED"
    selected = ak if revoked_owner == "alice" else bk
    x.keys.revoke(root, revoked_owner, selected.id)
    with pytest.raises(KeyRevokedException):
        x.documents.receive(b, tx.id, KEY)


def test_tc50_passwords_for_signin_and_pkcs8_are_independent(portal):
    x, _ = portal
    a, b, *_ = pair(x)
    x.accounts.change_password(b, LOGIN, NEW_LOGIN, NEW_LOGIN)
    b = x.accounts.login("bobby", NEW_LOGIN).token
    tx = send(x, a)
    assert x.documents.receive(b, tx.id, KEY).content == b"noi dung"
    with pytest.raises(CryptoException):
        x.documents.receive(b, tx.id, NEW_LOGIN.encode())


def test_tc51_lock_and_unlock_never_restore_old_sessions(portal):
    x, _ = portal
    root = admin(x)
    a = signup(x, "alice")
    second = x.accounts.login("alice", LOGIN).token
    x.accounts.set_status(root, "alice", False)
    for token in (a, second):
        with pytest.raises(PermissionError):
            x.accounts.validate_session(token)
    x.accounts.set_status(root, "alice", True)
    for token in (a, second):
        with pytest.raises(PermissionError):
            x.accounts.validate_session(token)
    assert x.accounts.login("alice", LOGIN)


def test_tc52_role_change_invalidates_existing_sessions(portal):
    x, _ = portal
    root = admin(x)
    a = signup(x, "alice")
    x.accounts.assign_roles(root, "alice", ["admin"])
    with pytest.raises(PermissionError):
        x.audit.read_all(a)
    a = x.accounts.login("alice", LOGIN).token
    x.audit.read_all(a)
    assert any(
        (event.actor, event.action, event.result) == ("alice", "view_audit", "ok")
        for event in x.audit.read_all(a)
    )
    x.accounts.assign_roles(root, "alice", [])
    with pytest.raises(PermissionError):
        x.accounts.validate_session(a)
    with pytest.raises(PermissionError):
        x.audit.read_all(x.accounts.login("alice", LOGIN).token)


def test_tc53_recipient_key_changes_between_encryption_and_delivery(portal, monkeypatch):
    x, clock = portal
    a, b, *_ = pair(x)
    original = SecureMessenger.send

    def rotate(self, payload):
        envelope = original(self, payload)
        clock.advance(seconds=1)
        x.keys.replace(b, "RSA", OTHER_KEY, OTHER_KEY)
        return envelope

    with monkeypatch.context() as patch:
        patch.setattr(SecureMessenger, "send", rotate)
        failed = send(x, a)
    assert failed.status == "FAILED" and failed.reason == "delivery_recheck_or_write_failed"
    assert x.documents.list_inbox(b) == []
    successful = send(x, a)
    assert successful.status == "SENT"
    assert x.documents.list_sent(a) == [successful, failed]


@pytest.mark.parametrize("required_field", ["signing_key_id", "signing_format_version"])
def test_tc54_complete_metadata_and_reject_missing_fields(portal, monkeypatch, required_field):
    x, _ = portal
    a, b, ak, bk = pair(x)
    first = send(x, a)
    record = x.documents._documents.stage_outcome

    def missing_field(conn, transfer, envelope=None):
        if transfer.status == "SENT":
            transfer = replace(transfer, **{required_field: None})
        return record(conn, transfer, envelope)

    monkeypatch.setattr(x.documents._documents, "stage_outcome", missing_field)
    failed = send(x, a)
    assert first.id != failed.id and first.sender == "alice" and first.recipient == "bobby"
    assert first.sent_at and first.signing_key_id == ak.id and first.recipient_key_id == bk.id
    assert first.encryption_algorithm and first.signing_algorithm
    assert first.signing_format_version == 2
    assert failed.status == "FAILED" and failed.reason == "delivery_recheck_or_write_failed"
    assert failed.signing_key_id is None and failed.recipient_key_id is None
    assert failed.signing_algorithm is None and failed.encryption_algorithm is None
    assert failed.signing_format_version is None
    with x.database.transaction() as conn:
        row = conn.execute("SELECT envelope FROM transfer WHERE id=?", (failed.id,)).fetchone()
        assert row["envelope"] is None
    assert x.documents.list_inbox(b) == [InboxEntry(first.id, first.sender, first.sent_at)]
    assert {first, failed} == set(x.documents.list_sent(a))


def test_tc55_historical_recipient_version_and_no_fallback(portal, monkeypatch):
    x, clock = portal
    a, b, _, bk = pair(x)
    tx = send(x, a)
    clock.advance(seconds=1)
    current = x.keys.replace(b, "RSA", OTHER_KEY, OTHER_KEY)
    assert current.id != bk.id and x.documents.receive(b, tx.id, KEY).content == b"noi dung"
    with pytest.raises(CryptoException):
        x.documents.receive(b, tx.id, OTHER_KEY)
    original = x.keys._versions.get

    def missing(conn, owner, key_id):
        return None if key_id == bk.id else original(conn, owner, key_id)

    monkeypatch.setattr(x.keys._versions, "get", missing)
    with pytest.raises(CryptoException, match="phiên bản khóa lịch sử"):
        x.documents.receive(b, tx.id, KEY)


def test_tc56_mixed_rsa_ecc_and_algorithm_mismatch(portal):
    x, _ = portal
    a, b, *_ = pair(x, alice_algorithm="RSA", bob_algorithm="ECC")
    ab = send(x, a)
    ba = send(x, b, "alice")
    assert (ab.signing_algorithm, ab.encryption_algorithm) == ("RSA-PSS-SHA256", "ECC")
    assert (ba.signing_algorithm, ba.encryption_algorithm) == ("ECDSA-P256-SHA256", "RSA")
    assert x.documents.receive(b, ab.id, KEY).content == x.documents.receive(a, ba.id, KEY).content
    with x.database.transaction(write=True) as conn:
        conn.execute(
            "UPDATE transfer SET signing_algorithm=? WHERE id=?", ("ECDSA-P256-SHA256", ab.id)
        )
    with pytest.raises(CryptoException, match="không khớp"):
        x.documents.receive(b, ab.id, KEY)


def test_sender_session_invalidated_during_send_is_not_delivered(portal, monkeypatch):
    x, _ = portal
    root = admin(x)
    a, b, *_ = pair(x)
    original = SecureMessenger.send

    def lock_sender(self, payload):
        result = original(self, payload)
        x.accounts.set_status(root, "alice", False)
        return result

    monkeypatch.setattr(SecureMessenger, "send", lock_sender)
    tx = send(x, a)
    assert tx.status == "FAILED" and x.documents.list_inbox(b) == []
    with pytest.raises(PermissionError):
        x.documents.list_sent(a)


def test_signed_payload_binds_transfer_identity(portal, monkeypatch):
    x, _ = portal
    a, b, *_ = pair(x)
    # Replay just the first signature inside a correctly routed second envelope.
    # V2 also rejects swapping whole envelopes before it reaches verification.
    sign = SecureMessenger.sign
    signatures = []

    def replay(*args, **kwargs):
        if not signatures:
            signatures.append(sign(*args, **kwargs))
        return signatures[0]

    monkeypatch.setattr(SecureMessenger, "sign", replay)
    first, second = send(x, a), send(x, a)
    assert first.id != second.id and first.sent_at == second.sent_at
    assert x.documents.receive(b, first.id, KEY).content == b"noi dung"
    with pytest.raises(CryptoException, match="Chữ ký không hợp lệ"):
        x.documents.receive(b, second.id, KEY)
    with x.database.transaction(write=True) as conn:
        conn.execute(
            "UPDATE transfer SET envelope=(SELECT envelope FROM transfer WHERE id=?) WHERE id=?",
            (first.id, second.id),
        )
    with pytest.raises(CryptoException, match="Gói tài liệu không đúng định dạng"):
        x.documents.receive(b, second.id, KEY)


def test_uml03_session_keeps_creation_and_revocation_markers(tmp_path):
    import sqlite3

    from secure_messaging.services.access_service import token_hash

    path = tmp_path / "old-sessions.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE session (token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, "
            "expires TEXT NOT NULL)"
        )
    x = Exchange(path)
    x.accounts.bootstrap_admin("admin", "Admin", "session-test-password")
    login = x.accounts.login("admin", "session-test-password")
    assert login.created_at and login.is_valid(login.created_at)
    assert login.user_id == "admin"
    assert not login.revoke(login.created_at).is_valid(login.created_at)
    x.accounts.logout(login.token)
    with x.database.transaction() as conn:
        row = conn.execute(
            "SELECT created_at, revoked_at FROM session_lifecycle WHERE token_hash=?",
            (token_hash(login.token),),
        ).fetchone()
        assert conn.execute("SELECT COUNT(*) FROM session").fetchone()[0] == 0
        assert [col["name"] for col in conn.execute("PRAGMA table_info(session)")] == [
            "token_hash", "account_id", "expires"
        ]
    assert row["created_at"] == login.created_at
    assert row["revoked_at"] >= row["created_at"]
    with pytest.raises(PermissionError):
        x.accounts.validate_session(login.token)
