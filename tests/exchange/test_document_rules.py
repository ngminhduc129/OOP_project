"""Document permissions, per-operation cryptography and SQLite commit boundaries."""

import json
from base64 import b64encode
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from shutil import copyfile
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding

from secure_messaging.entities.cipher_type import CipherType
from secure_messaging.entities.keys import VerificationKey
from secure_messaging.entities.multiuser import InboxEntry, sent_stamp
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import SqliteUnitOfWork
from secure_messaging.services.access_service import ROLES, Permission
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
from secure_messaging.services.exchange import Exchange
from secure_messaging.services.messenger import SecureMessenger

LOGIN = "document-test-login"
PASSWORD = b"document-test-key"
CONTENT = b"private content not for metadata"
FILENAME = "sensitive-name.txt"


@pytest.fixture(scope="module")
def seed(tmp_path_factory):
    exchange = Exchange(tmp_path_factory.mktemp("doc-seed") / "seed.sqlite3")
    exchange.accounts.bootstrap_admin("admin", "Admin", LOGIN)
    for owner in ("alice", "bob", "carol"):
        exchange.accounts.register(owner, owner.title(), LOGIN)
    sessions = {
        owner: exchange.accounts.login(owner, LOGIN).token
        for owner in ("admin", "alice", "bob", "carol")
    }
    exchange.keys.generate(sessions["alice"], "RSA", PASSWORD, PASSWORD)
    exchange.keys.generate(sessions["bob"], "ECC", PASSWORD, PASSWORD)
    return exchange.database.path, sessions


@pytest.fixture
def portal(tmp_path, seed):
    path, sessions = seed
    # All seed transactions have closed. Each test gets independent keys and session state.
    return Exchange(copyfile(path, tmp_path / "test.sqlite3")), sessions


def send(exchange, sessions, recipient="bob"):
    return exchange.documents.send(sessions["alice"], recipient, FILENAME, CONTENT, PASSWORD)


def events(exchange, action):
    with exchange.database.transaction() as conn:
        return [
            tuple(row)
            for row in conn.execute(
                "SELECT actor,subject,result FROM exchange_audit WHERE action=? ORDER BY seq",
                (action,),
            )
        ]


@pytest.mark.parametrize(
    "sender,receiver,profile", [("alice", "bob", "RSA-PSS"), ("bob", "alice", "ECDSA")]
)
def test_pre_migration_database_can_still_open_v1_documents(portal, sender, receiver, profile):
    x, sessions = portal
    # Construct the old header and signature independently of the new codec and signers.
    identity = uuid4().hex
    at = datetime.now(UTC).isoformat(timespec="microseconds")
    with x.database.transaction(write=True) as conn:
        # Only this disposable seed copy is changed; V1 has no format column or related CHECK.
        conn.execute("DROP TABLE transfer")
        conn.execute(
            """CREATE TABLE transfer (
                   id TEXT PRIMARY KEY, sender TEXT NOT NULL REFERENCES account(id),
                   recipient TEXT NOT NULL, sent_at TEXT NOT NULL, status TEXT NOT NULL,
                   signing_key_id TEXT REFERENCES key_version(id),
                   recipient_key_id TEXT REFERENCES key_version(id), signing_algorithm TEXT,
                   encryption_algorithm TEXT, reason TEXT, envelope BLOB,
                   CHECK ((status='SENT' AND signing_key_id IS NOT NULL
                           AND recipient_key_id IS NOT NULL AND signing_algorithm IS NOT NULL
                           AND encryption_algorithm IS NOT NULL
                           AND reason IS NULL AND envelope IS NOT NULL)
                          OR (status='FAILED' AND reason IS NOT NULL AND envelope IS NULL))
               )"""
        )
        conn.execute("ALTER TABLE key_version DROP COLUMN revoked_at")
        conn.execute("ALTER TABLE exchange_audit DROP COLUMN reason")
        signer = conn.execute(
            "SELECT id,encrypted_pem FROM key_version WHERE owner=?", (sender,)
        ).fetchone()
        recipient = conn.execute(
            "SELECT id,algorithm,public_der FROM key_version WHERE owner=?", (receiver,)
        ).fetchone()
        header = json.dumps(
            {
                "v": 1,
                "id": identity,
                "sender": sender,
                "recipient": receiver,
                "at": at,
                "signature_key": signer["id"],
                "encryption_key": recipient["id"],
                "sign": profile,
                "encrypt": recipient["algorithm"],
                "name": FILENAME,
                "size": len(CONTENT),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        raw = b"CryptoLab/Document/v1\0" + len(header).to_bytes(4, "big") + header + CONTENT
        key = serialization.load_pem_private_key(signer["encrypted_pem"], PASSWORD)
        if profile == "RSA-PSS":
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            signature = key.sign(raw, pss, hashes.SHA256())
        else:
            signature = key.sign(raw, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        payload = json.dumps(
            {
                "v": 1,
                "name": FILENAME,
                "body": b64encode(CONTENT).decode(),
                "signature": b64encode(signature).decode(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        cipher = CipherFactory.create_asymmetric(
            CipherType(recipient["algorithm"]), VerificationKey(recipient["public_der"])
        )
        conn.execute(
            """INSERT INTO transfer(id,sender,recipient,sent_at,status,signing_key_id,
               recipient_key_id,signing_algorithm,encryption_algorithm,envelope)
               VALUES(?,?,?,?,'SENT',?,?,?,?,?)""",
            (
                identity,
                sender,
                receiver,
                at,
                signer["id"],
                recipient["id"],
                profile,
                recipient["algorithm"],
                cipher.encrypt(payload),
            ),
        )

    upgraded = Exchange(x.database.path)
    history = upgraded.documents.list_sent(sessions[sender])
    assert len(history) == 1 and history[0].signing_format_version == 1
    doc = upgraded.documents.receive(sessions[receiver], identity, PASSWORD)
    assert (doc.name, doc.content) == (FILENAME, CONTENT)
    current = send(upgraded, sessions)
    assert current.status == "SENT" and current.signing_format_version == 2
    assert upgraded.documents.receive(sessions[receiver], identity, PASSWORD) == doc


def test_tc23_each_crypto_step_emits_one_metadata_event(portal):
    x, sessions = portal
    tx = send(x, sessions)
    assert tx.status == "SENT"
    assert x.documents.receive(sessions["bob"], tx.id, PASSWORD).content == CONTENT
    for action, actor, algorithm in (
        ("sign", "alice", "RSA-PSS-SHA256"),
        ("encrypt", "alice", "ECC"),
        ("decrypt", "bob", "ECC"),
        ("verify", "bob", "RSA-PSS-SHA256"),
    ):
        assert events(x, action) == [(actor, algorithm, "ok")]
    assert events(x, "send_document") == [("alice", tx.id, "ok")]
    assert events(x, "receive_document") == [("bob", tx.id, "ok")]
    log = str(x.audit.read_all(sessions["admin"]))
    for private in (
        LOGIN,
        PASSWORD.decode(),
        CONTENT.decode(),
        FILENAME,
        "PRIVATE KEY",
        *sessions.values(),
    ):
        assert private not in log


def test_tc64_separate_contexts_swap_strategies_at_runtime(rsa_key_pair):
    factory = CryptoContextFactory()
    alice_events, bob_events = [], []
    alice = factory.create_context(alice_events.append, "alice")
    bob = factory.create_context(bob_events.append, "bob")
    assert alice is not bob
    alice.set_cipher(CipherFactory.create_symmetric(CipherType.AES, bytes(32)))
    first, second = alice.send(CONTENT), alice.send(CONTENT)
    assert first != second and alice.receive(first) == alice.receive(second) == CONTENT
    with pytest.raises(CryptoException):
        bob.send(CONTENT)
    assert bob_events == []
    alice.set_cipher(CipherFactory.create_asymmetric(CipherType.RSA, rsa_key_pair))
    assert alice.receive(alice.send(CONTENT)) == CONTENT
    assert [event["algorithm"] for event in alice_events] == ["AES"] * 4 + ["RSA"] * 2
    rsa = factory.create_signer(2, "RSA-PSS-SHA256")
    ecc = factory.create_signer(2, "ECDSA-P256-SHA256")
    assert rsa.key_type == "RSA" and ecc.key_type == "ECC"
    alice.set_signer(rsa)
    bob.set_signer(ecc)
    bob.set_cipher(CipherFactory.create_symmetric(CipherType.AES, bytes(16)))
    bob.send(CONTENT)
    assert len(bob_events) == 1 and bob_events[0]["user"] == "bob"
    assert all(event["user"] == "alice" for event in alice_events)


@pytest.mark.parametrize(
    "change,reason",
    [
        ("logout", "denied"),
        ("permission", "denied"),
        ("recipient", "denied"),
        ("envelope", "error"),
        ("signing_key", "Key revoked"),
        ("recipient_key", "Key revoked"),
    ],
)
def test_tc65_recheck_after_verify_before_releasing_plaintext(portal, monkeypatch, change, reason):
    x, sessions = portal
    tx = send(x, sessions)
    verify = SecureMessenger.verify

    def concurrent_change(*args, **kwargs):
        assert verify(*args, **kwargs)
        if change == "logout":
            x.accounts.logout(sessions["bob"])
        elif change == "permission":
            monkeypatch.setitem(ROLES, "user", ROLES["user"] - {Permission.DOCUMENT_RECEIVE})
        elif change == "signing_key":
            x.keys.revoke(sessions["admin"], "alice", tx.signing_key_id)
        elif change == "recipient_key":
            x.keys.revoke(sessions["admin"], "bob", tx.recipient_key_id)
        else:
            with x.database.transaction(write=True) as conn:
                if change == "recipient":
                    conn.execute("UPDATE transfer SET recipient='carol' WHERE id=?", (tx.id,))
                else:
                    conn.execute("UPDATE transfer SET envelope=? WHERE id=?", (b"changed", tx.id))
        return True

    monkeypatch.setattr(SecureMessenger, "verify", concurrent_change)
    with pytest.raises((PermissionError, CryptoException)):
        x.documents.receive(sessions["bob"], tx.id, PASSWORD)
    assert events(x, "verify") == [("bob", tx.signing_algorithm, "ok")]
    assert events(x, "receive_document") == [("bob", tx.id, reason)]


@pytest.mark.parametrize(
    "action,owner,permission",
    [
        pytest.param("list_sent", "alice", Permission.DOCUMENT_SEND, id="TC66-history"),
        pytest.param("list_inbox", "bob", Permission.DOCUMENT_RECEIVE, id="TC68-inbox"),
    ],
)
def test_tc66_tc68_forbidden_list_never_queries_repository(
    portal, monkeypatch, action, owner, permission
):
    x, sessions = portal
    assert send(x, sessions).status == "SENT"
    monkeypatch.setitem(ROLES, "user", ROLES["user"] - {permission})

    def forbidden(*_):
        pytest.fail("Queried protected metadata despite missing permission")

    monkeypatch.setattr(x.documents._documents, action, forbidden)
    with pytest.raises(PermissionError):
        getattr(x.documents, action)(sessions[owner])
    assert events(x, action) == [(owner, "-", "denied")]


def test_tc67_sender_alone_sees_reason_when_recipient_has_no_key(portal):
    x, sessions = portal
    tx = send(x, sessions, recipient="carol")
    assert tx.status == "FAILED" and tx.reason == "invalid_recipient"
    assert tx.id and tx.sent_at and tx.recipient == "carol"
    assert x.documents.list_sent(sessions["alice"]) == [tx]
    for owner in ("bob", "carol", "admin"):
        assert x.documents.list_sent(sessions[owner]) == []
    assert x.documents.list_inbox(sessions["carol"]) == []
    assert not events(x, "sign") and not events(x, "encrypt")
    assert events(x, "send_document") == [("alice", tx.id, tx.reason)]


def test_uml04_document_repository_rejects_connections_outside_its_uow(portal):
    x, _ = portal
    repo = x.documents._documents
    with x.database.transaction() as conn:
        assert repo.list_sent(conn, "alice") == []
    foreign = SqliteUnitOfWork(x.database.path)
    with foreign.transaction() as conn, pytest.raises(CryptoException, match="không thuộc"):
        repo.list_sent(conn, "alice")


def test_uml04_failed_send_associates_only_a_real_recipient(portal):
    x, sessions = portal
    unknown = send(x, sessions, recipient="ghost")
    assert unknown.status == "FAILED" and unknown.recipient_id is None
    x.accounts.set_status(sessions["admin"], "carol", False)
    disabled = send(x, sessions, recipient="carol")
    assert disabled.status == "FAILED" and disabled.recipient_id == "carol"
    assert unknown.reason == disabled.reason == "invalid_recipient"
    assert set(x.documents.list_sent(sessions["alice"])) == {unknown, disabled}
    assert not events(x, "sign") and not events(x, "encrypt")


def test_uml04_delivery_composes_one_envelope_and_history_is_metadata_only(portal):
    x, sessions = portal
    ack = send(x, sessions)
    assert ack.status == "SENT" and ack.envelope is None
    with x.database.transaction() as conn:
        delivery, envelope = x.documents._documents.get_for_recipient(conn, ack.id, "bob")
    assert delivery.envelope is envelope
    assert envelope.matches(delivery)
    assert envelope.ciphertext and CONTENT not in envelope.ciphertext
    assert x.documents.list_sent(sessions["alice"]) == [ack]
    assert all(item.envelope is None for item in x.documents.list_sent(sessions["alice"]))
    assert x.documents.receive(sessions["bob"], ack.id, PASSWORD).content == CONTENT


def test_qt22_envelope_routing_matches_its_send_transaction(portal, monkeypatch):
    x, sessions = portal
    repo = x.documents._documents
    stage = repo.stage_outcome

    def inconsistent_route(conn, transfer, envelope=None):
        if transfer.status == "SENT":
            assert envelope is not None
            assert envelope.transaction_id == transfer.transaction_id
            assert envelope.recipient_key_id == transfer.recipient_key_id
            envelope = replace(envelope, recipient_id="carol")
        return stage(conn, transfer, envelope)

    monkeypatch.setattr(repo, "stage_outcome", inconsistent_route)
    tx = send(x, sessions)
    assert tx.status == "FAILED" and tx.reason == "delivery_recheck_or_write_failed"
    assert x.documents.list_sent(sessions["alice"]) == [tx]
    assert x.documents.list_inbox(sessions["bob"]) == []
    assert x.documents.list_inbox(sessions["carol"]) == []


def test_sd04_decrypts_before_resolving_historical_signer(portal, monkeypatch):
    x, sessions = portal
    transfer = send(x, sessions)
    order = []
    original_receive = SecureMessenger.receive
    original_lookup = x.keys.get_public_key

    def observe_decryption(*args, **kwargs):
        order.append("decrypt")
        return original_receive(*args, **kwargs)

    def observe_signer_lookup(conn, owner, key_id, *, purpose, sent_at):
        assert (owner, key_id, purpose, sent_at) == (
            transfer.sender, transfer.signing_key_id, "verify", transfer.sent_at
        )
        order.append("verify-key")
        return original_lookup(conn, owner, key_id, purpose=purpose, sent_at=sent_at)

    monkeypatch.setattr(SecureMessenger, "receive", observe_decryption)
    monkeypatch.setattr(x.keys, "get_public_key", observe_signer_lookup)
    assert x.documents.receive(sessions["bob"], transfer.id, PASSWORD).content == CONTENT
    assert order == ["decrypt", "verify-key", "verify-key"]


def test_uc13_keeps_timestamp_captured_at_id_allocation(portal, monkeypatch):
    x, sessions = portal
    assigned = datetime.now(UTC) + timedelta(seconds=1)
    later = assigned + timedelta(seconds=30)
    reads = []
    current = [assigned]
    resolve = x.accounts.get_status

    def clock():
        reads.append(current[0])
        return current[0]

    def resolve_after_allocation(*args):
        current[0] = later
        return resolve(*args)

    monkeypatch.setattr(x.documents, "_clock", clock)
    monkeypatch.setattr(x.accounts, "get_status", resolve_after_allocation)
    tx = send(x, sessions)
    assert tx.status == "SENT"
    assert reads == [assigned]
    assert tx.sent_at == sent_stamp(assigned)
    assert x.documents.list_sent(sessions["alice"]) == [tx]
    assert x.documents.receive(sessions["bob"], tx.id, PASSWORD).content == CONTENT


def test_uc1_rejects_pinned_recipient_key_replaced_after_signing(portal, monkeypatch):
    x, sessions = portal
    sign = SecureMessenger.sign

    def sign_then_replace(*args, **kwargs):
        signature = sign(*args, **kwargs)
        x.keys.replace(sessions["bob"], "ECC", PASSWORD, PASSWORD)
        return signature

    def unexpected_encryption(*args, **kwargs):
        pytest.fail("Encryption used a recipient key already replaced after signing")

    monkeypatch.setattr(SecureMessenger, "sign", sign_then_replace)
    monkeypatch.setattr(SecureMessenger, "send", unexpected_encryption)
    tx = send(x, sessions)
    assert tx.status == "FAILED" and tx.reason == "delivery_recheck_or_write_failed"
    assert x.documents.list_inbox(sessions["bob"]) == []
    assert x.documents.list_sent(sessions["alice"]) == [tx]
    assert len(events(x, "sign")) == 1 and not events(x, "encrypt")
    assert events(x, "send_document") == [("alice", tx.id, tx.reason)]


@pytest.mark.parametrize(
    "action,owner,permission",
    [
        ("list_sent", "alice", Permission.DOCUMENT_SEND),
        ("list_inbox", "bob", Permission.DOCUMENT_RECEIVE),
    ],
)
def test_uc17_uc20_recheck_grant_after_preliminary_check(
    portal, monkeypatch, action, owner, permission
):
    x, sessions = portal
    require = x.access.require_permission
    attempts = []

    def changed_grant(conn, token, grant):
        attempts.append(grant)
        if len(attempts) == 2:
            monkeypatch.setitem(ROLES, "user", ROLES["user"] - {permission})
        return require(conn, token, grant)

    def forbidden(*args):
        pytest.fail("Read the list after the grant was withdrawn")

    monkeypatch.setattr(x.access, "require_permission", changed_grant)
    monkeypatch.setattr(x.documents._documents, action, forbidden)
    with pytest.raises(PermissionError):
        getattr(x.documents, action)(sessions[owner])
    assert attempts == [permission, permission]
    assert events(x, action) == [(owner, "-", "denied")]


def test_tc75_session_loss_before_and_after_id_allocation(portal, monkeypatch):
    x, sessions = portal
    encrypt = SecureMessenger.send

    def logout_after_encryption(*args, **kwargs):
        envelope = encrypt(*args, **kwargs)
        x.accounts.logout(sessions["alice"])
        return envelope

    monkeypatch.setattr(SecureMessenger, "send", logout_after_encryption)
    tx = send(x, sessions)
    assert tx.status == "FAILED" and tx.reason == "denied"
    with pytest.raises(PermissionError):
        send(x, sessions)
    with x.database.transaction() as conn:
        outcomes = conn.execute("SELECT id,status,envelope FROM transfer").fetchall()
        assert [tuple(row) for row in outcomes] == [(tx.id, "FAILED", None)]
    assert x.documents.list_inbox(sessions["bob"]) == []
    assert events(x, "send_document") == [
        ("alice", tx.id, "denied"),
        ("anonymous", "-", "denied"),
    ]


def test_revoked_sender_gets_one_failure_with_explicit_reason(portal):
    x, sessions = portal
    version = x.keys.list_own(sessions["alice"])[0]
    x.keys.revoke(sessions["admin"], "alice", version.id)
    tx = send(x, sessions)
    assert tx.status == "FAILED" and tx.reason == "Key revoked"
    assert events(x, "send_document") == [("alice", tx.id, "Key revoked")]
    assert x.documents.list_sent(sessions["alice"]) == [tx]
    assert x.documents.list_inbox(sessions["bob"]) == []


def reject_success(exchange, action, fault):
    """Cause a real failure at INSERT or at deferred foreign key validation on COMMIT."""
    with exchange.database.transaction(write=True) as conn:
        if fault == "commit":
            conn.execute(
                "CREATE TABLE rejected(owner TEXT REFERENCES account(id) DEFERRABLE INITIALLY DEFERRED)"
            )
            statement = "INSERT INTO rejected VALUES ('missing-account')"
        else:
            statement = "SELECT RAISE(ABORT, 'audit unavailable')"
        conn.execute(
            f"""CREATE TRIGGER reject_success AFTER INSERT ON exchange_audit
                WHEN NEW.action='{action}' AND NEW.result='ok'
                BEGIN {statement}; END"""
        )


@pytest.mark.parametrize("fault", ["append", "commit"])
def test_failed_send_commit_retries_only_failure_and_its_events(portal, fault):
    x, sessions = portal
    reject_success(x, "send_document", fault)
    tx = send(x, sessions)
    assert tx.status == "FAILED" and tx.reason == "delivery_recheck_or_write_failed"
    assert x.documents.list_sent(sessions["alice"]) == [tx]
    assert x.documents.list_inbox(sessions["bob"]) == []
    assert events(x, "send_document") == [("alice", tx.id, tx.reason)]
    assert len(events(x, "sign")) == len(events(x, "encrypt")) == 1


@pytest.mark.parametrize("fault", ["append", "commit"])
def test_failed_receive_commit_never_releases_document(portal, fault):
    x, sessions = portal
    tx = send(x, sessions)
    reject_success(x, "receive_document", fault)
    with pytest.raises(CryptoException):
        x.documents.receive(sessions["bob"], tx.id, PASSWORD)
    assert events(x, "receive_document") == [("bob", tx.id, "error")]


@pytest.mark.parametrize("action,owner", [("list_inbox", "bob"), ("list_sent", "alice")])
@pytest.mark.parametrize("fault", ["append", "commit"])
def test_tc77_tc78_metadata_reads_require_committed_audit(portal, action, owner, fault):
    x, sessions = portal
    query = getattr(x.documents, action)
    token = sessions[owner]
    assert query(token) == []
    tx = send(x, sessions)
    assert tx.status == "SENT"
    if action == "list_inbox":
        rows = query(token)
        assert rows == [InboxEntry(tx.id, tx.sender, tx.sent_at)]
        assert set(asdict(rows[0])) == {"id", "sender", "sent_at"}
    else:
        failed = send(x, sessions, recipient="carol")
        assert set(query(token)) == {tx, failed} and failed.reason
    prior = [(owner, owner, "ok")] * 2
    assert events(x, action) == prior
    reject_success(x, action, fault)
    with pytest.raises(CryptoException):
        query(token)
    assert events(x, action) == [*prior, (owner, owner, "error")]
    with x.database.transaction(write=True) as conn:
        conn.execute("DROP TRIGGER reject_success")
    assert query(token)
