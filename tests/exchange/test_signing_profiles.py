"""TC73–74: authenticated envelope metadata, profile pinning and QT7 interoperability."""

import json
from base64 import b64decode, b64encode

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding

from secure_messaging.business.signing.signers import HashService
from secure_messaging.entities.cipher_type import CipherType
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
from secure_messaging.services.exchange import Exchange

PASSWORD = "login-profile-test"
KEY = b"profile-pkcs8-test"
NAME = "Báo cáo.txt"
BODY = b"\x00\xfftest\n"


@pytest.fixture(scope="module")
def users(tmp_path_factory):
    app = Exchange(tmp_path_factory.mktemp("profiles") / "exchange.db")
    app.accounts.bootstrap_admin("alice", "Alice", PASSWORD)
    app.accounts.register("bob", "Bob", PASSWORD)
    alice, bob = (app.accounts.login(owner, PASSWORD).token for owner in ("alice", "bob"))
    app.keys.generate(alice, "RSA", KEY, KEY)
    app.keys.generate(bob, "ECC", KEY, KEY)
    return app, alice, bob


def _open(app, tx, token):
    actor = app.accounts.validate_session(token)
    with app.database.transaction() as conn:
        envelope = conn.execute("SELECT envelope FROM transfer WHERE id=?", (tx.id,)).fetchone()[0]
        key, pem = app.keys.private_material(
            conn, actor, tx.recipient_key_id, purpose="decrypt", sent_at=tx.sent_at
        )
    pair = app.keys.unlock(key, pem, KEY)
    try:
        cipher = CipherFactory.create_asymmetric(CipherType(key.algorithm), pair)
        return json.loads(cipher.decrypt(envelope))
    finally:
        pair.private.wipe()


@pytest.fixture(scope="module")
def original(users):
    app, alice, bob = users
    tx = app.documents.send(alice, "bob", NAME, BODY, KEY)
    assert tx.status == "SENT"
    return tx, _open(app, tx, bob)


@pytest.mark.parametrize(
    "field",
    [
        "id",
        "sender",
        "recipient",
        "signature_key",
        "encryption_key",
        "encrypt",
        "at",
        "sign",
        "v",
        "algorithm",
        "both_profiles",
        "wrong_salt",
        "wrong_mgf",
    ],
)
def test_tc73_decryptable_mismatch_and_tc74_profile_substitution(users, original, field):
    app, alice, bob = users
    source, raw = original
    tx = app.documents.send(alice, "bob", NAME, BODY, KEY)
    # Use this row's own signed package. Only the chosen field changes.
    obj = _open(app, tx, bob)
    assert obj["routing"]["id"] != source.id and obj["algorithm"] == raw["algorithm"]
    profile = tx.signing_algorithm
    if field == "both_profiles":
        profile = obj["algorithm"] = obj["routing"]["sign"] = "RSA-PSS-SHA384"
    elif field in {"wrong_salt", "wrong_mgf"}:
        from secure_messaging.business.signing.document_payload import (
            signed_bytes,
            validate_document,
        )

        with app.database.transaction() as conn:
            pem = conn.execute(
                "SELECT encrypted_pem FROM key_version WHERE id=?", (tx.signing_key_id,)
            ).fetchone()[0]
        private = serialization.load_pem_private_key(pem, KEY)
        sig = private.sign(
            signed_bytes(tx, validate_document(NAME, BODY)),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA384() if field == "wrong_mgf" else hashes.SHA256()),
                salt_length=20 if field == "wrong_salt" else 32,
            ),
            hashes.SHA256(),
        )
        obj["signature"] = b64encode(sig).decode()
    elif field == "v":
        obj["v"] = 1
    elif field == "algorithm":
        obj["algorithm"] = "RSA-PSS-SHA512"
    else:
        obj["routing"][field] += "x"
    key = app.keys.lookup_public(alice, "bob")
    cipher = CipherFactory.create_asymmetric(CipherType.ECC, app.keys.public_material(key))
    encrypted = cipher.encrypt(json.dumps(obj).encode())
    with app.database.transaction(write=True) as conn:
        conn.execute(
            "UPDATE transfer SET signing_algorithm=?,envelope=? WHERE id=?",
            (profile, encrypted, tx.id),
        )
    with pytest.raises(CryptoException):
        app.documents.receive(bob, tx.id, KEY)
    outcomes = [
        e
        for e in app.audit.read_all(alice)
        if e.subject == tx.id and e.action == "receive_document"
    ]
    assert len(outcomes) == 1 and outcomes[0].result != "ok"


@pytest.mark.parametrize(
    "rsa,choice,digest",
    [
        (True, None, hashes.SHA256),
        (True, "SHA256", hashes.SHA256),
        (True, "SHA384", hashes.SHA384),
        (True, "SHA512", hashes.SHA512),
        (False, None, hashes.SHA256),
    ],
)
def test_tc74_independent_signature_verification(users, rsa, choice, digest, monkeypatch):
    app, alice, bob = users
    sender, recipient, owner = (alice, bob, "bob") if rsa else (bob, alice, "alice")
    calls = []
    implementation = HashService.digest

    def trace(data, algorithm):
        calls.append((data, algorithm))
        return implementation(data, algorithm)

    monkeypatch.setattr(HashService, "digest", staticmethod(trace))
    tx = app.documents.send(
        sender, owner, NAME, BODY, KEY, **({} if choice is None else {"hash_algorithm": choice})
    )
    assert tx.status == "SENT" and tx.signing_format_version == 2
    assert tx.signing_algorithm == (
        "RSA-PSS-" + (choice or "SHA256") if rsa else "ECDSA-P256-SHA256"
    )
    assert app.documents.receive(recipient, tx.id, KEY).content == BODY
    # Build the specified byte layout independently from the production codec.
    fields = [
        BODY,
        NAME.encode(),
        tx.id.encode(),
        tx.sender.encode(),
        tx.recipient.encode(),
        tx.signing_key_id.encode(),
        tx.recipient_key_id.encode(),
        tx.signing_algorithm.encode(),
        tx.encryption_algorithm.encode(),
        tx.sent_at.encode(),
    ]
    message = b"\x02" + b"".join(len(value).to_bytes(8, "big") + value for value in fields)
    assert calls == [(message, choice or "SHA256")] * 2
    sig = b64decode(_open(app, tx, recipient)["signature"])
    key = app.keys.lookup_public(recipient, tx.sender)
    public = serialization.load_der_public_key(key.public_der)
    if rsa:
        pss = padding.PSS(mgf=padding.MGF1(digest()), salt_length=digest().digest_size)
        public.verify(sig, message, pss, digest())
    else:
        public.verify(sig, message, ec.ECDSA(digest()))


@pytest.mark.parametrize(
    "version,profile",
    [
        (1, "RSA-PSS-SHA256"),
        (2, "ECDSA"),
        (3, "RSA-PSS-SHA256"),
        (2, "RSA-PSS-SHA1"),
        (2, "ECDSA-P256-SHA384"),
        (True, "RSA-PSS"),
    ],
)
def test_tc74_no_implicit_profile_fallback(version, profile):
    with pytest.raises(CryptoException):
        CryptoContextFactory.create_signer(version, profile)


def test_tc74_ecc_cannot_select_rsa_digest(users):
    app, alice, bob = users
    tx = app.documents.send(bob, "alice", NAME, BODY, KEY, hash_algorithm="SHA512")
    assert tx.status == "FAILED" and tx.reason
    assert all(entry.id != tx.id for entry in app.documents.list_inbox(alice))
