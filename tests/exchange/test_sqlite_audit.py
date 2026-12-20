"""QT9 transaction boundaries and session-authorized audit snapshots."""

import sqlite3
from contextlib import contextmanager

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.exchange import Exchange

PASSWORD = "local-audit-fixture"
KEY = b"local-audit-key"


@pytest.fixture
def portal(tmp_path):
    app = Exchange(tmp_path / "audit.sqlite3")
    app.accounts.bootstrap_admin("root", "Root", PASSWORD)
    app.accounts.register("alice", "Alice", PASSWORD)
    root = app.accounts.login("root", PASSWORD).token
    alice = app.accounts.login("alice", PASSWORD).token
    return app, root, alice


def test_tc30_no_audit_read_grant(portal):
    app, root, alice = portal
    with pytest.raises(PermissionError):
        app.audit.read_all(alice)
    events = app.audit.read_all(root)
    event = events[-1]
    assert (event.actor, event.action, event.result) == ("alice", "view_audit", "denied")
    assert event.at and event.reason
    assert not any(secret in repr(events) for secret in (root, alice, PASSWORD, KEY.decode()))


def test_tc69_rollback_business_state_then_record_failure_once(portal):
    app, root, alice = portal
    initial = app.keys.generate(alice, "ECC", KEY, KEY)
    app.keys.generate(root, "ECC", KEY, KEY)
    with app.database.transaction(write=True) as conn:
        conn.execute("""
            CREATE TRIGGER reject_success BEFORE INSERT ON exchange_audit
            WHEN NEW.result='ok' AND NEW.action IN (
                'assign_roles','replace_key','send_document','receive_document'
            ) BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END
        """)
    with pytest.raises(CryptoException):
        app.accounts.assign_roles(root, "alice", ["admin"])
    assert app.accounts.validate_session(alice).roles == {"user"}
    with pytest.raises(CryptoException):
        app.keys.replace(alice, "ECC", KEY, KEY)
    assert app.keys.list_own(alice) == [initial]
    outcome = app.documents.send(alice, "root", "file.txt", b"audit-test-document", KEY)
    assert outcome.status == "FAILED" and outcome.reason
    assert app.documents.list_inbox(root) == []
    assert app.documents.list_sent(alice) == [outcome]
    with app.database.transaction(write=True) as conn:
        assert conn.execute("SELECT envelope FROM transfer").fetchall()[0][0] is None
        conn.execute("DROP TRIGGER reject_success")
    entries = app.audit.read_all(root)
    assert "audit-test-document" not in repr(entries)
    for action in ("assign_roles", "replace_key", "send_document"):
        outcomes = [e.result for e in entries if e.action == action]
        assert len(outcomes) == 1 and outcomes[0] != "ok"
    assert sum(e.action == "sign" for e in entries) == 1
    assert sum(e.action == "encrypt" for e in entries) == 1


def test_tc69_persistent_failure_stops_without_recursion(portal, monkeypatch):
    app, root, alice = portal
    calls = []

    def fail(conn, actor, action, subject, result="ok"):
        calls.append((actor, action, result))
        raise sqlite3.OperationalError("simulated unavailable audit")

    with monkeypatch.context() as patch:
        patch.setattr(app.audit, "append", fail)
        with pytest.raises(CryptoException, match="SQLite"):
            app.accounts.assign_roles(root, "alice", ["admin"])
    assert calls == [("root", "assign_roles", "ok"), ("root", "assign_roles", "error")]
    assert app.accounts.validate_session(alice).roles == {"user"}


def test_tc76_snapshot_excludes_current_view_even_when_empty(portal):
    app, root, _ = portal
    with app.database.transaction(write=True) as conn:
        conn.execute("DELETE FROM exchange_audit")
    assert app.audit.read_all(root) == []
    (previous,) = app.audit.read_all(root)
    assert (previous.actor, previous.action, previous.result) == ("root", "view_audit", "ok")


@pytest.mark.parametrize("failure", ["read", "append", "commit"])
def test_tc76_never_return_snapshot_on_failure(portal, monkeypatch, failure):
    app, root, _ = portal
    calls = []
    transaction = app.database.transaction

    @contextmanager
    def fail_once(*, write=False):
        calls.append(write)
        with transaction(write=write) as conn:
            if write and calls.count(True) == 1:
                if failure == "read":
                    conn.execute("ALTER TABLE exchange_audit RENAME TO hidden")
                elif failure == "append":
                    conn.execute("""CREATE TRIGGER no_log BEFORE INSERT ON exchange_audit
                        BEGIN SELECT RAISE(ABORT, 'test'); END""")
                else:
                    conn.execute("PRAGMA defer_foreign_keys=ON")
                    conn.execute("INSERT INTO account_role VALUES('missing','user')")
            yield conn

    with monkeypatch.context() as patch:
        patch.setattr(app.database, "transaction", fail_once)
        with pytest.raises(CryptoException):
            app.audit.read_all(root)
    # A preliminary read, the failed write, then one independent failure audit.
    assert calls == [False, True, True]
    views = [e for e in app.audit.read_all(root) if e.action == "view_audit"]
    assert [e.result for e in views] == ["error"]
