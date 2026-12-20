"""QT10, QT13, QT14 and QT21 through concurrent, isolated SQLite sessions."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from threading import Barrier

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.access_service import ROLE_CATALOG, ROLES, Permission
from secure_messaging.services.exchange import Exchange

PASSWORD = "test-only-sign-in"


@pytest.fixture
def portal(tmp_path):
    exchange = Exchange(tmp_path / "accounts.sqlite3")
    accounts = exchange.accounts
    accounts.bootstrap_admin("root", "Root", PASSWORD)
    accounts.register("alice", "Alice", PASSWORD)
    return exchange, accounts.login("root", PASSWORD).token


def test_tc57_last_assigner_cannot_be_locked_even_with_an_inactive_backup(portal):
    exchange, root = portal
    accounts = exchange.accounts
    accounts.assign_roles(root, "alice", ["admin"])
    accounts.set_status(root, "alice", False)
    with pytest.raises(CryptoException, match="ROLE_ASSIGN"):
        accounts.set_status(root, "root", False)
    assert accounts.validate_session(root).active
    accounts.set_status(root, "alice", True)
    accounts.set_status(root, "root", False)
    with pytest.raises(PermissionError):
        accounts.validate_session(root)
    alice = accounts.login("alice", PASSWORD).token
    assert Permission.ROLE_ASSIGN in accounts.effective_permissions(alice)


def test_tc58_last_assigner_is_identified_by_effective_grants(portal):
    exchange, root = portal
    accounts = exchange.accounts
    with pytest.raises(CryptoException, match="ROLE_ASSIGN"):
        accounts.assign_roles(root, "root", ["user"])
    assert Permission.ROLE_ASSIGN in accounts.effective_permissions(root)
    accounts.assign_roles(root, "alice", ["admin"])
    accounts.assign_roles(root, "root", [])
    with pytest.raises(PermissionError):
        accounts.validate_session(root)
    alice = accounts.login("alice", PASSWORD).token
    with pytest.raises(CryptoException, match="ROLE_ASSIGN"):
        accounts.assign_roles(alice, "alice", [])
    with pytest.raises(CryptoException, match="ROLE_ASSIGN"):
        accounts.set_status(alice, "alice", False)
    assert Permission.ROLE_ASSIGN in accounts.effective_permissions(alice)


def test_tc61_denied_administration_is_audited_once_without_changing_target(portal):
    exchange, root = portal
    accounts = exchange.accounts
    alice = accounts.login("alice", PASSWORD).token
    with pytest.raises(PermissionError):
        accounts.set_status(alice, "root", False)
    assert accounts.validate_session(root).active
    entries = exchange.audit.read_all(root)
    denied = [entry for entry in entries if entry.action == "set_status"]
    assert len(denied) == 1
    event = denied[0]
    assert (event.actor, event.subject, event.result) == ("alice", "root", "denied")
    assert event.reason == "permission_or_session_denied"
    assert datetime.fromisoformat(event.at).tzinfo is not None
    assert all(secret not in repr(entries) for secret in (PASSWORD, alice, root))


def test_tc70_wrong_password_preserves_sessions_success_invalidates_all(portal, monkeypatch):
    exchange, root = portal
    accounts = exchange.accounts
    new_password = "replacement-test-sign-in"
    first, second = (accounts.login("alice", PASSWORD).token for _ in range(2))
    monkeypatch.setitem(ROLES, "user", frozenset())
    assert not accounts.effective_permissions(first)
    with pytest.raises(PermissionError):
        accounts.change_password(first, "wrong", new_password, new_password)
    with pytest.raises(CryptoException):
        accounts.change_password(first, PASSWORD, new_password, "different")
    for token in (first, second):
        assert accounts.validate_session(token).id == "alice"
    accounts.change_password(first, PASSWORD, new_password, new_password)
    for token in (first, second):
        with pytest.raises(PermissionError):
            accounts.validate_session(token)
    with pytest.raises(PermissionError):
        accounts.login("alice", PASSWORD)
    fresh = accounts.login("alice", new_password)
    accounts.logout(fresh.token)
    assert accounts.validate_session(root).active
    events = exchange.audit.read_all(root)
    changes = [event for event in events if event.action == "change_password"]
    assert len(changes) == 3 and [entry.result == "ok" for entry in changes] == [False, False, True]
    assert all(secret not in repr(events) for secret in (PASSWORD, new_password, first, second))


def test_tc71_bootstrap_is_single_use_and_public_registration_creates_users_only(tmp_path):
    accounts = Exchange(tmp_path / "setup.sqlite3").accounts
    assert accounts.needs_bootstrap()
    with pytest.raises(PermissionError):
        accounts.register("first", "First", PASSWORD)
    assert accounts.needs_bootstrap()
    accounts.bootstrap_admin("installer", "Installer", PASSWORD)
    assert not accounts.needs_bootstrap()
    with pytest.raises(PermissionError):
        accounts.bootstrap_admin("other", "Other", PASSWORD)
    with pytest.raises(TypeError):
        accounts.register("admin", "Admin", PASSWORD, roles=["admin"])
    assert accounts.register("admin", "Admin", PASSWORD).roles == {"user"}
    token = accounts.login("installer", PASSWORD).token
    assert {user.id: user.roles for user in accounts.list_accounts(token)} == {
        "installer": {"admin", "user"},
        "admin": {"user"},
    }


@pytest.mark.parametrize("self_demote", [True, False])
def test_tc72_concurrent_demotions_leave_one_active_assigner(portal, self_demote):
    exchange, root = portal
    accounts = exchange.accounts
    accounts.assign_roles(root, "alice", ["admin"])
    alice = accounts.login("alice", PASSWORD).token
    barrier = Barrier(2, timeout=10)

    def demote(token, target):
        barrier.wait()
        try:
            accounts.assign_roles(token, target, [])
        except PermissionError:
            assert not self_demote  # The other transaction invalidated this session.
            return False
        except CryptoException as exc:
            assert self_demote and "ROLE_ASSIGN" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        targets = ("root", "alice") if self_demote else ("alice", "root")
        assert sum(executor.map(demote, (root, alice), targets)) == 1
    holders = []
    for name, token in (("root", root), ("alice", alice)):
        current = accounts.login(name, PASSWORD).token
        if Permission.ROLE_ASSIGN in accounts.effective_permissions(current):
            assert accounts.validate_session(token).active
            holders.append(name)
        else:
            with pytest.raises(PermissionError):
                accounts.validate_session(token)
    assert len(holders) == 1


def test_tc40_role_management_and_account_management_have_distinct_scope(portal, monkeypatch):
    exchange, root = portal
    accounts = exchange.accounts
    accounts.assign_roles(root, "alice", ["admin"])
    alice = accounts.login("alice", PASSWORD).token
    admin_grants = ROLES["admin"]

    # Exercise the operations' distinct guards without adding roles to QT14.
    monkeypatch.setitem(ROLES, "admin", admin_grants - {Permission.ROLE_ASSIGN})
    accounts.update_profile(alice, "alice", "Alice Renamed")
    with pytest.raises(PermissionError):
        accounts.assign_roles(alice, "alice", [])
    monkeypatch.setitem(ROLES, "admin", admin_grants - {Permission.ACCOUNT_MANAGE})
    assert accounts.roles_for_assignment(root, "alice") == {"user", "admin"}
    with pytest.raises(PermissionError):
        accounts.set_status(alice, "alice", False)
    assert accounts.validate_session(alice).name == "Alice Renamed"


def test_qt14_admin_inherits_user_permissions_through_the_role_catalog(portal):
    exchange, root = portal
    admin = ROLE_CATALOG["admin"]
    assert admin.parent_role_id == "user"
    assert not admin.permissions & ROLE_CATALOG["user"].permissions
    assert ROLES["admin"] == admin.effective_permissions(ROLE_CATALOG)
    assert exchange.accounts.effective_permissions(root) == ROLES["admin"]
    assert type(exchange.keys).__name__ == "KeyService"
    assert type(exchange.audit).__name__ == "AuditLogger"


def test_qt14_legacy_roles_are_rejected_and_never_grant_permissions(portal):
    exchange, root = portal
    accounts = exchange.accounts
    legacy = ("auditor", "key_officer", "account_manager", "role_manager")
    current = accounts.login("alice", PASSWORD)
    assert set(ROLES) == {"user", "admin"}
    for role in legacy:
        with pytest.raises(CryptoException, match="Vai trò không hợp lệ"):
            accounts.assign_roles(root, "alice", ["admin", role])
    assert accounts.validate_session(current.token).roles == {"user"}

    # These rows simulate a pre-QT14 database in an isolated fixture.
    with exchange.database.transaction(write=True) as conn:
        conn.executemany("INSERT INTO account_role VALUES (?,?)", [("alice", r) for r in legacy])
    view = accounts.login("alice", PASSWORD)
    assert view.account.roles == accounts.validate_session(current.token).roles == {"user"}
    assert accounts.effective_permissions(view.token) == ROLES["user"]
    with pytest.raises(PermissionError):
        accounts.assign_roles(view.token, "alice", ["admin"])
    assert accounts.roles_for_assignment(root, "alice") == {"user"}
    assert next(u for u in accounts.list_accounts(root) if u.id == "alice").roles == {"user"}
    with exchange.database.transaction() as conn:
        assert {row[0] for row in conn.execute(
            "SELECT role FROM account_role WHERE account_id='alice'"
        )} == {"user", *legacy}

    accounts.assign_roles(root, "alice", ["admin"])
    with pytest.raises(PermissionError):
        accounts.validate_session(view.token)
    assert accounts.login("alice", PASSWORD).account.roles == {"user", "admin"}
    with exchange.database.transaction() as conn:
        assert {row[0] for row in conn.execute(
            "SELECT role FROM account_role WHERE account_id='alice'"
        )} == {"user", "admin"}


@pytest.mark.parametrize(
    ("action", "permission"),
    [
        ("set_status", Permission.ACCOUNT_MANAGE),
        ("assign_roles", Permission.ROLE_ASSIGN),
        ("revoke_key", Permission.KEY_REVOKE),
        ("view_audit", Permission.AUDIT_READ),
    ],
)
def test_qt9_permission_lost_at_write_recheck_records_one_denial(
    portal, monkeypatch, action, permission
):
    exchange, root = portal
    accounts = exchange.accounts
    alice = accounts.login("alice", PASSWORD).token
    original = exchange.access.require_permission
    attempts = []

    def check(conn, token, required):
        if required == permission:
            attempts.append(conn)
            if len(attempts) == 2:
                raise PermissionError("Quyền đã thay đổi.")
        return original(conn, token, required)

    operations = {
        "set_status": lambda: accounts.set_status(root, "alice", False),
        "assign_roles": lambda: accounts.assign_roles(root, "alice", ["admin"]),
        "revoke_key": lambda: exchange.keys.revoke(root, "alice", "0" * 32),
        "view_audit": lambda: exchange.audit.read_all(root),
    }
    with monkeypatch.context() as scoped:
        scoped.setattr(exchange.access, "require_permission", check)
        with pytest.raises(PermissionError, match="Quyền đã thay đổi"):
            operations[action]()
    assert len(attempts) == 2 and attempts[0] is not attempts[1]
    assert accounts.validate_session(alice).roles == {"user"}
    findings = [e for e in exchange.audit.read_all(root) if e.action == action]
    assert [(item.actor, item.result) for item in findings] == [("root", "denied")]


def test_password_and_all_sessions_roll_back_if_the_success_audit_fails(portal):
    exchange, root = portal
    accounts = exchange.accounts
    tokens = [accounts.login("alice", PASSWORD).token for _ in range(2)]
    with exchange.database.transaction(write=True) as conn:
        conn.execute(
            """CREATE TRIGGER reject_change_audit BEFORE INSERT ON exchange_audit
               WHEN NEW.action = 'change_password' AND NEW.result = 'ok'
               BEGIN SELECT RAISE(ABORT, 'test audit failure'); END"""
        )
    with pytest.raises(CryptoException):
        accounts.change_password(tokens[0], PASSWORD, "uncommitted", "uncommitted")
    assert accounts.login("alice", PASSWORD).account.active
    assert all(accounts.validate_session(token).active for token in tokens)
    events = exchange.audit.read_all(root)
    assert not any(e.action == "change_password" and e.result == "ok" for e in events)
