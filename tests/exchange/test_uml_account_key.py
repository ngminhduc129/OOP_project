"""Functional checks for the account, key and transaction relations in UML02/03."""

import json
from datetime import datetime

import pytest
from cryptography.hazmat.primitives import serialization

from secure_messaging.business.arithmetic.elliptic_curve import EllipticCurve
from secure_messaging.entities.keys import PublicKey
from secure_messaging.infrastructure.account_repository import IAccountRepository
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import ExchangeDatabase
from secure_messaging.infrastructure.versioned_keys import (
    FileKeyRepository,
    IKeyRepository,
    IPrivateKeyReader,
    SqliteVersionedKeyRepository,
)
from secure_messaging.services.access_service import ROLE_CATALOG, Permission
from secure_messaging.services.config import AppConfig
from secure_messaging.services.exchange import Exchange

PASSWORD = "test-only-sign-in"
KEY_PASSWORD = b"test-only-key-pass"


def test_uml03_fixed_role_catalog_is_shared_and_inherits_permissions(tmp_path):
    file = tmp_path / "settings.json"
    file.write_text(
        json.dumps({"role_catalog": {"user": ["assign_roles"]}, "admins": ["alice"]}),
        encoding="utf-8",
    )
    config = AppConfig(file).load()
    assert set(config.get("role_catalog")) == {"user", "admin"}
    assert config.get("role_catalog")["admin"][0] == "user"
    assert Permission.ROLE_ASSIGN not in config.get("role_catalog")["user"][1]

    exchange = Exchange(tmp_path / "ops.sqlite3")
    assert exchange.accounts._config is exchange.access._config is exchange.config
    assert IAccountRepository in type(exchange.accounts._accounts).__mro__
    user_grants = ROLE_CATALOG["user"].effective_permissions(ROLE_CATALOG)
    admin_grants = ROLE_CATALOG["admin"].effective_permissions(ROLE_CATALOG)
    assert user_grants < admin_grants and Permission.ROLE_ASSIGN in admin_grants


def test_uml02_03_repositories_accept_only_their_callers_live_transaction(tmp_path):
    exchange = Exchange(tmp_path / "ops.sqlite3")
    exchange.accounts.bootstrap_admin("admin", "Admin", PASSWORD)
    accounts = exchange.accounts._accounts
    keys = exchange.keys._versions
    assert isinstance(keys, FileKeyRepository)
    assert FileKeyRepository is SqliteVersionedKeyRepository
    assert IKeyRepository in type(keys).__mro__ and IPrivateKeyReader in type(keys).__mro__
    assert keys is exchange.keys._private_reader
    assert accounts._uow is keys._uow is exchange.database

    with exchange.database.transaction() as conn:
        assert accounts.find_account(conn, "admin")["id"] == "admin"
        assert keys.find_latest(conn, "admin") is None
    with pytest.raises(CryptoException, match="không thuộc giao dịch SQLite"):
        accounts.find_account(conn, "admin")

    other = ExchangeDatabase(tmp_path / "other.sqlite3")
    with other.transaction() as wrong:
        with pytest.raises(CryptoException, match="không thuộc giao dịch SQLite"):
            accounts.find_account(wrong, "admin")
        with pytest.raises(CryptoException, match="không thuộc giao dịch SQLite"):
            keys.find_latest(wrong, "admin")


def test_uml02_key_version_materializes_public_key_without_loading_private_half(tmp_path, monkeypatch):
    exchange = Exchange(tmp_path / "ops.sqlite3")
    exchange.accounts.bootstrap_admin("admin", "Admin", PASSWORD)
    token = exchange.accounts.login("admin", PASSWORD).token
    calls = []
    original = EllipticCurve.validate_public_key

    def record(curve, point):
        calls.append(point)
        return original(curve, point)

    monkeypatch.setattr(EllipticCurve, "validate_public_key", record)
    version = exchange.keys.generate(token, "ECC", KEY_PASSWORD, KEY_PASSWORD)
    def private_material_not_needed(*_):
        pytest.fail("The public version must not read private material")

    monkeypatch.setattr(exchange.keys._private_reader, "read_private", private_material_not_needed)
    public = exchange.keys.public_material(version)
    assert isinstance(public, PublicKey)
    assert public.export() == version.public_der
    numbers = serialization.load_der_public_key(public.export()).public_numbers()
    # Constructing the curve validates its domain generator as well. The last
    # validation must be for the actual generated public point, exactly once.
    assert calls and (calls[-1].x, calls[-1].y) == (numbers.x, numbers.y)
    assert sum((p.x, p.y) == (numbers.x, numbers.y) for p in calls) == 1
    assert public.created_at == datetime.fromisoformat(version.starts)
    assert public.expires_at == datetime.fromisoformat(version.expires)
    assert version.is_usable_for("verify", version.starts, None)
