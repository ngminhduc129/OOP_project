"""T70 public contracts stay small and keep private key reads separate."""

from secure_messaging.infrastructure.account_repository import (
    IAccountDirectory,
    IAccountRepository,
    IRoleReader,
    ISessionRevoker,
    SqliteAccountRepository,
)
from secure_messaging.infrastructure.versioned_keys import (
    FileKeyRepository,
    IKeyRepository,
    IKeyVersionReader,
    IPrivateKeyReader,
)


def test_repository_ports_are_explicit_and_implemented():
    contracts = {
        IKeyRepository: {"find", "find_latest", "save", "revoke"},
        IKeyVersionReader: {"list_versions"},
        IPrivateKeyReader: {"read_private"},
        IAccountRepository: {"find_account", "find_session", "save_account", "save_session"},
        IAccountDirectory: {"account", "is_empty", "active_ids", "list_accounts"},
        IRoleReader: {"get_roles", "active_roles"},
        ISessionRevoker: {"revoke_session"},
    }
    for port, operations in contracts.items():
        assert {m for m in vars(port) if not m.startswith("_")} == operations
        impl = FileKeyRepository if port in (IKeyRepository, IKeyVersionReader, IPrivateKeyReader) else SqliteAccountRepository
        assert port in impl.__mro__
        assert operations.issubset(vars(impl))
