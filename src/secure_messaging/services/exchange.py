"""Composition root for CryptoLab's account-backed local console."""

from secure_messaging.entities.multiuser import utc_now
from secure_messaging.infrastructure.account_repository import SqliteAccountRepository
from secure_messaging.infrastructure.document_repository import SqliteDocumentRepository
from secure_messaging.infrastructure.exchange_database import ExchangeDatabase
from secure_messaging.infrastructure.versioned_keys import SqliteVersionedKeyRepository
from secure_messaging.services.access_service import AccessService
from secure_messaging.services.account_service import AccountService
from secure_messaging.services.crypto_tools import CryptoToolService
from secure_messaging.services.document_service import DocumentService
from secure_messaging.services.exchange_audit import ExchangeAudit
from secure_messaging.services.versioned_key_service import VersionedKeyService


class Exchange:
    def __init__(self, path, *, clock=utc_now):
        self.database = ExchangeDatabase(path)
        accounts = SqliteAccountRepository()
        self.access = AccessService(accounts, clock)
        self.audit = ExchangeAudit(self.database, self.access, clock)
        self.accounts = AccountService(
            self.database, accounts, self.access, clock, audit=self.audit
        )
        self.keys = VersionedKeyService(
            self.database, SqliteVersionedKeyRepository(), self.access, clock, audit=self.audit
        )
        self.documents = DocumentService(
            self.database,
            accounts,
            self.access,
            self.keys,
            SqliteDocumentRepository(),
            clock,
            audit=self.audit,
        )
        self.tools = CryptoToolService(
            self.database, accounts, self.access, self.keys, clock, audit=self.audit
        )
