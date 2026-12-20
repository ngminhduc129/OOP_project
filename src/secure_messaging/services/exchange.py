"""Composition root for CryptoLab's account-backed local console."""

from secure_messaging.entities.multiuser import utc_now
from secure_messaging.infrastructure.account_repository import SqliteAccountRepository
from secure_messaging.infrastructure.document_repository import SqliteDocumentRepository
from secure_messaging.infrastructure.exchange_database import ExchangeDatabase
from secure_messaging.infrastructure.versioned_keys import FileKeyRepository
from secure_messaging.services.access_service import AccessService
from secure_messaging.services.account_service import AccountService
from secure_messaging.services.config import AppConfig
from secure_messaging.services.crypto_tools import CryptoToolService
from secure_messaging.services.document_service import DocumentService
from secure_messaging.services.exchange_audit import AuditLogger
from secure_messaging.services.versioned_key_service import KeyService


class Exchange:
    def __init__(self, path, *, clock=utc_now):
        self.database = ExchangeDatabase(path)
        self.config = AppConfig()
        accounts = SqliteAccountRepository(self.database)
        self.access = AccessService(accounts, clock, config=self.config)
        self.audit = AuditLogger(self.database, self.access, clock)
        self.accounts = AccountService(
            self.database, accounts, self.access, clock, audit=self.audit, config=self.config
        )
        self.keys = KeyService(
            self.database, FileKeyRepository(self.database), self.access, clock, audit=self.audit
        )
        self.documents = DocumentService(
            self.database,
            self.accounts,
            self.access,
            self.keys,
            SqliteDocumentRepository(self.database),
            clock,
            audit=self.audit,
        )
        self.tools = CryptoToolService(
            self.database, accounts, self.access, self.keys, clock, audit=self.audit
        )
