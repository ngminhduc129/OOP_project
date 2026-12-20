"""Opt-in, volatile storage for an entire multi-user exchange (tests and demos)."""

import sqlite3
from contextlib import contextmanager
from threading import RLock

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import ExchangeDatabase
from secure_messaging.infrastructure.versioned_keys import FileKeyRepository


class InMemoryExchangeDatabase(ExchangeDatabase):
    """One serialized SQLite connection keeps key, transfer and audit rows together."""

    def __init__(self):
        self._lock = RLock()
        self._memory = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self._memory.row_factory = sqlite3.Row
        self._memory.execute("PRAGMA foreign_keys=ON")
        self._closed = False
        try:
            super().__init__(":memory:")  # Reuse the production schema and migrations.
        except BaseException:
            self.close()
            raise

    @contextmanager
    def transaction(self, *, write=False):
        with self._lock:
            if self._closed or self._connections.get():
                raise CryptoException("Kho trong bộ nhớ đã đóng hoặc giao dịch bị lồng.")
            conn = self._memory
            scope = self._connections.set((conn,))
            try:
                self.begin(conn, write=write)
                yield conn
                self.commit(conn)
            except sqlite3.Error as exc:
                self.rollback(conn)
                raise CryptoException("Không thể hoàn tất giao dịch SQLite.") from exc
            except BaseException:
                self.rollback(conn)
                raise
            finally:
                self._connections.reset(scope)

    def close(self):
        with self._lock:
            if self._connections.get():
                raise CryptoException("Không thể đóng kho trong giao dịch.")
            if not self._closed:
                self._memory.close()
                self._closed = True


class InMemoryVersionedKeyRepository(FileKeyRepository):
    """Reuse the version checks and encrypted PKCS#8 storage on a RAM-only database."""

    def __init__(self, uow: InMemoryExchangeDatabase):
        if not isinstance(uow, InMemoryExchangeDatabase):
            raise CryptoException("Kho phiên bản trong bộ nhớ cần CSDL trong bộ nhớ.")
        super().__init__(uow)
