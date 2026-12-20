"""Trace UML04/05 relations to the live object graph, not only class names."""

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.exchange import Exchange
from secure_messaging.services.exchange_audit import AuditLogger
from secure_messaging.ui.exchange_console import ConsoleMenu


def test_console_uses_the_live_exchange_services(tmp_path):
    exchange = Exchange(tmp_path / "uml.sqlite3")
    console = ConsoleMenu(exchange)
    assert console._accounts is exchange.accounts
    assert console._documents is exchange.documents
    assert console._keys is exchange.keys
    assert console._audit is exchange.audit


def test_scoped_audit_logger_is_the_observer_and_isolates_events(tmp_path):
    exchange = Exchange(tmp_path / "uml.sqlite3")
    log = exchange.audit
    event = {"action": "encrypt", "algorithm": "AES", "result": "ok"}
    with log.operation(None, "first", "-") as first:
        with log.operation(None, "second", "-") as second:
            assert type(first.observer) is type(second.observer) is AuditLogger
            assert first.observer is not second.observer and first.observer is not log
            first.observer(event)
            with exchange.database.transaction(write=True) as conn:
                second.complete(conn)
        with exchange.database.transaction(write=True) as conn:
            first.complete(conn)

    with exchange.database.transaction() as conn:
        actions = [row[0] for row in conn.execute("SELECT action FROM exchange_audit ORDER BY seq")]
    assert actions == ["second", "encrypt", "first"]
    with pytest.raises(CryptoException, match="Observer phải thuộc"):
        first.observer(event)


def test_strategies_realize_the_planned_interfaces():
    from secure_messaging.business.crypto.cipher_base import CipherBase
    from secure_messaging.business.crypto.interfaces import ICipher
    from secure_messaging.business.signing.signers import EcdsaSigner, ISigner, RsaSigner

    assert issubclass(CipherBase, ICipher)
    assert ISigner in RsaSigner.__bases__
    assert ISigner in EcdsaSigner.__bases__
