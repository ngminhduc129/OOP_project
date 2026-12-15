"""Session-authorized log view; records contain metadata only."""

from secure_messaging.entities.multiuser import AuditEntry, stamp, utc_now
from secure_messaging.infrastructure.exchange_database import record_audit


class ExchangeAudit:
    def __init__(self, database, access, clock=utc_now):
        self._db, self._access, self._clock = database, access, clock

    def read_all(self, token):
        with self._db.transaction(write=True) as conn:
            actor = self._access.require_permission(conn, token, "view_audit")
            record_audit(conn, stamp(self._clock()), actor.id, "view_audit", "exchange_audit")
            rows = conn.execute(
                "SELECT at,actor,action,subject,result FROM exchange_audit ORDER BY seq"
            )
            return [AuditEntry(*row) for row in rows]
