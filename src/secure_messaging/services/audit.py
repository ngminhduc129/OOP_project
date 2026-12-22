import json
from datetime import UTC, datetime
from pathlib import Path

from secure_messaging.infrastructure.exceptions import AccessDeniedException, CryptoException


class AuditLogger:
    def __init__(self, path):
        self._path = Path(path)

    def subscribe(self, messenger):
        messenger.subscribe(self.on_message_processed)

    def on_message_processed(self, event):
        record = {field: event[field] for field in ("time", "user", "action", "result")}
        optional = ("algorithm", "owner", "reason")
        record.update({field: event[field] for field in optional if field in event})
        self._append(record)

    def _append(self, record):
        line = json.dumps(record, ensure_ascii=True)
        try:
            self._path.parent.mkdir(exist_ok=True, parents=True)
            with self._path.open("a", encoding="utf-8") as stream:
                stream.write(line + "\n")
        except OSError as exc:
            raise CryptoException("Cannot append audit log") from exc
        return line

    def read_all(self, requester):
        if not requester.is_admin():
            raise AccessDeniedException("Administrator role required")
        try:
            lines = self._path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            lines = []
        except OSError as exc:
            raise CryptoException("Cannot read audit log") from exc
        viewed = {
            "time": datetime.now(UTC).isoformat(),
            "user": requester.name,
            "action": "view_log",
            "result": "ok",
        }
        lines.append(self._append(viewed))
        return lines
