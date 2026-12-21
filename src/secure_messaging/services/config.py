import json
from pathlib import Path
from types import MappingProxyType
from typing import ClassVar

from secure_messaging.infrastructure.exceptions import CryptoException


class AppConfig:
    # QT14 is fixed, not a setting a local JSON file can use to grant rights.
    # Each entry is (parent role, grants declared directly by this role).
    _role_catalog = MappingProxyType({
        "user": (None, frozenset({"document_send", "document_receive", "own_keys"})),
        "admin": (
            "user",
            frozenset({"account_manage", "assign_roles", "revoke_key", "view_audit"}),
        ),
    })
    _defaults: ClassVar[dict[str, object]] = {
        "key_size": 2048,
        "key_dir": "data/keys",
        "audit_path": "data/audit.jsonl",
        "admins": [],
    }

    def __init__(self, path="config.json"):
        self._path = Path(path)
        self._settings = self._defaults.copy()

    def load(self):
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8-sig"))
        except FileNotFoundError:
            raw = {}
        except (ValueError, OSError) as exc:
            raise CryptoException("Invalid config.json") from exc
        if not isinstance(raw, dict):
            raise CryptoException("Expected a settings object")
        # role_catalog is fixed in code (QT14); a value in the file is ignored, not an error.
        raw = {key: value for key, value in raw.items() if key != "role_catalog"}
        unknown = set(raw) - set(self._defaults)
        if unknown:
            raise CryptoException("Unknown setting: " + ", ".join(sorted(unknown)))
        settings = self._defaults | raw
        key_size = settings["key_size"]
        if type(key_size) is not int or key_size not in (2048, 3072, 4096):
            raise CryptoException("Invalid RSA key_size")
        for key in ("key_dir", "audit_path"):
            value = settings[key]
            if (
                not isinstance(value, str)
                or not value
                or Path(value).anchor
                or ".." in Path(value).parts
            ):
                raise CryptoException("Expected a relative data path")
        admins = settings["admins"]
        if (
            not isinstance(admins, list)
            or not all(isinstance(a, str) and a.strip() for a in admins)
            or len(set(admins)) != len(admins)
        ):
            raise CryptoException("Invalid administrator list")
        self._settings = settings
        return self

    def get(self, key):
        if key == "role_catalog":
            return self._role_catalog
        return self._settings[key]
