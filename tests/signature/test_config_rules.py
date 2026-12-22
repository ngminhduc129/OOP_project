"""Ca biên bổ sung cho AppConfig (TC25, TC34)."""

import json
from pathlib import Path

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.config import AppConfig

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    "settings",
    [
        {"key_size": 2048.0},
        {"key_size": True},
        {"key_sise": 4096},
        {"admins": ["a", "a"]},
        {"admins": [""]},
        {"admins": "admin"},
        [],
        {"key_dir": "/abs/keys"},
        {"audit_path": "../audit.jsonl"},
        {"key_dir": ""},
    ],
)
def test_tc34_rejects_invalid_settings(tmp_path, settings):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(settings), encoding="utf-8")
    with pytest.raises(CryptoException):
        AppConfig(path).load()


def test_tc25_accepts_valid_custom_settings(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"key_size": 3072, "admins": ["staff"]}), encoding="utf-8")
    config = AppConfig(path).load()
    assert config.get("key_size") == 3072 and config.get("admins") == ["staff"]


def test_tc25_shipped_config_file_still_loads():
    assert AppConfig(ROOT / "config.json").load().get("key_size") == 2048


def test_role_catalog_in_file_is_ignored_not_trusted(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"role_catalog": {"user": ["assign_roles"]}}), encoding="utf-8")
    catalog = AppConfig(path).load().get("role_catalog")
    assert "assign_roles" not in catalog["user"][1]
