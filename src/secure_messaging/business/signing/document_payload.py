"""Versioned document envelope codec; the signature binds routing and key metadata."""

import json
import re
from base64 import b64decode, b64encode
from binascii import Error as Base64Error

from secure_messaging.entities.multiuser import Document
from secure_messaging.infrastructure.exceptions import CryptoException

MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
_MAX_PACKAGE_BYTES = (MAX_DOCUMENT_BYTES * 4 // 3) + 16384
_INVALID_NAME = re.compile(r'[<>:"/\\|?*]')


def validate_document(name, content):
    if (
        not isinstance(content, bytes)
        or len(content) > MAX_DOCUMENT_BYTES
        or not isinstance(name, str)
        or not 1 <= len(name) <= 160
        or not name.isprintable()
        or name in {".", ".."}
        or _INVALID_NAME.search(name)
    ):
        raise CryptoException("Tên tệp không hợp lệ hoặc nội dung vượt 8 MiB.")
    return Document(name, content)


def _json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode(
        "ascii"
    )


def signed_bytes(transfer, document):
    header = _json(
        {
            "v": 1,
            "id": transfer.id,
            "sender": transfer.sender,
            "recipient": transfer.recipient,
            "at": transfer.sent_at,
            "signature_key": transfer.signing_key_id,
            "encryption_key": transfer.recipient_key_id,
            "sign": transfer.signing_algorithm,
            "encrypt": transfer.encryption_algorithm,
            "name": document.name,
            "size": len(document.content),
        }
    )
    return b"CryptoLab/Document/v1\0" + len(header).to_bytes(4, "big") + header + document.content


def pack(document, signature):
    return _json(
        {
            "v": 1,
            "name": document.name,
            "body": b64encode(document.content).decode("ascii"),
            "signature": b64encode(signature).decode("ascii"),
        }
    )


def unpack(raw):
    if len(raw) > _MAX_PACKAGE_BYTES:
        raise CryptoException("Gói tài liệu vượt kích thước hỗ trợ.")
    try:
        value = json.loads(raw)
        if (
            not isinstance(value, dict)
            or value.keys() != {"v", "name", "body", "signature"}
            or type(value["v"]) is not int
            or value["v"] != 1
        ):
            raise ValueError("Invalid envelope")
        signature = b64decode(value["signature"], validate=True)
        if not 0 < len(signature) <= 512:
            raise ValueError("Invalid signature length")
        return validate_document(value["name"], b64decode(value["body"], validate=True)), signature
    except (ValueError, TypeError, Base64Error, RecursionError) as exc:
        raise CryptoException("Gói tài liệu không đúng định dạng.") from exc
