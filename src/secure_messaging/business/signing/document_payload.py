"""Versioned document envelope codec; the signature binds routing and key metadata."""

import json
import re
from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from dataclasses import dataclass
from datetime import datetime

from secure_messaging.entities.identity import DigitalSignature
from secure_messaging.entities.multiuser import Document, SendTransaction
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


def _legacy_bytes(transfer, document):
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


def _routing(transfer):
    return {
        "id": transfer.id,
        "sender": transfer.sender,
        "recipient": transfer.recipient,
        "signature_key": transfer.signing_key_id,
        "encryption_key": transfer.recipient_key_id,
        "sign": transfer.signing_algorithm,
        "encrypt": transfer.encryption_algorithm,
        "at": transfer.sent_at,
    }


@dataclass(frozen=True)
class DocumentPayload:
    """Temporary plaintext package; its transfer provides the canonical metadata."""

    filename: str
    content: bytes
    signature: DigitalSignature
    metadata: SendTransaction

    @property
    def document(self) -> Document:
        return Document(self.filename, self.content)

    @staticmethod
    def signed_bytes(filename: str, content: bytes, metadata: SendTransaction) -> bytes:
        """QT7: bind raw content, UTF-8 name and routing with unambiguous byte lengths."""
        if metadata.signing_format_version == 1:
            return _legacy_bytes(metadata, Document(filename, content))
        if metadata.signing_format_version != 2 or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
            metadata.sent_at,
        ):
            raise CryptoException("Định dạng hoặc thời điểm ký không hợp lệ.")
        fields = (content, filename.encode(), *(s.encode() for s in _routing(metadata).values()))
        return b"\x02" + b"".join(len(s).to_bytes(8, "big") + s for s in fields)

    def encode(self) -> bytes:
        if self.signature.algorithm != self.metadata.signing_algorithm:
            raise CryptoException("Thuật toán chữ ký không khớp giao dịch.")
        return pack(self.document, self.signature.value, self.metadata)

    @classmethod
    def decode(cls, raw: bytes, metadata: SendTransaction):
        document, signature = unpack(raw, metadata)
        if metadata.signing_algorithm is None:
            raise CryptoException("Giao dịch thiếu cấu hình chữ ký.")
        return cls(
            document.name,
            document.content,
            DigitalSignature(
                signature, metadata.sender_id, metadata.signing_algorithm,
                datetime.fromisoformat(metadata.sent_at),
            ),
            metadata,
        )


def signed_bytes(transfer, document):
    """Backwards-compatible interface for existing codec callers."""
    return DocumentPayload.signed_bytes(document.name, document.content, transfer)


def pack(document, signature, transfer):
    if transfer.signing_format_version != 2:
        raise CryptoException("Tài liệu mới phải dùng định dạng v2.")
    return _json(
        {
            "v": 2,
            "routing": _routing(transfer),
            "algorithm": transfer.signing_algorithm,
            "name": document.name,
            "body": b64encode(document.content).decode("ascii"),
            "signature": b64encode(signature).decode("ascii"),
        }
    )


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate field")
    return obj


def unpack(raw, transfer):
    if len(raw) > _MAX_PACKAGE_BYTES:
        raise CryptoException("Gói tài liệu vượt kích thước hỗ trợ.")
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(value, dict) or type(value.get("v")) is not int:
            raise ValueError("Invalid envelope")
        version = value["v"]
        if version not in (1, 2) or version != transfer.signing_format_version:
            raise ValueError("Invalid version")
        if version == 2 and (
            value.pop("routing", None) != _routing(transfer)
            or value.pop("algorithm", None) != transfer.signing_algorithm
        ):
            raise CryptoException(
                "Gói tài liệu không đúng định dạng: thông tin không khớp giao dịch đã lưu."
            )
        if value.keys() != {"v", "name", "body", "signature"}:
            raise ValueError("Unexpected fields")
        signature = b64decode(value["signature"], validate=True)
        if not 0 < len(signature) <= 512:
            raise ValueError("Invalid signature length")
        return validate_document(value["name"], b64decode(value["body"], validate=True)), signature
    except (ValueError, TypeError, Base64Error, RecursionError) as exc:
        raise CryptoException("Gói tài liệu không đúng định dạng.") from exc
