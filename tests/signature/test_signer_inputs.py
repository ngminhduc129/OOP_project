"""Ca biên bổ sung cho ký và xác minh (TC17, TC20)."""

import pytest

from secure_messaging.business.signing.signers import EcdsaSigner, HashService, RsaSigner
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.key_service import generate_key_pair


class _BrokenPublicKey:
    def __init__(self, algorithm):
        self.algorithm = algorithm

    def export(self):
        return b"not-a-der-key"


@pytest.fixture(scope="module")
def ecc_pair():
    return generate_key_pair("ECC")


def test_tc20_verify_returns_false_for_malformed_public_key(ecc_pair):
    digest = HashService.sha256(b"msg")
    signature = EcdsaSigner().sign(digest, ecc_pair.private)
    assert EcdsaSigner().verify(digest, signature, _BrokenPublicKey("ECC")) is False


@pytest.mark.parametrize("digest, signature", [("x" * 32, b"sig"), (b"x" * 32, "sig")])
def test_tc20_verify_returns_false_for_non_bytes(ecc_pair, digest, signature):
    assert EcdsaSigner().verify(digest, signature, ecc_pair.public) is False


def test_tc17_sign_rejects_non_bytes_digest(ecc_pair):
    with pytest.raises(CryptoException):
        EcdsaSigner().sign("x" * 32, ecc_pair.private)


def test_tc17_rsa_signer_rejects_ecc_key(ecc_pair):
    with pytest.raises(CryptoException):
        RsaSigner().sign(HashService.sha256(b"msg"), ecc_pair.private)
