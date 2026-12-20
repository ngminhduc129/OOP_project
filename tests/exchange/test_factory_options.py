"""T37 selection rules shared by the tools, desktop and console."""

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory, signing_profile


@pytest.mark.parametrize("key, count", [("RSA", 3), ("ECC", 1)])
def test_every_displayed_choice_constructs_the_advertised_strategy(key, count):
    name, options = CryptoContextFactory.signing_options(key)
    assert len(options) == count
    assert CryptoContextFactory.legacy_signer(key).algorithm == name
    for label in options:
        profile = signing_profile(key, label.replace("-", ""))
        signer = CryptoContextFactory.create_signer(2, profile)
        assert signer.key_type == key and signer.algorithm == profile
    assert CipherFactory.encryption_label(key).startswith(key)


def test_ui_key_lengths_match_factory_and_reject_unknown_profiles():
    assert CipherFactory.symmetric_bits("AES") == (128, 192, 256)
    assert CipherFactory.symmetric_bits("CHACHA20") == (256,)
    for kind in CipherFactory.supported_asymmetric():
        assert not CipherFactory.symmetric_bits(kind.value)
    with pytest.raises(CryptoException):
        CryptoContextFactory.signing_options("unknown")
    with pytest.raises(CryptoException):
        CipherFactory.asymmetric_kind("AES")
    with pytest.raises(CryptoException):
        signing_profile("ECC", "SHA512")
