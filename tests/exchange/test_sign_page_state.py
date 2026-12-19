"""Signing presentation rules can be tested without a Tk display."""

from itertools import product

from secure_messaging.ui.sign_page import can_sign, current_step, format_signature_metadata


def test_can_sign_requires_input_key_and_idle():
    for present, key, operation in product(
        (False, True), (False, True), (None, "file", "sign", "save")
    ):
        assert can_sign(present, key, operation) is (present and key and operation is None)


def test_current_step_follows_input_and_signed_result():
    assert current_step(False, False) == 0
    assert current_step(True, False) == 1
    assert current_step(True, True) == 2


def test_metadata_only_formats_existing_signature_values():
    metadata = {
        "value": "AQID",
        "signer_id": "alice",
        "algorithm": "RSA-PSS",
        "key_id": "abcdef1234567890",
    }
    assert format_signature_metadata(metadata, "18/12/2026 23:00:00") == (
        "Người ký: alice    ·    RSA-PSS\n"
        "18/12/2026 23:00:00    ·    Chữ ký: 3 byte\n"
        "Mã khóa: abcdef123456…"
    )


def test_password_preedit_hidden_without_discarding_committed_unicode():
    from secure_messaging.ui.win_ime import filter_password_ime

    assert filter_password_ime(0x0281, 1, 0xC000000F) == (0x0281, 1, 0)
    assert filter_password_ime(0x010D, 0, 0) is None
    assert filter_password_ime(0x010F, 0, 0x0008) is None
    assert filter_password_ime(0x0282, 0x0005, 0) is None
    assert filter_password_ime(0x010F, 0, 0x0800) == (0x010F, 0, 0x0800)
    assert filter_password_ime(0x0102, 97, 0) == (0x0102, 97, 0)
