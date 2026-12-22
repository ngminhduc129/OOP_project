"""Mật khẩu bảo vệ khóa riêng có độ dài tối thiểu như mật khẩu đăng nhập (QT12)."""

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.exchange import Exchange

LOGIN = "key-password-login"


@pytest.mark.parametrize("password", [b"1", b"1234567", b"x" * 129])
def test_short_or_long_key_password_is_rejected(tmp_path, password):
    x = Exchange(tmp_path / "keys.sqlite3")
    x.accounts.bootstrap_admin("admin", "Admin", LOGIN)
    token = x.accounts.login("admin", LOGIN).token
    with pytest.raises(CryptoException):
        x.keys.generate(token, "ECC", password, password)
    assert x.keys.list_own(token) == []
