"""QT20: người nhận phải là tài khoản khác người gửi (UC13)."""

from secure_messaging.services.exchange import Exchange

LOGIN = "self-send-login"
KEY = b"self-send-protection"


def test_sending_to_yourself_fails_without_delivery(tmp_path):
    x = Exchange(tmp_path / "self.sqlite3")
    x.accounts.bootstrap_admin("admin", "Admin", LOGIN)
    x.accounts.register("alice", "Alice", LOGIN)
    alice = x.accounts.login("alice", LOGIN).token
    x.keys.generate(alice, "ECC", KEY, KEY)
    assert "alice" not in x.accounts.recipient_ids(alice)
    tx = x.documents.send(alice, "alice", "a.txt", b"hello", KEY)
    assert tx.status == "FAILED" and tx.reason == "invalid_recipient"
