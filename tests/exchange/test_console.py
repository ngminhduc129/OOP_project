"""Entry-point smoke test for the same menu used by the standalone executable."""

from collections import deque

from secure_messaging.__main__ import main
from secure_messaging.services.exchange import Exchange


def test_console_two_accounts_send_and_receive(monkeypatch, tmp_path, capsys):
    db = tmp_path / "session.sqlite3"
    setup = Exchange(db)
    setup.accounts.bootstrap_admin("admin", "Admin", "test-signin-secret")
    for person in ("alice", "bobby"):
        setup.accounts.register(person, person, "test-signin-secret")
        token = setup.accounts.login(person, "test-signin-secret").token
        setup.keys.generate(token, "ECC", b"test-pkcs8", b"test-pkcs8")
        setup.accounts.logout(token)
    # Actuate the actual entry point and menu without automating a real terminal password.
    inputs = deque(
        [
            "2",
            "alice",
            "3",
            "bobby",
            "",
            "hello from the console",
            "8",
            "2",
            "bobby",
            "4",
            "@transfer",
            "",
            "0",
        ]
    )
    secrets = deque(["test-signin-secret", "test-pkcs8", "test-signin-secret", "test-pkcs8"])

    def enter(_prompt):
        value = inputs.popleft()
        if value == "@transfer":
            token = setup.accounts.login("bobby", "test-signin-secret").token
            try:
                return setup.documents.list_inbox(token)[0].id
            finally:
                setup.accounts.logout(token)
        return value

    monkeypatch.setattr("builtins.input", enter)
    monkeypatch.setattr(
        "secure_messaging.ui.exchange_console.getpass", lambda _prompt: secrets.popleft()
    )
    monkeypatch.setattr("sys.argv", ["cryptolab", "--db", str(db), "--console"])
    main()
    output = capsys.readouterr().out
    assert "Đã gửi" in output and "Đã xác minh chữ ký" in output
    assert output.count("hello from the console") == 1
    assert not inputs and not secrets
