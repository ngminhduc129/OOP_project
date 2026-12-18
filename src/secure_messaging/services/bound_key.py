class BoundKey:
    """SecureMessenger contract adapter that permits only an already authorized private key."""

    def __init__(self, owner, pair):
        self._owner, self._pair = owner, pair

    def ensure_usable(self, owner):
        if owner != self._owner or self._pair is None:
            raise PermissionError("Không có khóa ký được phép sử dụng.")
        return self._pair
