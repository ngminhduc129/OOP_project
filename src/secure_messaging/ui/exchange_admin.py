"""Administration panels. Each service operation rechecks the caller's grants."""

import tkinter as tk
from datetime import datetime, timedelta
from tkinter import messagebox, ttk

from secure_messaging.services.access_service import ROLES
from secure_messaging.ui import theme
from secure_messaging.ui.exchange_console import _REASONS
from secure_messaging.ui.exchange_widgets import (
    AMBER,
    INK,
    Table,
    combobox,
    field,
    line,
    local_time,
    paragraph,
    surface,
)

ROLE_NAMES = {
    "user": "Người dùng",
    "admin": "Quản trị viên",
    "auditor": "Xem nhật ký",
    "key_officer": "Thu hồi khóa",
    "account_manager": "Quản lý tài khoản",
    "role_manager": "Gán vai trò",
}
ACTIONS = {
    "sign": "Ký dữ liệu",
    "verify": "Kiểm tra chữ ký",
    "encrypt": "Mã hóa dữ liệu",
    "decrypt": "Giải mã dữ liệu",
    "list_inbox": "Xem hộp thư",
    "list_sent": "Xem lịch sử gửi",
    "list_own_keys": "Xem khóa cá nhân",
    "list_keys_for_revocation": "Xem khóa hệ thống",
    "lookup_public_key": "Tra khóa công khai",
    "recipient_ids": "Tìm người nhận",
    "list_accounts": "Xem tài khoản",
    "roles_for_assignment": "Xem vai trò",
    "tool_sign": "Ký số",
    "tool_verify": "Xác minh chữ ký",
    "tool_encrypt": "Mã hóa",
    "tool_decrypt": "Giải mã",
    "bootstrap_admin": "Tạo quản trị viên",
    "register": "Đăng ký",
    "login": "Đăng nhập",
    "logout": "Đăng xuất",
    "change_password": "Đổi mật khẩu",
    "create_key": "Tạo khóa",
    "replace_key": "Thay khóa",
    "revoke_key": "Thu hồi khóa",
    "view_audit": "Xem nhật ký",
    "send_document": "Gửi tài liệu",
    "receive_document": "Nhận tài liệu",
    "set_status": "Đổi trạng thái",
    "update_profile": "Đổi tên",
    "assign_roles": "Gán vai trò",
}


AUDIT_PAGE_SIZE = 50


def _audit_matches(events, query, days, result, today):
    """Filter the whole authorized snapshot before taking a visible slice."""
    if not query and not days and not result:
        return range(len(events))
    start = today - timedelta(days=days - 1) if days else None
    indexes = []
    for index, event in enumerate(events):
        ok = event.result == "ok"
        if result and (result == 1) != ok:
            continue
        if start and datetime.fromisoformat(event.at).astimezone().date() < start:
            continue
        if query:
            action = ACTIONS.get(event.action, event.action)
            if query not in f"{event.actor} {event.action} {action} {event.subject}".casefold():
                continue
        indexes.append(index)
    return indexes


def _audit_rows(events, indexes):
    """Format only rows which will be drawn, not the rest of the log."""
    rows = []
    for index in indexes:
        event = events[index]
        ok = event.result == "ok"
        cells = (
            event.actor,
            ACTIONS.get(event.action, event.action),
            "Thành công" if ok else "Thất bại",
            local_time(event.at),
        )
        rows.append((str(index), event, cells, "" if ok else "error"))
    return rows


class AdminPages:
    def __init__(self, window):
        self.w = window

    def users(self):
        w = self.w
        accounts = w.exchange.accounts
        paragraph(w.body, "Chọn tài khoản để đổi tên hoặc thay đổi trạng thái truy cập.")
        account_list = surface(w.body, title="Danh sách tài khoản", expand=True)
        search = field(account_list, "Tìm theo tên hoặc mã tài khoản")
        table = Table(
            account_list,
            [("Tài khoản", 102), ("Tên hiển thị", 130), ("Trạng thái", 100)],
            "Chưa có tài khoản.",
            4,
        )
        details = surface(w.body, title="Tài khoản đang chọn")
        name = field(details, "Tên hiển thị")
        controls = line(details, theme.S4)

        def select(_=None):
            item = table.selected()
            if item:
                name.set(item.name)
                toggle.configure(text="Khóa tài khoản" if item.active else "Mở khóa")

        def refresh():
            users = accounts.list_accounts(w.token)
            name.set("")
            table.fill(
                [
                    (
                        a.id,
                        a,
                        (a.id, a.name, "Hoạt động" if a.active else "Đã khóa"),
                        "" if a.active else "warning",
                    )
                    for a in users
                    if search.get().strip().casefold() in f"{a.id} {a.name}".casefold()
                ]
            )
            select()

        def update(status):
            item = table.selected()
            if not item:
                return
            if status:
                action = "Khóa" if item.active else "Mở khóa"
                if not messagebox.askyesno(action, f"{action} tài khoản {item.id}?", parent=w.top):
                    return
                accounts.set_status(w.token, item.id, not item.active)
            else:
                accounts.update_profile(w.token, item.id, name.get())
            w.app.changed(w)
            w.sync()
            if w in w.app.windows:
                w.notice("Đã cập nhật tài khoản.")

        w.action(controls, "Lưu tên", lambda: update(False), primary=True).pack(side="left")
        toggle = w.action(controls, "Khóa tài khoản", lambda: update(True))
        toggle.pack(side="left", padx=theme.S8)
        def hide():
            search.set("")
            name.set("")
            table.fill([])
            toggle.configure(text="Khóa tài khoản")

        table.view.bind("<<TreeviewSelect>>", select)
        search.trace_add("write", lambda *_: w.call(refresh) if w.page == "users" else None)
        w.refresh = refresh
        w.on_hide = hide
        refresh()

    def roles(self):
        w = self.w
        accounts = w.exchange.accounts
        paragraph(
            w.body,
            "Tra cứu tài khoản rồi chọn các quyền cần giữ. Đổi vai trò sẽ "
            "kết thúc phiên đăng nhập hiện tại của người đó.",
        )
        target = surface(w.body, title="Tra cứu tài khoản")
        owner = field(target, "Mã tài khoản", initial="alice" if w.sample else "")
        permissions = surface(w.body, title="Vai trò được gán")
        choices = {}
        loaded = None

        def lookup():
            nonlocal loaded
            loaded = None
            found = accounts.roles_for_assignment(w.token, owner.get())
            for name, check in choices.items():
                check.set(name in found)
            loaded = owner.get().strip().lower()
            w.notice(f"Đã tải vai trò của {loaded}.")

        w.action(target, "Tra cứu", lookup).pack(anchor="w", pady=theme.S4)
        for role in ROLES:
            value = tk.BooleanVar(permissions, value=role == "user")
            choices[role] = value
            ttk.Checkbutton(
                permissions,
                text=ROLE_NAMES[role],
                variable=value,
                state="disabled" if role == "user" else "normal",
            ).pack(anchor="w", pady=(0, theme.S4))

        def assign():
            if not loaded or owner.get().strip().lower() != loaded:
                w.notice("Hãy tra cứu đúng tài khoản trước khi lưu.", AMBER)
                return
            wanted = [role for role, check in choices.items() if check.get()]
            if not messagebox.askyesno("Xác nhận", f"Cập nhật vai trò của {loaded}?", parent=w.top):
                return
            accounts.assign_roles(w.token, loaded, wanted)
            w.app.changed(w)
            w.sync()
            if w in w.app.windows:
                w.notice("Đã lưu vai trò.")

        w.action(w.body, "Lưu vai trò", assign, primary=True).pack(fill="x", pady=theme.S8)

        def hide():
            nonlocal loaded
            loaded = None
            owner.set("alice" if w.sample else "")
            for role, value in choices.items():
                value.set(role == "user")

        w.on_hide = hide
        if w.sample:
            w.on_show = lookup
            lookup()

    def revoke(self):
        from secure_messaging.ui.exchange_desktop import key_state

        w = self.w
        paragraph(
            w.body,
            "Chọn đúng phiên bản cần thu hồi. Thao tác này sẽ chặn cả tài liệu cũ dùng khóa đó.",
            AMBER,
        )
        keys = surface(w.body, title="Phiên bản khóa", expand=True)
        owner = field(keys, "Mã chủ khóa", initial="alice" if w.sample else "")
        table = Table(
            keys,
            [("Loại", 65), ("Trạng thái", 105), ("Ngày tạo", 102), ("Mã phiên bản", 255)],
            "Chưa có phiên bản khóa.",
            4,
        )

        def refresh():
            table.fill([])
            if not owner.get().strip():
                w.notice("Nhập mã chủ khóa và bấm Làm mới.", AMBER)
                return
            versions = w.exchange.keys.list_for_revocation(w.token, owner.get())
            table.fill(
                [
                    (
                        k.id,
                        k,
                        (k.algorithm, key_state(k), local_time(k.starts)[:10], k.id),
                        "error"
                        if k.revoked
                        else "success"
                        if key_state(k) == "Hiện hành"
                        else "warning",
                    )
                    for k in versions
                ]
            )

        def revoke_key():
            key = table.selected()
            if not key or key.owner != owner.get().strip().lower():
                w.notice("Bấm Làm mới rồi chọn phiên bản của đúng chủ khóa.", AMBER)
                return
            if not messagebox.askyesno(
                "Thu hồi khóa",
                f"Thu hồi khóa {key.algorithm} của {key.owner}?\n{key.id}\n\n"
                "Tài liệu dùng khóa này sẽ không mở lại được.",
                parent=w.top,
            ):
                return
            w.exchange.keys.revoke(w.token, key.owner, key.id)
            refresh()
            w.app.changed(w)
            w.notice(f"Đã thu hồi khóa của {key.owner}.")

        w.action(w.body, "Thu hồi phiên bản đã chọn", revoke_key, danger=True).pack(fill="x")

        def hide():
            owner.set("alice" if w.sample else "")
            table.fill([])

        w.refresh = refresh
        w.on_hide = hide
        refresh()

    def audit(self):
        w = self.w
        paragraph(w.body, "Hoạt động mới nhất ở đầu bảng. Chọn một dòng để xem chi tiết.")
        query_panel = surface(w.body, title="Bộ lọc nhật ký")
        search = field(query_panel, "Tìm tài khoản, thao tác hoặc mã giao dịch")
        filters = line(query_panel)
        period = combobox(
            filters,
            state="readonly",
            width=12,
            values=("Mọi lúc", "Hôm nay", "7 ngày qua", "30 ngày qua"),
        )
        result = combobox(
            filters, state="readonly", width=13, values=("Mọi kết quả", "Thành công", "Thất bại")
        )
        period.current(0)
        result.current(0)
        period.pack(side="left", fill="x", expand=True, padx=(0, theme.S4))
        result.pack(side="left", fill="x", expand=True)
        log = surface(w.body, title="Hoạt động", expand=True)
        table = Table(
            log,
            [("Tài khoản", 90), ("Hoạt động", 125), ("Kết quả", 100), ("Thời gian", 160)],
            "Chưa có hoạt động phù hợp.",
            4,
        )
        detail = paragraph(log, "", INK, pady=0)
        events = []

        def select(_=None):
            event = table.selected()
            if event:
                description = {
                    "ok": "Thành công",
                    "denied": "Từ chối do quyền, phiên hoặc thông tin xác thực.",
                    "invalid": "Chữ ký không hợp lệ.",
                    "error": "Thao tác thất bại.",
                    **_REASONS,
                }.get(event.result, event.reason or event.result)
                if event.result == "Key revoked":
                    description = "Key revoked · Khóa đã bị thu hồi."
                detail.configure(
                    text=f"{local_time(event.at)}   ·   {event.subject}\n"
                    f"{ACTIONS.get(event.action, event.action)}   ·   "
                    f"{description}"
                )
            else:
                detail.configure(text="")

        controls = line(log, theme.S4)
        page = 0
        matches = range(0)

        def move(delta):
            nonlocal page
            page += delta
            render()

        previous = w.action(controls, "Trang trước", lambda: move(-1))
        previous.pack(side="left")
        following = w.action(controls, "Trang sau", lambda: move(1))
        following.pack(side="left", padx=theme.S8)
        page_info = paragraph(controls, "", size=theme.SMALL, pady=0)
        page_info.pack_configure(side="left", fill="x", expand=True)

        def render():
            nonlocal page
            total = len(matches)
            last_page = max(0, (total - 1) // AUDIT_PAGE_SIZE)
            page = min(max(0, page), last_page)
            start = page * AUDIT_PAGE_SIZE
            stop = min(total, start + AUDIT_PAGE_SIZE)
            # Positional IDs can name a different record after an append or filter.
            selected_rows = table.view.selection()
            if selected_rows:
                table.view.selection_remove(*selected_rows)
            table.fill(_audit_rows(events, matches[start:stop]), select_first=False)
            previous.configure(state="normal" if page else "disabled")
            following.configure(state="normal" if page < last_page else "disabled")
            page_info.configure(
                text=f"{start + 1}–{stop} / {total} mục" if total else "0 mục"
            )
            select()

        def apply(*_, reset_page=True):
            nonlocal matches, page
            if w.closed or w.page != "audit":
                return
            query = search.get().strip().casefold()
            days = (None, 1, 7, 30)[period.current()]
            matches = _audit_matches(events, query, days, result.current(), datetime.now().date())
            if reset_page:
                page = 0
            render()

        search_job = None

        def cancel_search(_=None):
            nonlocal search_job
            if search_job is not None:
                log.after_cancel(search_job)
                search_job = None

        def run_search():
            nonlocal search_job
            search_job = None
            apply()

        def queue_search(*_):
            nonlocal search_job
            cancel_search()
            if not w.closed and w.page == "audit":
                search_job = log.after(120, run_search)

        def clear_snapshot():
            nonlocal matches, page
            events.clear()
            matches, page = range(0), 0
            table.fill([], select_first=False)
            detail.configure(text="")
            page_info.configure(text="0 mục")
            previous.configure(state="disabled")
            following.configure(state="disabled")

        def render_events(snapshot):
            events[:] = reversed(snapshot)
            apply(reset_page=False)

        def refresh():
            cancel_search()
            w.load_page_data(w.exchange.audit.read_all, render_events, clear_snapshot)

        table.view.bind("<<TreeviewSelect>>", select)
        search.trace_add("write", queue_search)
        for widget in (period, result):
            widget.bind("<<ComboboxSelected>>", apply)
        log.bind("<Destroy>", cancel_search, add="+")

        def hide():
            cancel_search()
            clear_snapshot()
            search.set("")
            period.current(0)
            result.current(0)

        w.refresh = refresh
        w.on_hide = hide
        refresh()
