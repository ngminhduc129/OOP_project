# SD01, SD02, SD05, SD06 và SD07 · theo code đa người dùng

SD03/SD04 ở [multiuser_sequences.mmd](multiuser_sequences.mmd). Các sơ đồ dưới đây dùng
`UI` cho `ExchangeConsole` hoặc giao diện đồ họa `DesktopApp` và `ExchangeDesktop`.

`AccessService.require_permission` kiểm tra phiên, trạng thái tài khoản và hợp quyền của các
vai trò đang có. `ExchangeAudit.operation` bao ngoài giao dịch. Khi thành công, dịch vụ
ghi nhật ký SQLite trong cùng giao dịch với thay đổi hoặc lần đọc nghiệp vụ. Chỉ trả dữ
liệu sau khi commit. Khi bị từ chối hoặc gặp lỗi nghiệp vụ, hệ thống rollback rồi ghi
kết quả thất bại trong giao dịch riêng. Nếu không ghi được nhật ký, UI nhận lỗi (TC69).

| Quyền hiệu lực | Thao tác và truy vấn hỗ trợ |
|---|---|
| Công khai | UC9 `register`, UC10 `login`. Khởi tạo quản trị viên chỉ khi chưa có tài khoản. |
| Phiên hợp lệ | UC11 `logout` chỉ cần phiên. UC19 `change_password` cần thêm mật khẩu hiện tại. |
| `OWN_KEYS` | UC3, UC4, UC18 qua `generate`, `replace` và `list_own`. |
| `DOCUMENT_SEND` | UC13 `send`, UC20 `list_sent`, `recipient_ids`, `lookup_public`. |
| `DOCUMENT_RECEIVE` | UC14 `receive`, UC17 `list_inbox`. |
| `ACCOUNT_MANAGE` | UC15 `list_accounts`, `update_profile`, `set_status`. |
| `ROLE_ASSIGN` | UC16 `roles_for_assignment`, `assign_roles`. |
| `KEY_REVOKE` | UC7 `list_for_revocation`, `revoke`. |
| `AUDIT_READ` | UC8 `read_all`. |

UC1, UC2, UC5, UC6 và UC12 nội bộ dùng quyền của luồng gọi. UC13 ký rồi mã hóa cho
người nhận. UC14 giải mã rồi xác minh theo phiên bản khóa trên tài liệu.

## SD01 · Tài khoản và phiên

```mermaid
sequenceDiagram
actor U as Người dùng
participant C as UI
participant A as AccountService
participant X as AccessService
participant R as SqliteAccountRepository
participant L as ExchangeAudit
U->>C: Thiết lập, đăng ký hoặc đăng nhập
alt Cài đặt lần đầu
 C->>A: bootstrap_admin(id, name, password)
 A->>R: is_empty(conn) trong giao dịch ghi
 A->>R: create với user và admin nếu trống
else UC9
 C->>A: register(id, name, password)
 A->>R: Kiểm tra đã có tài khoản hoạt động có ROLE_ASSIGN
 A->>R: create với vai trò user nếu mã chưa dùng
else UC10
 C->>A: login(id, password)
 A->>R: get để kiểm tra mật khẩu
 A->>R: Đọc lại trạng thái và hash trong giao dịch ghi
 A->>R: create_session với hash token và hạn phiên nếu hợp lệ
end
A->>L: append trong giao dịch ghi
A-->>C: Account hoặc Session sau commit
Note over C,A: UC11 và UC19 chỉ dùng phiên sau khi đăng nhập thành công
alt UC19
 C->>A: change_password(token, old_password, new_password, confirmation)
 A->>X: require_session
 A->>A: Kiểm tra mật khẩu hiện tại và xác nhận mật khẩu mới
 A->>X: Kiểm tra lại phiên trong giao dịch ghi
 A->>R: Đối chiếu hash cũ, change và invalidate_sessions
else UC11
 C->>A: logout(token)
 A->>X: require_session
 A->>R: delete_session chỉ với hash của token đang dùng
end
A->>L: append trước commit
A-->>C: Yêu cầu đăng nhập lại
```

TC37–TC39, TC50, TC70–TC71. Đổi mật khẩu thành công hủy tất cả phiên của tài khoản,
kể cả phiên hiện tại. Đổi mật khẩu đăng nhập không đổi mật khẩu bảo vệ khóa riêng.

## SD02 · Khóa cá nhân

```mermaid
sequenceDiagram
actor U as Người dùng
participant C as UI
participant S as VersionedKeyService
participant X as AccessService
participant K as SqliteVersionedKeyRepository
participant L as ExchangeAudit
U->>C: Tạo hoặc thay cặp khóa
C->>S: generate hoặc replace với mật khẩu và xác nhận
S->>X: require_permission(OWN_KEYS)
S->>K: find_latest(conn, owner)
alt UC3 đã có phiên bản hoặc UC18 chưa có phiên bản
 S-->>C: Từ chối và ghi nhật ký
else Đúng vòng đời
 S->>S: Kiểm tra xác nhận, sinh cặp khóa, xuất PKCS#8 mã hóa và xóa khóa tạm
 S->>X: Kiểm lại OWN_KEYS và chủ phiên trong giao dịch ghi
 S->>K: save(conn, version, encrypted_key, expected_latest_id)
 alt Phiên bản mới nhất đã thay đổi
  K-->>S: Báo xung đột
  S-->>C: Rollback và ghi lỗi
 else UC4
  K->>K: Kết thúc phiên bản trước nếu cần và thêm phiên bản mới
  S->>L: append trước commit
  S-->>C: Thông tin khóa mới
 end
end
```

TC15, TC31, TC41–TC42, TC59–TC60, TC62–TC63. UC18 nhận cả khóa đã thu hồi hoặc hết hạn.
`list_own` đọc các phiên bản của chủ phiên. `lookup_public` chỉ đọc khóa công khai
còn hiệu lực của người nhận. Hai thao tác không tải khóa riêng hay hỏi mật khẩu.

## SD05 · Quản trị tài khoản và quyền

```mermaid
sequenceDiagram
actor U as Người được phân quyền
participant C as UI
participant A as AccountService
participant X as AccessService
participant R as SqliteAccountRepository
participant L as ExchangeAudit
U->>C: Sửa tài khoản hoặc gán vai trò
C->>A: update_profile, set_status hoặc assign_roles
Note over A,R: BEGIN IMMEDIATE trước khi đọc quyền và trạng thái
alt UC15
 A->>X: require_permission(ACCOUNT_MANAGE)
 A->>R: Đọc tài khoản và vai trò đích
 A->>A: Kiểm tra phạm vi quản lý
 A->>R: change tên hoặc trạng thái
else UC16
 A->>X: require_permission(ROLE_ASSIGN)
 A->>R: Đọc tài khoản và vai trò đích
 A->>A: Kiểm tra quyền của vai trò cũ và mới trong phạm vi cho phép
 A->>R: set_roles nếu danh sách thay đổi
end
opt Trạng thái hoặc vai trò thực sự thay đổi
 A->>R: active_roles(conn) sau cập nhật
 A->>A: _ensure_assigner kiểm tra ROLE_ASSIGN
 alt Không còn tài khoản hoạt động có ROLE_ASSIGN
  A->>A: Rollback thay đổi
  A->>L: Ghi thất bại trong giao dịch riêng
  A-->>C: Từ chối, giữ phiên cũ
 else Còn người gán vai trò
  A->>R: invalidate_sessions cho tài khoản đích
 end
end
opt Giao dịch hợp lệ
 A->>L: append trước commit
 A-->>C: Xác nhận cập nhật
end
```

TC40, TC51–TC52, TC57–TC58, TC61, TC72. Quyền gán vai trò có thể đến từ `role_manager`
hoặc `admin`. Đổi tên không hủy phiên. Mở khóa không khôi phục phiên cũ.

## SD06 · Thu hồi và nhật ký

```mermaid
sequenceDiagram
actor U as Người được phân quyền
participant C as UI
participant K as VersionedKeyService
participant X as AccessService
participant R as SqliteVersionedKeyRepository
participant A as ExchangeAudit
participant DB as SQLite
alt UC7
 U->>C: Chọn tài khoản và phiên bản cần thu hồi
 C->>K: list_for_revocation(token, owner)
 K->>X: require_permission(KEY_REVOKE)
 K->>R: list_versions(conn, owner)
 K->>A: append trước khi trả danh sách
 C->>K: revoke(token, owner, key_id) sau xác nhận
 K->>X: require_permission(KEY_REVOKE)
 K->>R: revoke với đúng chủ sở hữu và mã phiên bản
 R->>DB: Ghi revoked, revoked_at và kết thúc phiên bản nếu cần
 K->>A: append với người thao tác và chủ khóa kèm mã khóa
 K-->>C: Xác nhận sau commit
else UC8
 U->>C: Xem nhật ký
 C->>A: read_all(token)
 A->>X: require_permission(AUDIT_READ)
 A->>DB: Đọc sự kiện theo thứ tự seq
 A->>DB: Ghi view_audit của lần xem này
 A-->>C: Trả danh sách đã đọc sau commit
end
```

TC16, TC24, TC52, TC76. Bản ghi `view_audit` vừa tạo xuất hiện ở lần đọc tiếp theo.
Từ chối thu hồi vẫn ghi người thao tác và đích nếu xác định được.

## SD07 · Hộp thư đến và lịch sử gửi

```mermaid
sequenceDiagram
actor U as Người dùng
participant C as UI
participant D as DocumentService
participant X as AccessService
participant R as SqliteDocumentRepository
participant A as ExchangeAudit
U->>C: Xem hộp thư hoặc lịch sử gửi
alt UC17
 C->>D: list_inbox(token)
 D->>X: require_permission(DOCUMENT_RECEIVE)
 D->>R: list_inbox(conn, owner)
 R-->>D: Mã, người gửi và thời gian của các lượt SENT gửi cho owner
else UC20
 C->>D: list_sent(token)
 D->>X: require_permission(DOCUMENT_SEND)
 D->>R: list_sent(conn, owner)
 R-->>D: Lượt SENT và FAILED của owner kèm lý do lỗi
end
D->>A: Ghi truy vấn của chủ phiên kể cả danh sách rỗng
alt Commit thành công
 D-->>C: Trả danh sách không có nội dung tài liệu
else Ghi nhật ký hoặc commit thất bại
 D-->>C: Báo lỗi và không trả danh sách
end
```

TC48, TC66–TC68, TC77–TC78. Dịch vụ lấy `owner` từ phiên và kiểm tra quyền trước
khi truy vấn. Chọn một mục trong hộp thư mới gọi UC14 để mở tài liệu.
