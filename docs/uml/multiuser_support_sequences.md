# SD01, SD02, SD05, SD06 và SD07 · theo code đa người dùng

SD03/SD04 ở [multiuser_sequences.mmd](multiuser_sequences.mmd).

## SD01 · Tài khoản và phiên
```mermaid
sequenceDiagram
actor U as Người dùng
participant C as ExchangeConsole
participant A as AccountService
participant X as AccessService
participant R as SqliteAccountRepository
U->>C: đăng ký hoặc đăng nhập
C->>A: register / login
A->>R: lưu hash có salt hoặc kiểm hash và trạng thái
alt đăng nhập hợp lệ
 A->>R: lưu hash của token + hạn phiên
 A-->>C: Session
else sai hoặc bị khóa
 A-->>C: từ chối
end
U->>C: đổi mật khẩu hoặc đăng xuất
C->>A: change_password / logout
A->>X: require_session
A->>R: đổi hash + hủy phiên hoặc hủy phiên đang dùng
```

## SD02 · Khóa cá nhân
```mermaid
sequenceDiagram
actor U as Người dùng
participant C as ExchangeConsole
participant X as AccessService
participant S as VersionedKeyService
participant K as SqliteVersionedKeyRepository
U->>C: tạo hoặc thay khóa
C->>S: generate / replace(token, thuật toán, mật khẩu)
S->>X: xác thực và kiểm quyền own_keys
S->>K: đọc khóa hiện hành
S->>S: sinh khóa phù hợp và mã hóa PKCS#8
S->>X: kiểm lại phiên
S->>K: activate trong một transaction
alt lưu thành công
 K-->>S: khóa mới hiện hành, khóa cũ lưu lịch sử
else lỗi lưu hoặc thay đổi đồng thời
 K-->>S: rollback, giữ trạng thái cũ
end
S-->>C: metadata khóa hoặc lỗi
```

## SD05 · Quản trị tài khoản và quyền
```mermaid
sequenceDiagram
actor U as Quản trị được phân quyền
participant C as ExchangeConsole
participant A as AccountService
participant X as AccessService
participant R as SqliteAccountRepository
participant DB as SQLite
U->>C: cập nhật hồ sơ/trạng thái hoặc gán vai trò
C->>A: update_profile / set_status / assign_roles
A->>X: kiểm phiên và quyền tương ứng
alt thiếu quyền hoặc vượt quyền
 A-->>C: từ chối, không thay đổi dữ liệu
else được phép
 A->>R: chỉ cập nhật trường thuộc use case
 opt khóa/mở hoặc đổi vai trò có hiệu lực
  A->>R: hủy các phiên của tài khoản
 end
 A->>DB: ghi audit cùng giao dịch
 A-->>C: xác nhận sau commit
end
```

## SD06 · Thu hồi và nhật ký
```mermaid
sequenceDiagram
actor U as Quản trị được phân quyền
participant C as ExchangeConsole
participant K as VersionedKeyService
participant A as ExchangeAudit
participant X as AccessService
participant R as SQLite
U->>C: thu hồi đúng mã khóa
C->>K: revoke(token, owner, keyId)
K->>X: require_permission(revoke_key)
K->>R: đặt revoked + ghi audit rồi commit
U->>C: xem nhật ký
C->>A: read_all(token)
A->>X: require_permission(view_audit)
A->>R: ghi truy cập và lấy metadata
A-->>C: danh sách sự kiện
```

## SD07 · Lịch sử gửi
```mermaid
sequenceDiagram
actor U as Người dùng
participant C as ExchangeConsole
participant D as DocumentService
participant X as AccessService
participant R as IDocumentRepository
U->>C: xem lịch sử gửi
C->>D: list_sent(token)
D->>X: require_permission(document_send)
D->>R: list_sent(chủ phiên)
R-->>D: metadata SENT và FAILED, không chứa bản rõ
D-->>C: kết quả hoặc rỗng
```
