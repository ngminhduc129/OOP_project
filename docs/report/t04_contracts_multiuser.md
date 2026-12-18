# T04 · Hợp đồng tích hợp CryptoLab đa người dùng

Các hợp đồng dưới đây kết nối Console và Desktop với SQLite theo SD01–SD07, UC1–UC20 và QT1–QT22 trong Sheet. UC20 của bản đã chốt phạm vi là **Xem lịch sử gửi tài liệu**, không phải cấu hình mật mã.

| Hợp đồng | Nhận | Trả / lỗi | Điều kiện |
|---|---|---|---|
| AccessService.require_session / require_permission | Kết nối SQLite, token ngẫu nhiên, quyền | Account của phiên; PermissionError nếu hết hạn, bị vô hiệu hoặc thiếu quyền | Không nhận actor tự khai. Dịch vụ kiểm quyền, UI chỉ ẩn hiện menu. |
| AccountService.register / login / change_password / logout | Định danh, mật khẩu hoặc token | Tài khoản / Session; mã trùng, sai mật khẩu, hết phiên bị từ chối | Chỉ băm mật khẩu đăng nhập và token lưu DB; đổi mật khẩu, khóa tài khoản và đổi vai trò đều hủy các phiên liên quan. |
| VersionedKeyService.get_public_key / private_material | Chủ, mã khóa, mục đích, thời điểm giao dịch; private dùng Account đã xác thực | KeyVersion + DER hoặc PEM mã hóa cần mở bằng mật khẩu bảo vệ; không tự chuyển sang khóa khác | Ký/mã hóa mới: hiện hành còn hạn. Mở/xác minh: đúng mã và hiệu lực lịch sử. Thu hồi: chặn mọi mục đích. |
| IDocumentRepository.commit_outcome | Kết nối đang trong transaction, Transfer, bản mã nếu thành công | Một dòng duy nhất theo mã; SQLite rollback khi lỗi | Lịch sử và hộp thư là hai cách đọc cùng bản ghi. Thất bại chỉ chứa metadata đã có, không có bản mã. |
| DocumentService.send | Token, mã người nhận, tên, bytes, mật khẩu khóa ký, hash_algorithm | Transfer SENT hoặc FAILED; phiên không hợp lệ ngay đầu không tạo giao dịch | Tra người nhận trước khi ký. Ký metadata + nội dung; RSA hybrid / ECIES mã hóa gói. Tại commit kiểm lại phiên, người nhận và đúng hai khóa hiện hành. |
| DocumentService.receive / list_inbox / list_sent | Token, mã giao dịch và mật khẩu khóa nhận nếu mở | Document chỉ sau xác minh; danh sách chỉ thuộc người gọi | Truy vấn theo (recipient, id) trước khi đọc khóa. Đối chiếu phiên, hai khóa và bản ghi lần nữa trước khi trả bản rõ. |

## T67–T72 · Giao dịch, chữ ký và phân quyền

- `SqliteUnitOfWork.transaction(write=True)` dùng `BEGIN IMMEDIATE` trước lần đọc quyết định. Mỗi lượt có kết nối riêng. Dịch vụ gọi `ExchangeAudit.append` trên cùng kết nối với thay đổi dữ liệu. Khi gặp lỗi, giao dịch được hoàn tác trước khi thử ghi lỗi riêng. Lỗi lưu nhật ký không được báo thành công.
- `ExchangeAudit.read_all` đọc danh sách trước khi ghi lượt xem. UC8, UC17 và UC20 chỉ trả kết quả sau commit. UC17 chỉ trả mã, người gửi và thời điểm. UC20 có lý do cho giao dịch lỗi.
- `CryptoContextFactory.create_context` đăng ký một Observer riêng mỗi lượt. `create_signer(version, profile)` kiểm danh sách cho phép. Tài liệu trong kho cũ giữ nguyên cách ký và xác minh v1. V2 ký byte 0x02 và mười trường có tiền tố độ dài 8 byte big-endian theo QT7. Tên tài liệu mã hóa UTF-8. Thời gian giao dịch ở UTC với độ chính xác mili giây.
- Quyền `OWN_KEYS` được kiểm trước khi đọc và trước khi lưu. `find_latest` trả cả khóa đã thu hồi hoặc hết hạn. `save` từ chối nếu `expected_latest_id` không khớp. `IPrivateKeyReader` chỉ đọc PKCS#8 mã hóa. Mở khóa diễn ra ngoài giao dịch ghi.
- `AccountService` chỉ cho tạo quản trị viên đầu tiên trên kho trống. Sau khi cập nhật, phải còn ít nhất một tài khoản hoạt động có `ROLE_ASSIGN`. Đổi mật khẩu, khóa tài khoản hoặc thay vai trò đều hủy mọi phiên trong cùng giao dịch.

## Tương thích với bản cũ

Các lời gọi `ICipher`, `ISigner.sign/verify`, kho khóa nền, `KeyPair` và `BigIntCalculator` vẫn dùng được. Mỗi signer khai báo loại khóa và thuật toán băm. RSA/ECIES nhận thêm `VerificationKey` chỉ có DER để mã hóa; gọi giải mã với đối tượng đó bị chặn. Kho theo phiên bản là giao diện mới độc lập với kho nền. `SecureMessenger` dùng một khóa ký đã được cấp qua adapter, không chuyển quyền quản lý tài khoản hoặc hộp thư sang bộ mật mã.

## Ranh giới commit và thời điểm

Thời điểm bên trong chữ ký được hệ thống cấp ngay trước khi ký. Chỉ giao nếu phiên, tài khoản đích và cả hai phiên bản khóa vẫn hợp lệ tại bước ghi; không giữ lock ghi trong khi nhập mật khẩu hay làm mật mã. Luồng nhận dùng thời điểm đã ký để chọn phiên bản lịch sử, không dùng khóa hiện hành làm fallback. Một sự cố khiến DB không ghi được cả bản ghi lỗi không thể báo “Gửi lỗi” đã được lưu; UI báo không hoàn tất.

## T11/T12 · Kiến trúc và quy ước

`ui → services → business / entities`; SQLite nằm trong `infrastructure` và không gọi lên UI. Entry point ghép các adapter; mã nghiệp vụ gọi giao diện hoặc đối tượng phụ thuộc đã truyền vào. Hai module cũ cùng dùng `CryptoException` ở hạ tầng để giữ tương thích; đó là phụ thuộc vào kiểu lỗi, không phải lời gọi lưu trữ. Dùng PEP 8: snake_case với hàm/biến, PascalCase với class, UPPER_CASE với hằng. Commit `feat/fix/test/docs/chore(scope): Txx ...`, không kèm DB, khóa, tệp nhạy cảm hoặc kết quả build. Đề xuất phân nhánh/PR theo task và review bởi người còn lại; không tự phê duyệt hay tự merge.
