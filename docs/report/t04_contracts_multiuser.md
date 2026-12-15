# T04 · Hợp đồng tích hợp CryptoLab đa người dùng

Bản đề xuất kỹ thuật đã được hiện thực trên nhánh thử, chưa thay mặt hai người chốt review. Căn cứ: SD01–SD07, UC3/4/7–20 và QT8–QT22 trong Sheet hiện hành. UC20 của bản đã chốt phạm vi là **Xem lịch sử gửi tài liệu**, không phải cấu hình mật mã.

| Hợp đồng | Nhận | Trả / lỗi | Điều kiện |
|---|---|---|---|
| AccessService.require_session / require_permission | Kết nối SQLite, token ngẫu nhiên, quyền | Account của phiên; PermissionError nếu hết hạn, bị vô hiệu hoặc thiếu quyền | Không nhận actor tự khai. Dịch vụ kiểm quyền, UI chỉ ẩn hiện menu. |
| AccountService.register / login / change_password / logout | Định danh, mật khẩu hoặc token | Tài khoản / Session; mã trùng, sai mật khẩu, hết phiên bị từ chối | Chỉ băm mật khẩu đăng nhập và token lưu DB; đổi mật khẩu, khóa tài khoản và đổi vai trò đều hủy các phiên liên quan. |
| VersionedKeyService.get_public_key / private_material | Chủ, mã khóa, mục đích, thời điểm giao dịch; private dùng Account đã xác thực | KeyVersion + DER hoặc PEM mã hóa cần mở bằng mật khẩu bảo vệ; không tự chuyển sang khóa khác | Ký/mã hóa mới: hiện hành còn hạn. Mở/xác minh: đúng mã và hiệu lực lịch sử. Thu hồi: chặn mọi mục đích. |
| IDocumentRepository.commit_outcome | Kết nối đang trong transaction, Transfer, bản mã nếu thành công | Một dòng duy nhất theo mã; SQLite rollback khi lỗi | Lịch sử và hộp thư là hai cách đọc cùng bản ghi. Thất bại chỉ chứa metadata đã có, không có bản mã. |
| DocumentService.send | Token, mã người nhận, tên, bytes, mật khẩu khóa ký | Transfer SENT hoặc FAILED; phiên không hợp lệ ngay đầu không tạo giao dịch | Tra người nhận trước khi ký. Ký metadata + nội dung; RSA hybrid / ECIES mã hóa gói. Tại commit kiểm lại phiên, người nhận và đúng hai khóa hiện hành. |
| DocumentService.receive / list_inbox / list_sent | Token, mã giao dịch và mật khẩu khóa nhận nếu mở | Document chỉ sau xác minh; danh sách chỉ thuộc người gọi | Truy vấn theo (recipient, id) trước khi đọc khóa. Đối chiếu phiên, hai khóa và bản ghi lần nữa trước khi trả bản rõ. |

## Hợp đồng cũ giữ nguyên

`ICipher`, `ISigner`, `IKeyRepository`, `KeyPair` và `BigIntCalculator` giữ cách gọi cũ. RSA/ECIES nhận thêm `VerificationKey` chỉ có DER để mã hóa; gọi giải mã với đối tượng đó bị chặn. Kho theo phiên bản là giao diện mới độc lập với kho nền. `SecureMessenger` dùng một khóa ký đã được cấp qua adapter, không chuyển quyền quản lý tài khoản hoặc hộp thư sang bộ mật mã.

## Ranh giới commit và thời điểm

Thời điểm bên trong chữ ký được hệ thống cấp ngay trước khi ký. Chỉ giao nếu phiên, tài khoản đích và cả hai phiên bản khóa vẫn hợp lệ tại bước ghi; không giữ lock ghi trong khi nhập mật khẩu hay làm mật mã. Luồng nhận dùng thời điểm đã ký để chọn phiên bản lịch sử, không dùng khóa hiện hành làm fallback. Một sự cố khiến DB không ghi được cả bản ghi lỗi không thể báo “Gửi lỗi” đã được lưu; UI báo không hoàn tất.

## T11/T12 · Kiến trúc và quy ước

`ui → services → business / entities`; SQLite nằm trong `infrastructure` và không gọi lên UI. Entry point ghép các adapter; mã nghiệp vụ gọi giao diện hoặc đối tượng phụ thuộc đã truyền vào. Hai module cũ cùng dùng `CryptoException` ở hạ tầng để giữ tương thích; đó là phụ thuộc vào kiểu lỗi, không phải lời gọi lưu trữ. Dùng PEP 8: snake_case với hàm/biến, PascalCase với class, UPPER_CASE với hằng. Commit `feat/fix/test/docs/chore(scope): Txx ...`, không kèm DB, khóa, tệp nhạy cảm hoặc kết quả build. Đề xuất phân nhánh/PR theo task và review bởi người còn lại; không tự phê duyệt hay tự merge.
