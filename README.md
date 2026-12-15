# CryptoLab

Ứng dụng Python chạy **cục bộ trên một máy**, có nhiều tài khoản dùng chung một cơ sở dữ liệu SQLite. Mỗi lần gửi có một người gửi và một người nhận. Người gửi ký bằng khóa riêng của mình, rồi mã hóa gói bằng khóa công khai người nhận. Hộp thư chỉ lưu gói đã mã hóa; người nhận không xem được bản rõ trước khi xác minh chữ ký.

Đây là bài tập OOP, chưa thẩm định bảo mật. Không dùng dữ liệu hoặc khóa thật. Tài khoản ứng dụng không thay thế việc kiểm soát quyền truy cập file SQLite ở cấp hệ điều hành. Không có máy chủ, phê duyệt nhiều cấp hoặc đồng bộ qua mạng.

## Chạy

Cần Python 3.11+ với trình điều khiển SQLite và `cryptography`. Trong thư mục repo:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m secure_messaging --init-admin
.\.venv\Scripts\python -m secure_messaging
```

- Chỉ chạy `--init-admin` khi muốn tạo tài khoản quản trị đầu tiên trên **CSDL trống**, trước khi có tài khoản thường. Không có mật khẩu mặc định.
- Trên Windows, sau khi cài thư viện, có thể mở `CryptoLab.cmd`. Nếu Python không nằm trên PATH, chạy bằng đường dẫn trong lệnh trên.
- Dùng `--db data/demo.sqlite3` cho một CSDL thử riêng; dùng **cùng đường dẫn** giữa khởi tạo và chạy. Mặc định ứng dụng dùng `data/exchange.sqlite3` tương đối với thư mục hiện hành.
- Bản Tkinter cũ còn ở `--legacy-demo` hoặc `CryptoLab.pyw`, chỉ dùng để minh họa thao tác mật mã đời trước. Alice/Bob/Admin ở đó là danh tính mô phỏng và không chia sẻ CSDL với menu nhiều tài khoản.

## Demo nhiều tài khoản

1. Đăng ký Alice và Bob, đăng nhập từng tài khoản và tạo cặp khóa. Chọn RSA cho Alice và ECC P-256 cho Bob. Mật khẩu đăng nhập độc lập với mật khẩu bảo vệ khóa riêng.
2. Alice gửi văn bản hoặc tệp cho Bob; lưu mã giao dịch từ lịch sử gửi. Bob mở hộp thư và dùng mật khẩu bảo vệ phiên bản khóa nhận. Chỉ xem/lưu được nội dung khi giải mã và xác minh đều qua.
3. Đăng nhập tài khoản thứ ba: không có gói của Bob. Sau khi Bob thay khóa, Bob dùng mật khẩu của phiên bản cũ để mở gói cũ. Nếu khóa đó bị thu hồi, gói cũ không mở được.
4. Quản trị viên thử tách sửa thông tin/trạng thái với gán vai trò. Khóa tài khoản hoặc đổi vai trò làm mất hiệu lực phiên cũ. Quyền quản trị không cho đọc hộp thư người khác.

Các vai trò khai báo sẵn là `user`, `admin`, `auditor`, `key_officer`, `account_manager`, `role_manager`; hệ thống cộng quyền từ các vai trò được gán. Vai trò hạn chế không được tự cấp quyền vượt phạm vi. Mỗi phiên tối đa 8 giờ. Tệp demo tối đa 8 MiB; không ghi đè tệp khi lưu bản đã xác minh.

## Kiểm thử và đóng gói

```powershell
.\.venv\Scripts\python -m pytest -q tests
.\.venv\Scripts\python -m pytest -q tests/exchange
.\.venv\Scripts\python -m pip install -e ".[package]"
.\.venv\Scripts\python -m PyInstaller --noconfirm --onefile --console --name CryptoLab --paths src --add-data "src/secure_messaging/ui/assets:secure_messaging/ui/assets" tools/cryptolab_entry.py
.\dist\CryptoLab.exe --help
```

Copy `CryptoLab.exe` ra máy Windows tương thích rồi chạy trên CSDL rỗng. Không kèm thư mục `data` đang dùng. Build ở Windows không chứng minh bản Linux/macOS chạy được.

## Kiến trúc và tài liệu

- Tài khoản/khóa: `AccountService`, `AccessService`, `VersionedKeyService`, bộ kho SQLite.
- Trao đổi: `DocumentService` điều phối `SecureMessenger`, `CipherFactory` và kho. RSA-OAEP bọc khóa AES-256; ECIES dùng ECDH + HKDF rồi AES-GCM. Chữ ký RSA-PSS/ECDSA ký cả nội dung và thông tin giao dịch, một lần băm SHA-256 mỗi thao tác. ChaCha20-Poly1305 là phần kỹ thuật nền độc lập, không thay AES-GCM của gói gửi theo Sheet.
- Quản trị: kiểm phiên, quyền theo vai trò, thu hồi đúng phiên bản; nhật ký chỉ có metadata. Khóa riêng lưu bằng PKCS#8 mã hóa; bỏ tham chiếu sau dùng, không khẳng định Python xóa sạch mọi bản sao trong bộ nhớ.
- [Hợp đồng và quy ước tích hợp](docs/report/t04_contracts_multiuser.md) · [UML code thực tế](docs/uml/multiuser_classes.mmd) · [SD gửi/mở](docs/uml/multiuser_sequences.mmd).

Code dùng PEP 8; khi tạo PR, tách theo task và giao thành viên còn lại review. Không commit `data/`, mật khẩu, khóa riêng, hoặc file build.
