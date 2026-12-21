# CryptoLab

Ứng dụng Python chạy **cục bộ trên một máy**, có nhiều tài khoản dùng chung một cơ sở dữ liệu SQLite. Mỗi lần gửi có một người gửi và một người nhận. Người gửi ký bằng khóa riêng của mình, rồi mã hóa gói bằng khóa công khai người nhận. Hộp thư chỉ lưu gói đã mã hóa; người nhận không xem được bản rõ trước khi xác minh chữ ký.

Đây là bài tập OOP, chưa thẩm định bảo mật. Không dùng dữ liệu hoặc khóa thật. Tài khoản ứng dụng không thay thế việc kiểm soát quyền truy cập file SQLite ở cấp hệ điều hành. Không có máy chủ, phê duyệt nhiều cấp hoặc đồng bộ qua mạng.

## CryptoLab Desktop trên Windows

Để chạy đúng bản mã nguồn hiện tại, mở `CryptoLab.pyw` bằng Python có Tkinter hoặc chạy `python -m secure_messaging --desktop` sau khi cài đặt như bên dưới. Dùng `--demo` để vào thẳng ba cửa sổ mẫu. Chỉ chạy `dist/CryptoLab-Desktop.exe` nếu đã đóng gói lại từ commit muốn thử; bản EXE đã tạo trước đó không tự cập nhật theo Git.

- **Demo nhanh** mở Alice (RSA), Bob (ECC) và Admin. Nhập văn bản hoặc chọn tệp ở Alice, bấm **Gửi tài liệu**, chọn dòng trong hộp thư Bob và bấm **Mở tài liệu**. Admin xem nhật ký hoặc vào **Khóa hệ thống** để thu hồi đúng phiên bản. Khi cửa sổ hẹp, bấm **☰ Menu** để mở thanh điều hướng. Chọn một mục, bấm ra ngoài hoặc nhấn Esc để đóng.
- Mỗi lần demo tạo cơ sở dữ liệu tạm và mật khẩu ngẫu nhiên trong bộ nhớ. Đóng hết ba cửa sổ để kết thúc phiên và dọn dữ liệu mẫu. Tệp bạn chủ động lưu ra ngoài vẫn còn.
- **Đăng nhập / Đăng ký** dùng chung `data/exchange.sqlite3` với console khi chạy từ dự án. Khi kho trống, tạo quản trị viên đầu tiên trên màn hình cài đặt hoặc chạy `CryptoLab.cmd --init-admin`. Sau đó mới mở đăng ký người dùng. Tài khoản thật phải tự đặt mật khẩu bảo vệ khóa. Khi di chuyển riêng bản EXE, dữ liệu nằm cạnh EXE trong thư mục `data`.
- **Khóa cá nhân** cho phép tạo cặp khóa lần đầu, thay khóa và theo dõi từng phiên bản. Để mở tài liệu nhận trước khi thay khóa, dùng mật khẩu bảo vệ của phiên bản khóa tương ứng. Khi gửi tài liệu, hệ thống tự tra khóa công khai phù hợp của người nhận.
- **Tổng quan** hiển thị trạng thái khóa, số tài liệu và năm giao dịch gần nhất. Tài khoản thật có mục **Đổi mật khẩu** riêng. Các mục quản trị hiển thị theo quyền của phiên.

### Công cụ mật mã chỉ có trong Demo nhanh

**Mã hóa**, **Giải mã**, **Ký số**, **Xác minh chữ ký** và **Khóa công khai** là năm màn minh họa riêng trong Desktop Demo, không hiện ở menu tài khoản thật. Với tài khoản thật, các thao tác liên quan được thực hiện bên trong luồng **Gửi tài liệu** và **Mở tài liệu**. Công cụ Demo ghi nhật ký riêng và không tạo giao dịch trong hộp thư. Có thể chọn văn bản hoặc tệp tối đa 8 MiB.

- **Khóa công khai** tra cứu theo mã tài khoản, sao chép Base64 và mở công cụ mã hóa hoặc xác minh.

- **Mã hóa → Giải mã** dùng gói JSON CryptoLab phiên bản 1. AES-GCM (128, 192 hoặc 256 bit) và ChaCha20-Poly1305 (256 bit) dùng khóa hex tự nhập hoặc tạo ngẫu nhiên. Lưu khóa riêng với gói mã trước khi rời trang. Khóa đã chép có thể còn trong bộ nhớ tạm của hệ điều hành.
- Với RSA hybrid hoặc ECC (ECIES), chọn chủ khóa công khai có thuật toán tương ứng. Chỉ tài khoản nhận dùng được khóa riêng để mở gói. Bản mã độc lập không xác thực danh tính người gửi. Dùng **Gửi tài liệu** khi cần cả chữ ký lẫn mã hóa.
- **Ký số → Xác minh chữ ký** dùng RSA-PSS hoặc ECDSA theo khóa hiện hành. Giữ tệp gốc và chữ ký JSON. Chọn **Chuyển sang xác minh**, kiểm tra lần đầu, sửa một ký tự rồi kiểm tra lại. Mặc định hệ thống kiểm tra phiên bản khóa đã đăng ký và từ chối khóa bị thu hồi. Dán khóa thủ công chỉ kiểm tra sự khớp với khóa đó. Thời điểm trong gói do bên tạo khai báo, không có dịch vụ chứng thực thời gian.
- Khung xem trước giới hạn 8.192 ký tự. **Lưu tệp** lấy toàn bộ dữ liệu và cần một tên tệp mới.

## Chạy

Cần Python 3.11+ với trình điều khiển SQLite và `cryptography`. Trong thư mục repo:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m secure_messaging --init-admin
.\.venv\Scripts\python -m secure_messaging
```

- Chỉ dùng `--init-admin` trên **CSDL trống**. Nếu đã tạo quản trị viên từ Desktop, bỏ qua lệnh này. Không có mật khẩu mặc định.
- Trên Windows, sau khi cài thư viện, có thể mở `CryptoLab.cmd`. Nếu Python không nằm trên PATH, chạy bằng đường dẫn trong lệnh trên.
- Dùng `--db data/demo.sqlite3` cho một CSDL thử riêng; dùng **cùng đường dẫn** giữa khởi tạo và chạy. Mặc định ứng dụng dùng `data/exchange.sqlite3` tương đối với thư mục hiện hành.
- Bản Tkinter cũ còn ở `--legacy-demo`, chỉ dùng để minh họa thao tác mật mã đời trước. Alice/Bob/Admin ở đó là danh tính mô phỏng và không chia sẻ CSDL với menu nhiều tài khoản.

## Demo nhiều tài khoản

1. Đăng ký Alice và Bob, đăng nhập từng tài khoản và tạo cặp khóa. Chọn RSA cho Alice và ECC P-256 cho Bob. Mật khẩu đăng nhập độc lập với mật khẩu bảo vệ khóa riêng.
2. Alice gửi văn bản hoặc tệp cho Bob; lưu mã giao dịch từ lịch sử gửi. Bob mở hộp thư và dùng mật khẩu bảo vệ phiên bản khóa nhận. Chỉ xem/lưu được nội dung khi giải mã và xác minh đều qua.
3. Đăng nhập tài khoản thứ ba: không có gói của Bob. Sau khi Bob thay khóa, Bob dùng mật khẩu của phiên bản cũ để mở gói cũ. Nếu khóa đó bị thu hồi, gói cũ không mở được.
4. Quản trị viên thử tách sửa thông tin/trạng thái với gán vai trò. Khóa tài khoản hoặc đổi vai trò làm mất hiệu lực phiên cũ. Quyền quản trị không cho đọc hộp thư người khác.

Hệ thống có **hai vai trò**: **Người dùng** (`user`) gửi và nhận tài liệu, quản lý khóa của mình; **Quản trị viên** (`admin`) kế thừa các quyền đó và có thêm quyền quản lý tài khoản, gán vai trò, thu hồi khóa và xem nhật ký. Mọi tài khoản đều giữ vai trò `user`; thao tác phân quyền chỉ gán hoặc gỡ `admin`. Quyền quản trị không cho đọc hộp thư tài khoản khác. Mỗi phiên tối đa 8 giờ; khi lưu bản đã xác minh, ứng dụng không ghi đè tệp hiện có.

## Tài liệu v2 và nâng cấp SQLite

- Mọi giao dịch gửi mới đều dùng định dạng ký **v2**. Với RSA-PSS, chọn SHA-256 (mặc định), SHA-384 hoặc SHA-512; ECDSA P-256 chỉ dùng SHA-256. Thuật toán mã hóa theo khóa của người nhận. **V1 chỉ được đọc và xác minh để tương thích với tài liệu đã gửi trước đó**, không dùng để tạo giao dịch mới. Phiên bản JSON của công cụ mã hóa độc lập trong Demo không phải phiên bản ký của giao dịch gửi.
- Khi mở kho cũ, ứng dụng thêm cột phiên bản chữ ký, thời điểm thu hồi và lý do ghi nhật ký trong một giao dịch. Nên sao lưu tệp SQLite khi đã đóng ứng dụng trước khi nâng cấp. Cơ sở dữ liệu cũ có tài khoản nhưng thiếu người có quyền gán vai trò cần xử lý riêng. Ứng dụng không tự nâng quyền cho tài khoản bất kỳ.
- Sau khi khóa hết hạn hoặc bị thu hồi, dùng **Thay cặp khóa**. Khóa đã thay hoặc hết hạn chỉ mở được gói gửi khi khóa còn hiệu lực. Khóa đã thu hồi bị chặn cả với tài liệu cũ. Đổi mật khẩu đăng nhập hủy mọi phiên, giữ nguyên mật khẩu khóa.
- Hệ thống giữ tối thiểu một tài khoản hoạt động có quyền gán vai trò. Nhật ký ghi thao tác bị từ chối và ghi riêng các bước mật mã. Nếu lưu nhật ký thất bại, giao dịch bị hoàn tác. Chỉ trả danh sách hoặc tài liệu đã xác minh sau khi ghi thành công.

## Kiểm thử và đóng gói

Bản mã nguồn [`a54ed53`](https://github.com/ngminhduc129/OOP_project/commit/a54ed534a77f4359b7ef23bba4f3005a8f894e8e) đã qua **372/372 kiểm thử** trong một lượt chạy Windows. Kết quả này không áp dụng cho EXE đã đóng gói trước đó.

```powershell
.\.venv\Scripts\python -m pytest -q tests
.\.venv\Scripts\python -m pytest -q tests/exchange
.\.venv\Scripts\python -m pip install -e ".[package]"
.\.venv\Scripts\python -m PyInstaller --noconfirm --onefile --console --name CryptoLab --paths src --add-data "src/secure_messaging/ui/assets:secure_messaging/ui/assets" tools/cryptolab_entry.py
.\dist\CryptoLab.exe --help
.\.venv\Scripts\python -m PyInstaller --noconfirm --onefile --windowed --name CryptoLab-Desktop --paths src --icon src/secure_messaging/ui/assets/cryptolab.ico --add-data "src/secure_messaging/ui/assets:secure_messaging/ui/assets" CryptoLab.pyw
```

Copy `CryptoLab.exe` ra máy Windows tương thích rồi chạy trên CSDL rỗng. Không kèm thư mục `data` đang dùng. Build ở Windows không chứng minh bản Linux/macOS chạy được.

## Kiến trúc và tài liệu

- Tài khoản và khóa: `AccountService`, `AccessService`, `KeyService` trong `versioned_key_service.py` và các kho dùng chung `SqliteUnitOfWork`.
- Trao đổi: `DocumentService` dùng `CryptoContextFactory` tạo `SecureMessenger` riêng từng lượt và `CipherFactory` tạo thuật toán mã hóa. RSA-OAEP bọc khóa AES-256; ECIES dùng ECDH + HKDF rồi AES-GCM. Chữ ký RSA-PSS/ECDSA ký cả nội dung và thông tin giao dịch, băm đúng một lần theo cấu hình của giao dịch. ChaCha20-Poly1305 là phần kỹ thuật nền độc lập, không thay AES-GCM của gói gửi theo Sheet.
- Quản trị: kiểm phiên, quyền theo vai trò, thu hồi đúng phiên bản; nhật ký chỉ có metadata. Khóa riêng lưu bằng PKCS#8 mã hóa; bỏ tham chiếu sau dùng, không khẳng định Python xóa sạch mọi bản sao trong bộ nhớ.
- Chuẩn thiết kế: [Sheet OOP CryptoLab](https://docs.google.com/spreadsheets/d/1gFslZv_xJqyHe4Zk-93T5r6IkbhblCdGQBzpCpBbF9U/edit), gồm Use Case, quy tắc, sơ đồ tuần tự và UML.
- Tài liệu đối chiếu trong repo: [Hợp đồng tích hợp](docs/report/t04_contracts_multiuser.md), [bản UML trong repo](docs/uml/multiuser_classes.mmd) và [bản sơ đồ gửi/nhận trong repo](docs/uml/multiuser_sequences.mmd). Hai bản Mermaid này chưa đồng bộ hoàn toàn với Sheet và mã nguồn hiện tại.

Code dùng PEP 8; khi tạo PR, tách theo task và giao thành viên còn lại review. Không commit `data/`, mật khẩu, khóa riêng, hoặc file build.
