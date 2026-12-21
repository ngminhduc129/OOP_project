# CryptoLab

Ứng dụng desktop minh họa cách **ký, mã hóa, gửi và xác minh tài liệu** giữa nhiều tài khoản trên cùng một máy. CryptoLab dùng Python, Tkinter và SQLite; không cần máy chủ. Đây là đồ án OOP, chưa được thẩm định bảo mật: chỉ dùng dữ liệu và khóa mẫu.

## 1. Clone và chạy trên Windows

**Cần có:** Git và Python **3.11 trở lên** có Tkinter. Mở **PowerShell** và chạy:

```powershell
git clone https://github.com/ngminhduc129/OOP_project.git
cd OOP_project
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m secure_messaging --demo
```

Lệnh cuối mở **ba cửa sổ Alice, Bob và Admin** với dữ liệu mẫu. Không cần đăng ký, đặt mật khẩu hay tạo khóa trước. Các lệnh gọi thẳng Python trong `.venv`, nên không cần kích hoạt môi trường ảo.

> **Chỉ muốn mở app, không clone?** Tải [CryptoLab-Desktop.exe cho Windows x64](https://github.com/ngminhduc129/OOP_project/releases/download/cryptolab-desktop-c81de49/CryptoLab-Desktop.exe), mở file rồi chọn **Demo nhanh**. EXE phát hành từ commit `c81de49`; nó không tự cập nhật khi bạn kéo mã nguồn mới.

## 2. Demo gửi và nhận tài liệu

| Cửa sổ | Bước thực hiện | Kết quả cần thấy |
| --- | --- | --- |
| **Alice** | Vào **Gửi tài liệu**, chọn Bob, nhập văn bản mẫu rồi gửi. | **Đã gửi** có giao dịch mới thành công. |
| **Bob** | Vào **Hộp thư đến**, chọn giao dịch rồi bấm **Mở tài liệu**. | Nội dung hiện sau khi giải mã và xác minh chữ ký thành công. |
| **Admin** | Mở **Nhật ký hoạt động**. Nếu cần minh họa lỗi, vào **Khóa hệ thống** và thu hồi phiên bản khóa dùng để nhận của Bob. | Nhật ký ghi thao tác. Khi Bob mở lại giao dịch dùng khóa đã thu hồi, ứng dụng từ chối. |

Đóng cả ba cửa sổ để kết thúc Demo. Demo dùng một cơ sở dữ liệu tạm, không thay đổi dữ liệu của chế độ thường.

## 3. Chạy chế độ thường

Từ thư mục repo:

```powershell
# Giao diện desktop
.\.venv\Scripts\python.exe -m secure_messaging --desktop

# Hoặc giao diện dòng lệnh
.\.venv\Scripts\python.exe -m secure_messaging
```

- **Lần đầu:** tạo Quản trị viên trên màn hình thiết lập. Nếu chỉ dùng dòng lệnh, chạy `.\.venv\Scripts\python.exe -m secure_messaging --init-admin` trên CSDL trống. Không có mật khẩu mặc định.
- **Thử với hai tài khoản:** đăng ký người dùng, đăng nhập từng tài khoản và tạo cặp khóa trong **Khóa cá nhân**. Mật khẩu bảo vệ khóa khác với mật khẩu đăng nhập.
- **Dữ liệu:** khi chạy từ thư mục repo, mặc định dùng `data/exchange.sqlite3`. EXE đặt ngoài repo lưu dữ liệu trong thư mục `data` cạnh EXE. Muốn thử riêng, dùng cùng tham số `--db data/thu-nghiem.sqlite3` cho cả lúc thiết lập và lúc mở app. Không commit `data/`, mật khẩu hoặc khóa riêng.
- **Nếu Demo không mở:** chạy `.\.venv\Scripts\python.exe -m tkinter` để xác nhận Python có Tkinter. Nếu PowerShell không nhận `py`, dùng `python` cho lệnh tạo môi trường ảo sau khi xác nhận phiên bản bằng `python --version`.

## 4. Tính năng và giới hạn

- **Người dùng:** quản lý khóa cá nhân, gửi/nhận tài liệu, xem lịch sử và dùng các công cụ **Mã hóa**, **Giải mã**, **Ký số**, **Xác minh chữ ký** theo quyền. Công cụ độc lập không tạo giao dịch trong hộp thư; màn **Khóa công khai** riêng chỉ có trong Demo.
- **Quản trị viên:** quản lý tài khoản, gán/gỡ vai trò quản trị, thu hồi khóa và xem nhật ký. Vai trò quản trị không cho đọc hộp thư người khác.
- **Định dạng:** giao dịch gửi mới dùng chữ ký **v2**; vẫn đọc và xác minh giao dịch v1 cũ. Phiên bản JSON của công cụ độc lập là định dạng riêng.
- **Giới hạn:** một người gửi và một người nhận mỗi giao dịch, tệp tối đa 8 MiB, không đồng bộ qua mạng. Sao lưu CSDL khi đã đóng app trước khi nâng cấp.

## 5. Kiểm thử và đọc mã nguồn

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src tests
```

Đóng gói hai bản EXE (`dist\CryptoLab.exe` và `dist\CryptoLab-Desktop.exe`) bằng `tools\build_exe.cmd`. Máy không có Tkinter sẽ tự bỏ qua `tests/exchange/test_desktop.py`.

Mã nguồn tại [`c81de49`](https://github.com/ngminhduc129/OOP_project/commit/c81de492d6c1b11cf2f21f2fd1d82ad96f249ab0) đã qua **385/385 ca kiểm thử trên Windows**. Kết quả này là của mã nguồn, không thay thế kiểm thử EXE trên máy khác.

| Thư mục | Nội dung |
| --- | --- |
| [`src/secure_messaging/ui/`](src/secure_messaging/ui) | Giao diện desktop và dòng lệnh. |
| [`src/secure_messaging/services/`](src/secure_messaging/services) | Tài khoản, phân quyền, quản lý khóa và luồng gửi/nhận. |
| [`src/secure_messaging/business/`](src/secure_messaging/business) | Các thành phần mã hóa, chữ ký và số học. |
| [`src/secure_messaging/entities/`](src/secure_messaging/entities), [`infrastructure/`](src/secure_messaging/infrastructure) | Mô hình dữ liệu, kho và giao dịch SQLite. |
| [`tests/`](tests) | Kiểm thử đơn vị, tích hợp và giao diện. |

## Tài liệu dự án

Xem [mục lục tài liệu](docs/README.md) để tìm sơ đồ, báo cáo kỹ thuật và kế hoạch lưu trữ.
