# T45 · Kiểm thử tích hợp qua console và giao diện đồ họa

Kiểm tra ngày 30/11/2026 trên nhánh PR #4, dựa trên integration tại `0f07d24`, theo sheet Phân công và Use case của OOP_Project_Plan.xlsx. Cả tám luồng đạt trên nhánh PR, chờ Chiến duyệt.

Các phiên chạy qua `secure_messaging.__main__.main()` và menu thật. Bộ chạy cung cấp tên người dùng, lựa chọn menu và mật khẩu thử nghiệm qua đầu vào giả lập. Các phiên Alice, Bob và admin dùng chung kho tạm cùng mật khẩu kho cho bài thử. Cấu hình chỉ cấp quyền quản trị cho admin.

| UC | Thao tác | Kết quả quan sát |
|---|---|---|
| UC3 | Alice sinh RSA, Bob sinh ECC | Cả hai nhận thông báo đã lưu khóa. |
| UC4 | Mở lại console và tải khóa theo từng chủ sở hữu | Cả hai phiên trả dữ liệu khóa công khai Base64 hợp lệ. |
| UC1 | Alice mã hóa cùng một thông điệp bằng AES, RSA hybrid và ECIES | Cả ba lần trả bản mã. |
| UC2 | Bob giải mã từng bản mã bằng khóa tương ứng | Cả ba kết quả khớp nguyên văn đầu vào. |
| UC5 | Alice ký văn bản | Console trả chữ ký JSON mang tên Alice. |
| UC6 | Bob xác minh bản gốc rồi sửa một ký tự và xác minh lại | Bản gốc hợp lệ. Bản đã sửa bị từ chối. |
| UC7 | Admin thu hồi khóa Alice, Alice thử ký lại | Thu hồi thành công, lần ký tiếp theo báo Key revoked. Nhật ký ghi admin thu hồi khóa của Alice, thời điểm UTC và lần ký lỗi của Alice với lý do Key revoked. |
| UC8 | Admin xem nhật ký sau các thao tác trên | Hiển thị đủ 12 sự kiện khớp với file nhật ký, gồm lượt xem của admin và thời điểm UTC. |

Bob thử chọn chức năng 7 và 8 từ menu người dùng. Console từ chối cả hai. Bộ test của nhánh PR đạt 191/191 và gói wheel build thành công.

Hai test hồi quy UC7 và UC8 cũng đã chạy riêng và đều đạt. Test UC8 kiểm tra hai quản trị viên khác nhau đọc nhật ký liên tiếp, mỗi lượt có đúng một bản ghi trên đĩa.

## Kiểm thử giao diện Tkinter trên nhánh PR

Chạy app từ điểm vào mặc định và điều khiển các nút trong cửa sổ ẩn. Bài thử dùng kho tạm, cung cấp giá trị thử cho hộp nhập mật khẩu và xác nhận thu hồi. Chọn và đổi chế độ qua màn hình Alice, Bob và Admin.

| UC | Thao tác và kết quả |
|---|---|
| UC3–UC4 | Alice tạo và lưu RSA, Bob tạo và lưu ECC. Sau khi đổi chế độ và quay lại, mỗi người tải được đúng khóa công khai đã tạo. |
| UC1–UC2 | Alice mã hóa cùng văn bản bằng AES, RSA hybrid và ECIES. Bob giải mã cả ba bản mã và nhận đúng văn bản gốc. |
| UC5–UC6 | Alice ký văn bản. Bob dùng khóa công khai của Alice và chữ ký JSON để xác minh thành công. Sửa nội dung rồi xác minh lại cho kết quả không hợp lệ. |
| UC7–UC8 | Chỉ Admin có mục Quản trị. Sau khi Admin thu hồi khóa Alice, UI chặn lần ký tiếp theo. Bảng nhật ký hiển thị 12 sự kiện, gồm chủ khóa Alice, người thu hồi, lý do Key revoked và lượt xem của admin. |

Cả tám UC đạt trên UI. Bộ pytest đạt 191/191. Wheel build thành công và chứa đủ hai ảnh PNG cùng biểu tượng ICO. Trên Windows mở CryptoLab.pyw để chạy lại demo. Dùng tùy chọn --console để mở menu bàn phím.
