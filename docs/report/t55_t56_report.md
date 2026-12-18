# CryptoLab · Báo cáo triển khai, kiểm thử và bàn giao

## 1. Bài toán và phạm vi

Hai tài khoản trên cùng ứng dụng Desktop hoặc Console trao đổi một tài liệu trong mỗi giao dịch. Alice ký nội dung cùng mã giao dịch, danh tính, thời điểm và mã hai phiên bản khóa. Sau đó gói được mã hóa cho Bob trước khi vào hộp thư. Bob chỉ được đọc khi phiên của mình là người nhận, khóa riêng đúng phiên bản giải mã thành công, chữ ký khớp đúng khóa công khai Alice và hồ sơ không thay đổi trong lúc kiểm tra. Quản trị viên không có quyền đọc hộp thư người khác.

Phạm vi bám Sheet: 20 UC, 22 QT, 3 nhóm nghiệp vụ, một máy với SQLite. UC20 là Xem lịch sử gửi tài liệu. Không có gửi qua mạng, quản trị cấu hình mật mã lúc chạy, hay ký duyệt nhiều cấp.

## 2. T03/T05/T06/T08/T10/T48/T49/T59/T60 · Rà soát thiết kế

- Có đủ đặc tả 20 UC, bảng QT, BCE, từ điển lớp và 7 SD. T03 tách UC15 thông tin/trạng thái với UC16 vai trò/quyền. UC14 được hiểu là thao tác mở, không giải mã tại thời điểm gói vào hộp thư.
- Tab Lớp có 50 thành phần thiết kế. Bảng T50 đối chiếu từng thành phần với mã nguồn Python.
- SD03/SD04 thể hiện kiểm quyền, hai phiên bản khóa, bước kiểm lại trước commit và nhật ký cùng giao dịch.

- Cách triển khai contract tại [T04](t04_contracts_multiuser.md). Tên cũ trong Use case I9:I10 và Quy tắc C25 không dùng để chỉ quyền truy cập mới. Không ghi nhận đã duyệt thay Đức hoặc Chiến.

## 3. T15/T20/T26/T33/T37/T40/T41 · Code nền

| Task | Bằng chứng và giới hạn |
|---|---|
| T15 | ICipher và CipherBase cung cấp Template Method; các lớp Cipher hoạt động qua encrypt/decrypt; test nền trong tests/crypto. |
| T20 | FileKeyRepository nền dùng SQLite với PKCS#8 mã hóa, mật khẩu sai bị từ chối. T64 dùng kho phiên bản riêng, không ghi đè kho cũ. |
| T26 | KeyService giữ quy tắc RSA ≥ 2048, e=65537, ECC P-256; T64 bổ sung tự lưu, thay và thu hồi theo mã khóa. Không đổi đối số hiện có. |
| T33 | Giữ SecureMessenger với Observer và AuditLogger cũ; luồng mới ghi audit SQLite cùng giao dịch và không chuyển nội dung/khóa/mật khẩu vào log. |
| T37 | CipherFactory giữ registry, không rải chọn thuật toán theo tên người dùng. Loại khóa nhận quyết định RSA hybrid/ECIES; loại khóa gửi quyết định RSA-PSS/ECDSA. |
| T40 | ChaCha20-Poly1305 có lớp, Factory và test nền. Là phần mở rộng độc lập, không thay AES-GCM trong gói gửi. |
| T41 | InMemoryKeyRepository được tách sang adapter riêng, giữ import cũ và kiểm thử thay kho không sửa lớp gọi. |

## 4. T63/T39/T64/T65/T66/T38 · Triển khai nghiệp vụ

- T63: định danh duy nhất, hash scrypt có salt, phiên ngẫu nhiên chỉ lưu hash, xuất/đổi mật khẩu hủy phiên.
- T39: quyền theo hợp vai trò, kiểm tra tại service. Tách trạng thái và vai trò; không cho gán vượt quyền; bảo vệ quản trị cuối cùng. Admin không đọc hộp thư người khác.
- T64: một khóa hiện hành; thay trong một transaction; lưu DER riêng với PKCS#8 đã mã hóa; tìm đúng key ID lịch sử; hồi cứu theo thời điểm gửi; thu hồi chặn luôn lịch sử.
- T65/T66: kết quả và hộp thư cùng một bản ghi SQLite; gửi lỗi không sinh gói; không cần khóa riêng người nhận để gửi; mã hóa gói có chữ ký, nhận và xác minh trước khi trả bytes.
- T38: console dùng nhận dạng tài khoản thật của ứng dụng, tách demo Tkinter cũ. Hướng dẫn và giới hạn ở README.

## 5. T61/T62/T45 · Kiểm thử

- TC37–TC42, TC49–TC52: định danh, mật khẩu, phiên, quyền, khóa đầu tiên, rollback thay khóa, hết hạn/thu hồi, hai lớp mật khẩu. TC49 được thử riêng khi thu hồi khóa gửi và khóa nhận.
- TC43–TC48, TC53–TC56: gửi thành công/lỗi, tra khóa ký lịch sử, giải mã và xác minh, sai chữ ký, cách ly hộp thư, khóa nhận đổi trước giao, dữ liệu giao dịch bắt buộc, hai chiều RSA/ECC.
- Kiểm tra bổ sung: chủ gửi bị vô hiệu giữa thao tác, không dùng lại bản mã của giao dịch khác, console vào/ra trên SQLite mới. Truy vết trong `tests/exchange/`.
- Chạy `python -m pytest -q tests` và xem unit tests / báo cáo JUnit của worktree. Kết quả chạy cục bộ không đồng nghĩa tích hợp vào nhánh dùng chung.

- TC15–16, TC24, TC31, TC59–60, TC62–63 kiểm tra quyền và vòng đời khóa. TC23, TC30, TC61, TC69 và TC76 kiểm tra Observer, từ chối và lỗi giao dịch nhật ký.
- TC57–58, TC70–72 kiểm tra quyền quản trị cuối cùng, hủy phiên và hai kết nối tương tranh. TC64–68, TC73–75 và TC77–78 kiểm tra Strategy, quyền trước khi trả dữ liệu, cấu hình ký, tương thích v1 và lỗi commit danh sách.

## 6. T50/T51/T52/T54/T55/T56 · Hồ sơ kỹ thuật

- [Bảng đối chiếu lớp và 5 quan hệ](t50_class_trace.md), [UML lớp](../uml/multiuser_classes.mmd), [SD03/04](../uml/multiuser_sequences.mmd), [5 SD còn lại](../uml/multiuser_support_sequences.md).
- Kết nối tầng: UI gọi service; service phối hợp kho/khóa và mật mã; SQLite không gọi lên UI. `HashService` băm đúng một lần trước Signer. Đã rà các giao diện mới theo giới hạn 4 phương thức; cấu hình vai trò, blob và adapter nội bộ không biến thành các lớp chỉ để đủ số.
- Mô tả hệ thống, gói mã hóa, kiểm thử và hạn chế chia đúng ba nhóm nghiệp vụ. Căn cứ báo cáo trang trong bản PDF bàn giao.
- Giới hạn: ứng dụng tin cậy OS và file SQLite trên máy vận hành. Không bảo đảm zeroization của immutable bytes trong Python. Không hỗ trợ đổi luật mật mã cho gói cũ, quản lý qua mạng, hay thay thế quy trình kiểm định bảo mật.

## 7. T46/T47/T57 · Đóng gói và demo

Cách dùng: mở `dist/CryptoLab.exe` hoặc chạy `python -m secure_messaging`. Khởi tạo admin bằng `--init-admin` trên database mới, thử A→B rồi B→A với RSA/ECC, đổi khóa Bob và chứng minh Bob vẫn dùng đúng khóa cũ. Thử C mở giao dịch Bob và bị chặn. Với admin, kiểm tra thử thu hồi khóa đã chọn sẽ chặn cả gói cũ, đổi vai trò làm phiên cũ vô hiệu, audit không có dữ liệu nhạy cảm.

Câu hỏi chéo: Vì sao ký trước rồi mã hóa? Vì sao dùng mã phiên bản thay vì truy khóa hiện hành? Vì sao Admin xem audit nhưng không được xem hộp thư? Nếu gián đoạn lúc ghi SQLite thì trạng thái nào được phép còn lại? Khi nào phải dùng Strategy/Factory và khi nào chỉ cần use case nội bộ?

T22 còn cần review chéo thật trên PR. T58 ở integration cũ có 37 commit, Đức 33 và Chiến 4, nhiều hơn 20 tổng nhưng Chiến chưa đủ 10. Không chia commit giả hoặc thay tác giả. Cần hai thành viên tự xác nhận T57 và chạy bản Windows trên máy khác để nghiệm thu T47.
