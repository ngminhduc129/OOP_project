# Giao diện CryptoLab Desktop

## Nguyên tắc và cách áp dụng

- [Linear: thiết kế lại giao diện](https://linear.app/now/how-we-redesigned-the-linear-ui)
  và [bản cập nhật giao diện](https://linear.app/now/behind-the-latest-design-refresh):
  giảm số bề mặt nổi bật và giữ điều hướng dễ quét. CryptoLab dùng sidebar
  sáng, màu xanh nhấn mục đang mở, chữ và icon phân biệt các chức năng.
- [1Password 8 cho Windows](https://1password.com/blog/1password-8-for-windows-is-here):
  giữ đường tắt ở nơi người dùng đang làm việc. Tổng quan đặt Gửi tài liệu
  làm hành động chính, còn Hộp thư đến, Ký số và Xác minh là nút phụ. Không
  thêm quyền mới; các nút chỉ xuất hiện khi có quyền tương ứng.
- [Fluent 2: bố cục](https://fluent2.microsoft.design/layout) và
  [design tokens](https://fluent2.microsoft.design/design-tokens): chuẩn hóa
  màu, font, khoảng cách và xử lý cửa sổ nhỏ. Màn Đăng nhập một cột cuộn
  được, Demo và Quản trị không ngang cấp với Đăng nhập. Giao diện ký dùng
  chỉ báo ba bước nhẹ hơn để ưu tiên nội dung và kết quả.

Không sao chép ảnh, logo hoặc giao diện của các sản phẩm tham khảo.
CryptoLab giữ Tkinter/ttk và theme clam, không thêm dependency, không đổi
API, xác thực, phân quyền, chữ ký JSON hay logic mật mã. Giữ hành vi Tab,
chọn chữ chủ động và cách hiển thị Telex đã sửa.

## Tham khảo thêm: Dropbox

[Dropbox mô tả bản thiết kế web mới](https://blog.dropbox.com/topics/company/updated-tools-new-plans-and-web-redesign):
thanh điều hướng trái rút gọn, thanh thao tác nhất quán và chế độ xem tệp
tùy chỉnh. CryptoLab có thể áp dụng theo hướng:

- Đặt tài liệu ở trung tâm: bảng Hộp thư/Đã gửi ưu tiên người gửi/nhận, tên
  và trạng thái; chỉ mở thông tin giao dịch nâng cao khi người dùng cần.
- Dùng một hành động chính theo ngữ cảnh: ở Hộp thư là Mở tài liệu,
  và chỉ bật Lưu sau khi xác minh thành công.
- Nếu bổ sung vùng chi tiết bên phải, trước khi xác minh chỉ hiển thị
  metadata được phép; không xem trước bản rõ như ứng dụng lưu trữ thông thường.

Đây là đề xuất thiết kế, không phải tính năng Dropbox đã tích hợp.
## Vòng 2 — Giao diện desktop

- **Đăng nhập:** thẻ rộng 420 px danh nghĩa, đúng một CTA chính (≥44 px trên màn Windows đã thử), nút làm mới có tooltip, banner cảnh báo chỉ áp dụng khi chưa thiết lập; Demo là nút phụ; liên kết đăng ký và quản trị không cạnh tranh với nút chính. Hiện/Ẩn nằm trong vùng ô mật khẩu.
- **Xác minh:** panel Nội dung & Chữ ký, stepper và trạng thái có chữ + biểu tượng. Không gọi là “người ký đã xác thực” nếu chỉ đối chiếu với khóa dán tay. Màn hình báo lý do không hợp lệ; nếu nội dung hoặc chữ ký thay đổi, kết quả trước đó bị xóa.
- **Tương tác:** nút phụ nền xám nhạt từ lúc nghỉ, đậm hơn khi nhấn; có viền. Xóa là ghost. Focus xanh 2 px chỉ dành cho thao tác bàn phím, không dùng viền nét đứt mặc định. Không thêm hiệu ứng chuyển động theo thời gian. Cảm giác nhún khi nhấn là đổi trạng thái tức thì; toast tự ẩn và chữ “Đang ký…” là phản hồi.
- **Tham chiếu:** [Fluent 2 Button](https://fluent2.microsoft.design/components/web/react/core/button/usage/) cho thứ bậc nút; [1Password cho Windows](https://support.1password.com/getting-started-windows/) cho lối tắt theo tác vụ; [Dropbox trên web](https://blog.dropbox.com/topics/company/updated-tools-new-plans-and-web-redesign) cho điều hướng tập trung vào tài liệu. Những điểm áp dụng là quyết định riêng của CryptoLab, không sao chép giao diện.
- **Font và Telex:** việc tự chọn nội dung khi Tab và phần chữ đang ghép dấu của Windows là hai cơ chế khác nhau. Dùng chung token font cho ô nhập, không đổi font theo focus. Với ô có nội dung tiếng Việt, đồng bộ font phần ghép dấu; ô mật khẩu giữ lớp bảo vệ hiển thị khi bộ gõ hoạt động. Không chỉnh logic xác thực hay mật mã.
- **Danh sách kiểm tra:** trạng thái thiết lập và làm mới; mức bật/tắt Đăng nhập; focus_set qua ô tài khoản, mật khẩu, combobox, Text; Tab/Shift-Tab có viền xanh, click không có viền focus; Ký số và Xác minh ở cửa sổ rộng/hẹp; chữ ký đúng, sai và chỉnh dữ liệu sau xác minh; ba lối tắt Tổng quan và trạng thái rỗng.
- **Phát hành:** vòng này chạy từ CryptoLab.pyw, không thay EXE. Nếu phát hành, đóng gói lại từ mã nguồn đã kiểm thử và chạy smoke test chính bản đóng gói.
