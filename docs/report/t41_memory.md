# T41 · Kho khóa thay thế cho hệ thống nhiều tài khoản

Kho InMemoryKeyRepository cũ chỉ hỗ trợ khóa theo chủ sở hữu. Luồng nhiều tài khoản cần cả mã phiên bản và giao dịch. InMemoryVersionedKeyRepository tái sử dụng thao tác SQL của FileKeyRepository trên InMemoryExchangeDatabase. Tạo hai đối tượng này tại nơi lắp ghép và truyền vào cùng hàm khởi tạo KeyService. Ứng dụng mặc định vẫn dùng tệp.

**Repository.** Cùng bài kiểm thử chạy với cả hai kho. Khi hai yêu cầu thay khóa dựa trên cùng một phiên bản, expected_latest_id loại yêu cầu đã cũ. Giữ toàn bộ cơ sở dữ liệu trong RAM giúp duy trì khóa ngoại và khả năng hoàn tác cả khóa lẫn nhật ký. Kết nối dùng chung chỉ phục vụ một giao dịch tại một thời điểm. Đóng kho sẽ mất cả phiên, tài liệu và nhật ký nên chỉ dùng khi thử nghiệm.

**Observer.** SecureMessenger phát sự kiện cho đối tượng quan sát của từng thao tác. Dịch vụ chốt nhật ký cùng thay đổi nghiệp vụ trong giao dịch ghi. Khi chặn bản ghi thành công bằng trigger, cả việc ngừng khóa cũ và thêm khóa mới đều phải được hoàn tác. Quan sát sự kiện và quyết định commit là hai trách nhiệm riêng.

Minh chứng nằm trong tests/exchange/test_memory_versioned_keys.py và tests/exchange/test_uml_boundaries.py.
