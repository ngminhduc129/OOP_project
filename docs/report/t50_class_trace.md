# T50/T51/T52 · Đối chiếu thiết kế với code

Bảng đối chiếu 50 thành phần thiết kế trong tab **Lớp** với bản Python dùng chung SQLite cho Console và Desktop. Một thành phần thiết kế có thể được cài đặt bằng lớp, giao diện, hàm hoặc cấu trúc dữ liệu.

| Thành phần dự kiến | Tầng thiết kế | Hiện thực trong src/secure_messaging |
|---|---|---|
| `ICipher` | Nghiệp vụ | business/crypto/interfaces.py |
| `CipherType` | Thực thể | entities/cipher_type.py |
| `CipherBase` | Nghiệp vụ | business/crypto/cipher_base.py |
| `AesCipher` | Nghiệp vụ | business/crypto/aes_cipher.py |
| `RsaCipher` | Nghiệp vụ | business/crypto/rsa_cipher.py |
| `EccCipher` | Nghiệp vụ | business/crypto/ecc_cipher.py |
| `CipherFactory` | Dịch vụ | services/cipher_factory.py |
| `EllipticCurve` | Nghiệp vụ | business/arithmetic/elliptic_curve.py |
| `BigIntCalculator` | Nghiệp vụ | business/arithmetic/bigint_calculator.py |
| `AsymmetricKey` | Thực thể | entities/keys.py |
| `PublicKey` | Thực thể | entities/keys.py |
| `PrivateKey` | Thực thể | entities/keys.py |
| `KeyPair` | Thực thể | entities/keys.py |
| `ISigner` | Nghiệp vụ | business/signing/signers.py |
| `RsaSigner` | Nghiệp vụ | business/signing/signers.py |
| `EcdsaSigner` | Nghiệp vụ | business/signing/signers.py |
| `DigitalSignature` | Thực thể | entities/identity.py |
| `IKeyRepository` | Hạ tầng | infrastructure/versioned_keys.py (kho phiên bản), infrastructure/repositories.py (kho nền) |
| `FileKeyRepository` | Hạ tầng | infrastructure/repositories.py (kho nền) |
| `KeyService` | Dịch vụ | services/key_service.py (nền); services/versioned_key_service.py (vòng đời mới) |
| `SecureMessenger` | Dịch vụ | services/messenger.py |
| `AuditLogger` | Dịch vụ | services/audit.py (legacy); services/exchange_audit.py (hệ thống mới) |
| `User` | Thực thể | entities/identity.py (legacy); entities/multiuser.py: Account (đa tài khoản) |
| `ConsoleMenu` | Giao diện | ui/console.py (legacy); ui/exchange_console.py: ExchangeConsole (đa tài khoản) |
| `CryptoException` | Hạ tầng | infrastructure/exceptions.py |
| `ECPoint` | Nghiệp vụ | business/arithmetic/ec_point.py |
| `AppConfig` | Dịch vụ | services/config.py (legacy; CSDL mới được cấu hình qua CLI) |
| `HashService` | Nghiệp vụ | business/signing/signers.py |
| `KeyRevokedException` | Hạ tầng | infrastructure/key_errors.py |
| `KeyExpiredException` | Hạ tầng | infrastructure/key_errors.py |
| `AccountService` | Dịch vụ | services/account_service.py |
| `DocumentService` | Dịch vụ | services/document_service.py |
| `Session` | Thực thể | entities/multiuser.py |
| `Role` | Thực thể | services/access_service.py: ROLES (bảng cấu hình; chưa cần class riêng) |
| `Permission` | Thực thể | services/access_service.py: Permission (StrEnum) gồm 7 quyền, có OWN_KEYS |
| `KeyVersion` | Thực thể | entities/multiuser.py |
| `DocumentPayload` | Thực thể | entities/multiuser.py: Document; business/signing/document_payload.py: codec |
| `DocumentEnvelope` | Thực thể | business/signing/document_payload.py + transfer.envelope BLOB, không tách class giữ thêm bản rõ |
| `SendTransaction` | Thực thể | entities/multiuser.py: Transfer |
| `AccessService` | Dịch vụ | services/access_service.py |
| `IAccountRepository` | Hạ tầng | infrastructure/account_repository.py |
| `SqliteAccountRepository` | Hạ tầng | infrastructure/account_repository.py |
| `IDocumentRepository` | Hạ tầng | infrastructure/document_repository.py |
| `SqliteDocumentRepository` | Hạ tầng | infrastructure/document_repository.py |
| `IMessageObserver` | Dịch vụ | services/exchange_audit.py, bộ đệm _Operation.on_message_processed |
| `CryptoContextFactory` | Dịch vụ | services/crypto_context_factory.py |
| `SqliteUnitOfWork` | Hạ tầng | infrastructure/exchange_database.py |
| `IPrivateKeyReader` | Hạ tầng | infrastructure/versioned_keys.py |
| `ChaCha20Cipher` | Nghiệp vụ | business/crypto/chacha20_cipher.py |
| `ExchangeDesktop` | Giao diện | ui/exchange_desktop.py |

`Exchange` ghép các dịch vụ. `SqliteVersionedKeyRepository` lưu khóa theo phiên bản. `VerificationKey` chỉ chứa thông tin công khai. `ExchangeAudit` ghi nhật ký. `BoundKey` chỉ cung cấp cặp khóa đã được phép dùng cho lượt ký. `InboxEntry` giới hạn danh sách nhận ở mã giao dịch, người gửi và thời điểm.

| Quan hệ UML | Ví dụ code | Căn cứ |
|---|---|---|
| Kế thừa | RsaCipher / EccCipher → CipherBase | Giữ khung encrypt/decrypt rồi cài thao tác riêng. |
| Thực thi | SqliteDocumentRepository → IDocumentRepository | Protocol kho tài liệu, ứng dụng dùng qua các thao tác quy định. |
| Kết tập | Session chứa snapshot Account | Tài khoản tồn tại trước phiên và tiếp tục tồn tại khi phiên bị hủy. |
| Hợp thành | Exchange ghép các service và adapter của phiên chạy | Composition root sở hữu các đối tượng dịch vụ; dữ liệu SQLite vẫn tồn tại sau khi chương trình đóng. |
| Phụ thuộc | EllipticCurve → ECPoint | Kiểu điểm xuất hiện ở phép toán/kiểm tra đường cong. |

Xem lớp triển khai tại `docs/uml/multiuser_classes.mmd`. Hai SD trao đổi có đầy đủ Access/Key/Document/SecureMessenger/SQLite tại `multiuser_sequences.mmd` và các luồng còn lại tại `multiuser_support_sequences.md`. UML không được coi như sơ đồ đã duyệt cho nhánh integration cho đến khi review.
