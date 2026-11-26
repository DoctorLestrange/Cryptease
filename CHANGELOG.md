# Changelog

All notable changes to Cryptease are documented in this file.

## [2.0.0] - 2026-11-26

### Added
- **Authenticated Encryption (AEAD)**: Switched AES modes from ECB to `AES/GCM/NoPadding` (`AES-256-GCM`, `AES-192-GCM`, `AES-128-GCM`) with random 12-byte IVs and 128-bit authentication tags.
- **ChaCha20-Poly1305 & 3DES-168**: Added `ChaCha20-Poly1305` (256-bit AEAD) and legacy `3DES-168` (`DESede/CBC/PKCS5Padding`), while keeping `DES-56` (`DES/CBC/PKCS5Padding`) with a random 8-byte IV.
- **Passphrase Mode (PBKDF2-HMAC-SHA256)**: Added passphrase-based encryption using `PBKDF2WithHmacSHA256` (600,000 iterations, random 16-byte salt) alongside Base64 secret key mode, plus a readable random passphrase generator.
- **Self-Describing `CE2` Envelope**: Automatic detection of encryption standard and key mode during decryption.
- **Cupertino Themes**: Added `FlatMacDarkLaf` (default) and `FlatMacLightLaf`, a quick Dark/Light toggle, 1-click theme menu presets, and live-preview theme selection without losing workspace state.
- **Native System File Dialogs**: Switched file open/save dialogs to FlatLaf's `SystemFileChooser` with `Preferences`-backed directory persistence.
- **Background Operations & Tests**: Added `SwingWorker` execution for crypto/update checks, JUnit 5 test suites (`CryptoServiceTest`, `UpdateCheckerTest`), and shaded executable JAR packaging.

### Fixed
- Eliminated static cipher state shared across multiple windows.
- Enforced UTF-8 across encryption, decryption, and file open/save operations.
- Fixed update checker placeholder URI crash, missing HTTP status checks, and EDT blocking.
- Added file size limits, null-safe error messages, and keyboard/accessibility polish.
