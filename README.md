<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="src/main/java/res/shield_icon_1.svg">
  <source media="(prefers-color-scheme: light)" srcset="src/main/java/res/shield_icon_2.svg">
  <img alt="Cryptease Logo" src="src/main/java/res/shield_icon_2.svg" width="96" height="96">
</picture>

# Cryptease

**A lightweight, offline desktop utility for encrypting and decrypting text with modern authenticated cryptography.**

[![Java](https://img.shields.io/badge/Java-25%2B-007396?logo=openjdk&logoColor=white)](https://adoptium.net/)
[![Maven](https://img.shields.io/badge/Build-Maven-C71A36?logo=apachemaven&logoColor=white)](https://maven.apache.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

Everything runs locally on your machine with zero telemetry and no internet requirement during encryption or decryption.

---

## Key Features

- **Modern Authenticated Encryption (AEAD)** — Uses `AES-256-GCM` by default alongside `ChaCha20-Poly1305`, `AES-192-GCM`, and `AES-128-GCM` with fresh cryptographically random IVs/nonces and 128-bit authentication tags to prevent tampering.
- **Two Key Modes**:
  - **Secret Key (Base64)**: Generate, load, save, or paste raw cryptographic keys.
  - **Passphrase (PBKDF2)**: Encrypt with any human-memorable passphrase using `PBKDF2WithHmacSHA256` (600,000 iterations and a random 16-byte salt per message), or generate a high-entropy passphrase in one click.
- **Automatic Decryption Detection** — Self-describing `CE2` ciphertext envelopes automatically identify the encryption standard and key derivation parameters during decryption.
- **Cupertino-Inspired UI** — Built with FlatLaf 3.8, defaulting to `FlatLaf macOS Dark` with 1-click switching to `FlatLaf macOS Light`, live-preview theme selection, native OS file dialogs (`SystemFileChooser`), multi-window support, and persisted preferences.
- **Responsive & Safe** — Cryptographic operations and GitHub update checks run off the UI thread, UTF-8 encoding is enforced consistently, and file inputs are size-bounded.

---

## Supported Encryption Standards

| Standard | Transformation | Key Size | Integrity / Auth | Status |
| :--- | :--- | :--- | :--- | :--- |
| **AES-256-GCM** | `AES/GCM/NoPadding` | 256-bit | 128-bit GCM Tag (AEAD) | **Default / Recommended** |
| **ChaCha20-Poly1305** | `ChaCha20-Poly1305` | 256-bit | 128-bit Poly1305 Tag (AEAD) | Recommended |
| **AES-192-GCM** | `AES/GCM/NoPadding` | 192-bit | 128-bit GCM Tag (AEAD) | Supported |
| **AES-128-GCM** | `AES/GCM/NoPadding` | 128-bit | 128-bit GCM Tag (AEAD) | Supported |
| **3DES-168** | `DESede/CBC/PKCS5Padding` | 168-bit | Unauthenticated CBC | Legacy compatibility |
| **DES-56** | `DES/CBC/PKCS5Padding` | 56-bit | Unauthenticated CBC | Legacy / Weak |

---

## Ciphertext Format (`CE2`)

Cryptease outputs compact, whitespace-tolerant ASCII envelopes so ciphertexts can be copied across email, chat, or text files cleanly:

- **Secret Key mode**: `CE2:<METHOD>:RAW:<BASE64(iv || ciphertext_with_tag)>`
- **Passphrase mode**: `CE2:<METHOD>:PBKDF2:<ITERATIONS>:<BASE64(salt16 || iv || ciphertext_with_tag)>`

---

## Themes & Adaptive Icons

Cryptease ships with Cupertino-inspired themes (`FlatLaf macOS Dark` by default and `FlatLaf macOS Light`) and switches between matching vector icons automatically:

| Dark Theme (`shield_icon_1.svg`) | Light Theme (`shield_icon_2.svg`) |
| :---: | :---: |
| <img src="src/main/java/res/shield_icon_1.svg" width="64" height="64" alt="Cryptease Dark Theme Icon"> | <img src="src/main/java/res/shield_icon_2.svg" width="64" height="64" alt="Cryptease Light Theme Icon"> |

---

## Requirements

- **Native Windows / Linux bundles**: **No Java / JDK installation required** (self-contained runtime bundled).
- **Cross-platform Fat JAR**: Java **25** or newer
- **Building from source**: Maven **3.9+** and JDK **25**

---

## Quick Start

### Option 1: Download Prebuilt Releases (Recommended)

Download the asset for your platform from [GitHub Releases](https://github.com/DoctorLestrange/Cryptease/releases):

- **Windows (No Java required)**: Download `Cryptease-2.0.0-windows-x64.zip`, extract it, and run `Cryptease.exe`.
- **Linux Portable (No Java required)**:
  ```bash
  tar -xzf Cryptease-2.0.0-linux-x64.tar.gz
  ./Cryptease/bin/Cryptease
  ```
- **Debian / Ubuntu (No Java required)**:
  ```bash
  sudo apt install ./cryptease_*.deb
  ```
- **Cross-Platform Fat JAR (Requires Java 25+)**:
  ```bash
  java -jar Cryptease-2.0.0.jar
  ```

Each GitHub release also includes `SHA256SUMS.txt` so you can verify artifact integrity before running.

### Option 2: Build from Source

```bash
git clone https://github.com/DoctorLestrange/Cryptease.git
cd Cryptease
mvn clean test package
java -jar target/Cryptease-2.0.0.jar
```

Maven builds a self-contained shaded executable JAR in `target/Cryptease-2.0.0.jar` with `FlatLaf 3.8` bundled and `Enable-Native-Access: ALL-UNNAMED` configured in `MANIFEST.MF`.

### Publishing a New Release

Pushing a version tag matching `v*` (for example `git tag v2.0.0 && git push origin v2.0.0`) automatically triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to build and publish the fat JAR, Windows native bundle, Linux native bundles, and `SHA256SUMS.txt` to GitHub Releases.

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+N` | New session (clear text & refresh key) |
| `Ctrl+Shift+N` | Open a new window |
| `Ctrl+O` | Open text file into Input |
| `Ctrl+S` | Save Output to file |
| `Ctrl+L` | Load Secret Key / Passphrase from file |
| `Ctrl+Shift+S` | Save Secret Key / Passphrase to file |
| `Ctrl+Shift+T` | Open Appearance & Themes dialog |
| `Ctrl+Shift+1..6` | Switch Encryption Standard |
| `Ctrl+Alt+A` | Open About dialog |
| `Alt+F4` | Exit window |

---

## Project Structure

```text
├── .github/
│   ├── ISSUE_TEMPLATE/        # Bug report and feature request templates
│   └── workflows/
│       ├── ci.yml             # CI build & tests (Linux & Windows, JDK 25)
│       └── release.yml        # Automated GitHub Release (fat JAR + native packages)
├── packaging/
│   ├── Cryptease.ico          # Multi-resolution Windows launcher icon
│   └── Cryptease.png          # Linux desktop/package icon
├── src/
│   ├── main/java/
│   │   ├── io/github/doctorlestrange/cryptease/
│   │   │   ├── AppIcon.java       # Theme-adaptive SVG icon loader (FlatSVGIcon)
│   │   │   ├── Cryptease.java     # Swing + FlatLaf UI & window lifecycle
│   │   │   ├── CryptoService.java # AEAD/CBC encryption, PBKDF2, CE2 envelope parser
│   │   │   └── UpdateChecker.java # GitHub Releases version checker
│   │   └── res/
│   │       ├── shield_icon_1.svg  # Dark theme application icon
│   │       └── shield_icon_2.svg  # Light theme application icon
│   └── test/java/io/github/doctorlestrange/cryptease/
│       ├── CryptoServiceTest.java
│       └── UpdateCheckerTest.java
├── CHANGELOG.md
├── LICENSE
├── nbactions.xml
├── pom.xml
└── README.md
```

---

## License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.
