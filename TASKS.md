# LockByte Execution Breakdown

Tracks development progress for LockByte's PySide6 Desktop Interface, Windows Hello biometrics, and backend hardening.

## Stage 1: GUI Scaffolding & Setup
- [x] Initialize `/gui` directory structure.
- [x] Create the main PySide6 `QApplication` entry point (`gui/app.py` and `run_gui.py`).
- [x] Build the `MainWindow` shell (`QWebEngineView` + `QWebChannel` `VaultBridge`).
- [x] Implement dark mode theme styling (`gui/styles.py` and React design bundle).

## Stage 2: Authentication & Vault Unlock
- [x] Build vault creation and unlock flows in `VaultBridge`.
- [x] Integrate Windows Hello & DPAPI biometric unlock (`security/biometrics.py`).
- [x] Connect `KeyManager` and `VaultRepository` to the Unlock UI.
- [ ] Wire configurable inactivity auto-lock timer in the desktop shell.

## Stage 3: Core Vault Management (CRUD)
- [x] Build searchable credential listing and detail views.
- [x] Implement add, update, and delete slots for credentials and secure notes.
- [x] Implement secure clipboard auto-clear helper (`SecureClipboard` 30s timer).
- [x] Expose live TOTP code generation via `VaultBridge.get_totp_code()`.

## Stage 4: Enhanced Security Features
- [x] Password & passphrase generator (`security/password_generator.py` + bridge slots).
- [x] Security audit engine with reuse, strength, age, 2FA, and HIBP checks (`security/audit.py`).
- [x] Secure notes CRUD with encrypted SQLite storage.
- [x] Expanded unit tests for `crypto/`, `vault/`, and `security/`.

## Stage 5: Import / Export & Polish
- [x] JSON and CSV export/import (`vault/export_import.py`, UTF-8 BOM safe).
- [x] Encrypted JSON backup export/import (Argon2id + AES-256-GCM).
- [x] Expose encrypted backup slots in `VaultBridge`.
- [ ] Wire new bridge slots (edit/delete, encrypted backup UI, live TOTP) into the React frontend.
