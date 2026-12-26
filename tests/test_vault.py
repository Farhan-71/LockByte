"""Tests for vault database, repository, and export/import."""

import sys
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from vault.export_import import VaultIO
from vault.models import CredentialCategory
from vault.repository import VaultRepository


class TestVaultRepository:
    """Test suite for VaultRepository operations."""

    def test_create_and_add_before_relock(self, tmp_path: Path) -> None:
        """Credentials saved immediately after create_new_vault must decrypt after relock."""
        db_path = tmp_path / "vault.db"
        vault = VaultRepository(db_path)
        vault.create_new_vault("CorrectHorseBatteryStaple!")

        cred = vault.add_credential(
            website="GitHub",
            username="octocat",
            password="MySecretPassword#1",
            email="octo@example.com",
            url="https://github.com",
            category="development",
            notes="2FA recovery saved",
            totp_secret="JBSWY3DPEHPK3PXP",
        )
        note = vault.add_secure_note("Recovery Codes", "CODE-1234", category="recovery")
        vault.close()

        # Re-open and unlock with the master password
        reopened = VaultRepository(db_path)
        assert reopened.unlock("CorrectHorseBatteryStaple!") is True

        loaded = reopened.get_credential(cred.id)
        assert loaded is not None
        assert loaded.website == "GitHub"
        assert loaded.password == "MySecretPassword#1"
        assert loaded.notes == "2FA recovery saved"
        assert loaded.totp_secret == "JBSWY3DPEHPK3PXP"
        assert loaded.has_2fa is True
        assert loaded.category == CredentialCategory.DEVELOPMENT
        assert isinstance(loaded.password_changed_date, datetime)
        assert isinstance(loaded.tags, list)

        loaded_note = reopened.get_secure_note(note.id)
        assert loaded_note is not None
        assert loaded_note.content == "CODE-1234"
        reopened.close()

    def test_unlock_rejects_wrong_password(self, tmp_path: Path) -> None:
        db_path = tmp_path / "vault.db"
        vault = VaultRepository(db_path)
        vault.create_new_vault("RightPassword123!")
        vault.close()

        reopened = VaultRepository(db_path)
        assert reopened.unlock("WrongPassword!") is False
        assert reopened.is_unlocked() is False
        reopened.close()

    def test_locked_vault_raises(self, tmp_path: Path) -> None:
        vault = VaultRepository(tmp_path / "vault.db")
        with pytest.raises(ValueError, match="locked"):
            vault.list_credentials()
        vault.close()

    def test_list_update_delete_credential(self, tmp_path: Path) -> None:
        vault = VaultRepository(tmp_path / "vault.db")
        vault.create_new_vault("MasterPass!234")

        cred = vault.add_credential(
            website="Example",
            username="alice",
            password="InitialPassword1!",
            category="invalid_category_name",
        )
        assert cred.category == CredentialCategory.OTHER

        listed = vault.list_credentials(search_query="Examp")
        assert len(listed) == 1
        assert isinstance(listed[0].tags, list)
        assert isinstance(listed[0].password_changed_date, datetime)

        updated = vault.update_credential(
            cred.id,
            username="alice_updated",
            password="NewStrongPassword2@",
            category="work",
            totp_secret="JBSWY3DPEHPK3PXP",
            update_totp=True,
        )
        assert updated is not None
        assert updated.username == "alice_updated"
        assert updated.password == "NewStrongPassword2@"
        assert updated.category == CredentialCategory.WORK
        assert updated.has_2fa is True

        vault.delete_credential(cred.id)
        assert vault.get_credential(cred.id) is None
        vault.close()

    def test_update_and_delete_secure_note(self, tmp_path: Path) -> None:
        vault = VaultRepository(tmp_path / "vault.db")
        vault.create_new_vault("MasterPass!234")

        note = vault.add_secure_note("Title", "Original Content")
        updated = vault.update_secure_note(note.id, title="Updated", content="New Content")
        assert updated is not None
        assert updated.title == "Updated"
        assert updated.content == "New Content"

        listed = vault.list_secure_notes()
        assert len(listed) == 1
        assert isinstance(listed[0].tags, list)

        vault.delete_secure_note(note.id)
        assert vault.get_secure_note(note.id) is None
        vault.close()

    def test_change_master_password_reencrypts(self, tmp_path: Path) -> None:
        db_path = tmp_path / "vault.db"
        vault = VaultRepository(db_path)
        vault.create_new_vault("OldMasterPass!1")
        cred = vault.add_credential("Bank", "user", "SuperSecretBank#9")
        note = vault.add_secure_note("PIN", "4821")

        assert vault.change_master_password("WrongOld", "NewMasterPass!2") is False
        assert vault.change_master_password("OldMasterPass!1", "NewMasterPass!2") is True
        vault.close()

        reopened = VaultRepository(db_path)
        assert reopened.unlock("OldMasterPass!1") is False
        assert reopened.unlock("NewMasterPass!2") is True
        assert reopened.get_credential(cred.id).password == "SuperSecretBank#9"
        assert reopened.get_secure_note(note.id).content == "4821"
        reopened.close()


class TestVaultIO:
    """Test suite for VaultIO JSON, CSV, and encrypted JSON backup operations."""

    def test_encrypted_json_roundtrip(self, tmp_path: Path) -> None:
        src_vault = VaultRepository(tmp_path / "src.db")
        src_vault.create_new_vault("SrcPass!123")
        src_vault.add_credential("GitLab", "dev", "GitLabPass!99", notes="token note")
        src_vault.add_secure_note("SSH Note", "id_ed25519 info")

        backup_file = tmp_path / "backup.lockbyte.json"
        assert VaultIO(src_vault).export_encrypted_json(str(backup_file), "BackupSecret!42") is True
        assert "GitLabPass!99" not in backup_file.read_text(encoding="utf-8")
        src_vault.close()

        dst_vault = VaultRepository(tmp_path / "dst.db")
        dst_vault.create_new_vault("DstPass!456")

        # Wrong backup password fails cleanly
        assert VaultIO(dst_vault).import_encrypted_json(str(backup_file), "WrongBackupPass") == (0, 0)

        # Right backup password restores everything
        creds_count, notes_count = VaultIO(dst_vault).import_encrypted_json(str(backup_file), "BackupSecret!42")
        assert creds_count == 1
        assert notes_count == 1
        assert dst_vault.list_credentials()[0].password == "GitLabPass!99"
        assert dst_vault.list_secure_notes()[0].content == "id_ed25519 info"
        dst_vault.close()

    def test_csv_roundtrip_with_bom(self, tmp_path: Path) -> None:
        csv_file = tmp_path / "chrome_export.csv"
        csv_file.write_text(
            "name,url,username,password,notes\n"
            "Reddit,https://reddit.com,u_alice,PassWord#42,test note\n"
            "EmptyPwd,https://empty.test,bob,,should skip\n",
            encoding="utf-8-sig",
        )

        vault = VaultRepository(tmp_path / "csv.db")
        vault.create_new_vault("CsvMaster!1")
        imported = VaultIO(vault).import_csv(str(csv_file))
        assert imported == 1
        creds = vault.list_credentials()
        assert creds[0].website == "Reddit"
        assert creds[0].password == "PassWord#42"

        out_csv = tmp_path / "out.csv"
        assert VaultIO(vault).export_csv(str(out_csv)) is True
        assert "Reddit" in out_csv.read_text(encoding="utf-8")
        vault.close()
