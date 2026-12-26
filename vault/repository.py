"""Vault repository - high-level interface for vault operations."""

import logging
import sys
from pathlib import Path
from typing import Optional, List, Tuple
from datetime import datetime

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from vault.models import Credential, SecureNote, VaultMetadata, CredentialCategory
from vault.database import VaultDatabase
from crypto.key_management import KeyManager, VaultKey

logger = logging.getLogger(__name__)


class VaultRepository:
    """High-level repository for vault operations."""

    def __init__(self, db_path: Path):
        """Initialize vault repository.

        Args:
            db_path: Path to SQLite database
        """
        self.db = VaultDatabase(db_path)
        self.key_manager = KeyManager(db_path)
        self._vault_metadata: Optional[VaultMetadata] = None

    def create_new_vault(self, master_password: str, vault_id: str = None) -> Tuple[VaultMetadata, VaultKey]:
        """Create a new vault with master password.

        Args:
            master_password: Master password for vault
            vault_id: Custom vault ID (generated if None)

        Returns:
            Tuple of (metadata, vault_key)
        """
        # Create vault key and verification key in a single call
        verify_key, salt, params = self.key_manager.create_vault(master_password)

        # Create metadata
        metadata = VaultMetadata(
            vault_id=vault_id or f"vault_{datetime.utcnow().timestamp()}",
            version=1,
            kdf_params=params,
            salt=salt.hex(),
            verification_key=verify_key.hex()
        )

        # Save metadata
        self.db.save_vault_metadata(metadata)
        self._vault_metadata = metadata

        return metadata, self.key_manager.current_key

    def unlock(self, master_password: str) -> bool:
        """Unlock vault with master password.

        Args:
            master_password: Master password

        Returns:
            True if successful
        """
        # Load metadata
        metadata = self._get_metadata()
        if not metadata:
            return False

        # Unlock with key manager
        salt = bytes.fromhex(metadata.salt)
        verify_key = bytes.fromhex(metadata.verification_key)

        return self.key_manager.unlock(master_password, salt, verify_key)

    def lock(self):
        """Lock the vault."""
        self.key_manager.lock()

    def is_unlocked(self) -> bool:
        """Check if vault is unlocked."""
        return self.key_manager.is_unlocked

    def _get_metadata(self) -> Optional[VaultMetadata]:
        """Get or load vault metadata."""
        if self._vault_metadata:
            return self._vault_metadata

        # Try to load from database
        # Since we currently only support a single vault per DB, we pass None
        # to fetch the first available vault metadata regardless of ID.
        metadata = self.db.load_vault_metadata()
        if metadata:
            self._vault_metadata = metadata
        return metadata

    def _require_unlocked(self):
        """Check that vault is unlocked."""
        if not self.is_unlocked():
            raise ValueError("Vault is locked")

    def get_settings(self) -> dict:
        """Get user settings."""
        self._require_unlocked()
        metadata = self._get_metadata()
        if metadata and metadata.settings:
            return metadata.settings
        return {}

    def update_settings(self, settings: dict):
        """Update user settings."""
        self._require_unlocked()
        metadata = self._get_metadata()
        if metadata:
            metadata.settings = settings
            self.db.save_vault_metadata(metadata)

    def change_master_password(self, old_password: str, new_password: str) -> bool:
        """Change the master password and re-encrypt the entire vault."""
        self._require_unlocked()
        metadata = self._get_metadata()
        if not metadata:
            return False

        old_salt = bytes.fromhex(metadata.salt)
        old_verify_key = bytes.fromhex(metadata.verification_key)

        # Load all plaintext data into memory using current key
        credentials = self.list_credentials()
        notes = self.list_secure_notes()

        # Change key (validates old password)
        result = self.key_manager.change_password(old_password, new_password, old_salt, old_verify_key)
        if not result:
            return False

        new_verify_key, new_salt, new_params = result

        # Update metadata
        metadata.salt = new_salt.hex()
        metadata.verification_key = new_verify_key.hex()
        metadata.kdf_params = new_params

        # Save new metadata
        self.db.save_vault_metadata(metadata)

        # Re-encrypt and save all credentials
        for cred in credentials:
            key = self.key_manager.current_key
            encrypted_password = key.encrypt(cred.password.encode('utf-8'))
            encrypted_notes = key.encrypt(cred.notes.encode('utf-8')) if cred.notes else None
            encrypted_totp = key.encrypt(cred.totp_secret.encode('utf-8')) if cred.totp_secret else None
            self.db.save_credential(cred, encrypted_password, encrypted_notes, encrypted_totp)

        # Re-encrypt and save all secure notes
        for note in notes:
            key = self.key_manager.current_key
            encrypted_content = key.encrypt(note.content.encode('utf-8'))
            self.db.save_secure_note(note, encrypted_content)

        return True

    @staticmethod
    def _parse_category(category: str) -> CredentialCategory:
        """Safely parse a category string, defaulting to OTHER."""
        if isinstance(category, CredentialCategory):
            return category
        try:
            return CredentialCategory(str(category).strip().lower())
        except ValueError:
            return CredentialCategory.OTHER

    @staticmethod
    def _parse_datetime(value: Optional[str]) -> Optional[datetime]:
        """Safely parse an ISO datetime string."""
        if not value:
            return None
        if isinstance(value, datetime):
            return value
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return None

    def add_credential(self, website: str, username: str, password: str,
                      email: str = "", url: str = "", category: str = "other",
                      notes: str = "", totp_secret: Optional[str] = None) -> Credential:
        """Add a new credential to the vault.

        Args:
            website: Website/service name
            username: Username
            password: Password
            email: Email address
            url: URL
            category: Category
            notes: Notes
            totp_secret: Base32 TOTP Secret

        Returns:
            Created credential
        """
        self._require_unlocked()

        # Create credential
        credential = Credential(
            website=website,
            username=username,
            password=password,
            email=email,
            url=url,
            category=self._parse_category(category),
            notes=notes,
            password_changed_date=datetime.utcnow(),
            has_2fa=bool(totp_secret),
            totp_secret=totp_secret
        )

        # Encrypt data
        key = self.key_manager.current_key
        encrypted_password = key.encrypt(password.encode('utf-8'))
        encrypted_notes = key.encrypt(notes.encode('utf-8')) if notes else None
        encrypted_totp = key.encrypt(totp_secret.encode('utf-8')) if totp_secret else None

        # Save to database
        self.db.save_credential(credential, encrypted_password, encrypted_notes, encrypted_totp)

        # Log audit event
        self.db.log_audit_event('credential_created', {
            'credential_id': credential.id,
            'website': website,
            'has_2fa': bool(totp_secret)
        })

        return credential

    def get_credential(self, credential_id: str) -> Optional[Credential]:
        """Get and decrypt a credential.

        Args:
            credential_id: Credential ID

        Returns:
            Decrypted credential or None
        """
        self._require_unlocked()

        # Load from database
        data = self.db.load_credential(credential_id)
        if not data:
            return None

        # Decrypt
        key = self.key_manager.current_key
        password = key.decrypt(data['password_encrypted']).decode('utf-8')
        notes = ""
        if data['notes_encrypted']:
            notes = key.decrypt(data['notes_encrypted']).decode('utf-8')
        totp_secret = None
        if data.get('totp_secret_encrypted'):
            totp_secret = key.decrypt(data['totp_secret_encrypted']).decode('utf-8')

        # Build credential
        credential = Credential(
            id=data['id'],
            website=data['website'],
            username=data['username'],
            email=data['email'],
            password=password,
            url=data['url'],
            category=self._parse_category(data['category']),
            tags=data['tags'],
            notes=notes,
            is_favorite=data['is_favorite'],
            password_changed_date=self._parse_datetime(data.get('password_changed_date')),
            created_at=datetime.fromisoformat(data['created_at']),
            updated_at=datetime.fromisoformat(data['updated_at']),
            has_2fa=data['has_2fa'],
            totp_secret=totp_secret
        )

        return credential

    def list_credentials(self, search_query: str = None) -> List[Credential]:
        """List credentials (decrypts passwords).

        Args:
            search_query: Optional search query

        Returns:
            List of decrypted credentials
        """
        self._require_unlocked()

        # Load from database
        data_list = self.db.list_credentials(search_query)
        credentials = []

        key = self.key_manager.current_key
        for data in data_list:
            try:
                password = key.decrypt(data['password_encrypted']).decode('utf-8')
                notes = ""
                if data['notes_encrypted']:
                    notes = key.decrypt(data['notes_encrypted']).decode('utf-8')
                totp_secret = None
                if data.get('totp_secret_encrypted'):
                    totp_secret = key.decrypt(data['totp_secret_encrypted']).decode('utf-8')

                credential = Credential(
                    id=data['id'],
                    website=data['website'],
                    username=data['username'],
                    email=data['email'],
                    password=password,
                    url=data['url'],
                    category=self._parse_category(data['category']),
                    tags=data['tags'],
                    notes=notes,
                    is_favorite=data['is_favorite'],
                    password_changed_date=self._parse_datetime(data.get('password_changed_date')),
                    created_at=datetime.fromisoformat(data['created_at']),
                    updated_at=datetime.fromisoformat(data['updated_at']),
                    has_2fa=data['has_2fa'],
                    totp_secret=totp_secret
                )
                credentials.append(credential)
            except Exception as e:
                logger.warning("Failed to decrypt credential %s: %s", data['id'], e.__class__.__name__)
                continue

        return credentials

    def update_credential(
        self,
        credential_id: str,
        website: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        email: Optional[str] = None,
        url: Optional[str] = None,
        category: Optional[str] = None,
        notes: Optional[str] = None,
        totp_secret: Optional[str] = None,
        is_favorite: Optional[bool] = None,
        update_totp: bool = False,
    ) -> Optional[Credential]:
        """Update an existing credential and re-encrypt changed fields."""
        self._require_unlocked()

        credential = self.get_credential(credential_id)
        if not credential:
            return None

        if website is not None:
            credential.website = website
        if username is not None:
            credential.username = username
        if email is not None:
            credential.email = email
        if url is not None:
            credential.url = url
        if category is not None:
            credential.category = self._parse_category(category)
        if notes is not None:
            credential.notes = notes
        if is_favorite is not None:
            credential.is_favorite = is_favorite
        if password is not None and password != credential.password:
            credential.password = password
            credential.password_changed_date = datetime.utcnow()
        if update_totp:
            credential.totp_secret = totp_secret or None
            credential.has_2fa = bool(credential.totp_secret)

        credential.updated_at = datetime.utcnow()

        key = self.key_manager.current_key
        encrypted_password = key.encrypt(credential.password.encode('utf-8'))
        encrypted_notes = key.encrypt(credential.notes.encode('utf-8')) if credential.notes else None
        encrypted_totp = key.encrypt(credential.totp_secret.encode('utf-8')) if credential.totp_secret else None

        self.db.save_credential(credential, encrypted_password, encrypted_notes, encrypted_totp)
        self.db.log_audit_event('credential_updated', {
            'credential_id': credential.id,
            'website': credential.website,
            'has_2fa': credential.has_2fa,
        })
        return credential

    def add_totp_to_credential(self, credential_id: str, totp_secret: str) -> Optional[Credential]:
        """Attach a 2FA TOTP secret to an existing credential.

        Args:
            credential_id: The ID of the credential
            totp_secret: The base32 TOTP secret

        Returns:
            Updated Credential or None if not found
        """
        self._require_unlocked()

        credential = self.get_credential(credential_id)
        if not credential:
            return None

        # Update credential model
        credential.has_2fa = True
        credential.totp_secret = totp_secret

        # Re-encrypt data
        key = self.key_manager.current_key
        encrypted_password = key.encrypt(credential.password.encode('utf-8'))
        encrypted_notes = key.encrypt(credential.notes.encode('utf-8')) if credential.notes else None
        encrypted_totp = key.encrypt(totp_secret.encode('utf-8'))

        # Save to database
        self.db.save_credential(credential, encrypted_password, encrypted_notes, encrypted_totp)

        self.db.log_audit_event('totp_added', {
            'credential_id': credential.id,
            'website': credential.website
        })

        return credential

    def delete_credential(self, credential_id: str):
        """Delete a credential.

        Args:
            credential_id: Credential ID
        """
        self._require_unlocked()

        self.db.delete_credential(credential_id)

        # Log audit event
        self.db.log_audit_event('credential_deleted', {
            'credential_id': credential_id
        })

    def add_secure_note(self, title: str, content: str, category: str = "note") -> SecureNote:
        """Add a secure note.

        Args:
            title: Note title
            content: Note content
            category: Note category

        Returns:
            Created note
        """
        self._require_unlocked()

        note = SecureNote(
            title=title,
            content=content,
            category=category
        )

        # Encrypt content
        key = self.key_manager.current_key
        encrypted_content = key.encrypt(content.encode('utf-8'))

        # Save to database
        self.db.save_secure_note(note, encrypted_content)

        # Log audit event
        self.db.log_audit_event('note_created', {
            'note_id': note.id,
            'title': title
        })

        return note

    def get_secure_note(self, note_id: str) -> Optional[SecureNote]:
        """Get and decrypt a secure note.

        Args:
            note_id: Note ID

        Returns:
            Decrypted note or None
        """
        self._require_unlocked()

        data = self.db.load_secure_note(note_id)
        if not data:
            return None

        # Decrypt
        key = self.key_manager.current_key
        content = key.decrypt(data['content_encrypted']).decode('utf-8')

        note = SecureNote(
            id=data['id'],
            title=data['title'],
            content=content,
            category=data['category'],
            tags=data['tags'],
            created_at=datetime.fromisoformat(data['created_at']),
            updated_at=datetime.fromisoformat(data['updated_at'])
        )

        return note

    def list_secure_notes(self) -> List[SecureNote]:
        """List all secure notes (decrypts content).

        Returns:
            List of decrypted notes
        """
        self._require_unlocked()

        data_list = self.db.list_secure_notes()
        notes = []

        key = self.key_manager.current_key
        for data in data_list:
            try:
                content = key.decrypt(data['content_encrypted']).decode('utf-8')
                note = SecureNote(
                    id=data['id'],
                    title=data['title'],
                    content=content,
                    category=data['category'],
                    tags=data['tags'],
                    created_at=datetime.fromisoformat(data['created_at']),
                    updated_at=datetime.fromisoformat(data['updated_at'])
                )
                notes.append(note)
            except Exception as e:
                logger.warning("Failed to decrypt note %s: %s", data['id'], e.__class__.__name__)
                continue

        return notes

    def update_secure_note(
        self,
        note_id: str,
        title: Optional[str] = None,
        content: Optional[str] = None,
        category: Optional[str] = None,
    ) -> Optional[SecureNote]:
        """Update an existing secure note and re-encrypt its content."""
        self._require_unlocked()

        note = self.get_secure_note(note_id)
        if not note:
            return None

        if title is not None:
            note.title = title
        if content is not None:
            note.content = content
        if category is not None:
            note.category = category
        note.updated_at = datetime.utcnow()

        key = self.key_manager.current_key
        encrypted_content = key.encrypt(note.content.encode('utf-8'))
        self.db.save_secure_note(note, encrypted_content)
        self.db.log_audit_event('note_updated', {
            'note_id': note.id,
            'title': note.title,
        })
        return note

    def delete_secure_note(self, note_id: str):
        """Delete a secure note."""
        self._require_unlocked()
        self.db.delete_secure_note(note_id)
        self.db.log_audit_event('note_deleted', {
            'note_id': note_id,
        })

    def get_vault_stats(self) -> dict:
        """Get vault statistics."""
        return {
            'total_credentials': self.db.get_credential_count(),
            'total_notes': self.db.get_note_count()
        }

    def close(self):
        """Close vault and database."""
        self.lock()
        self.db.close()