"""Tests for security analysis, generator, audit, TOTP, and breach check."""

import hashlib
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from security.audit import SecurityAuditEngine
from security.breach_check import BreachChecker
from security.password_analyzer import PasswordReuse, PasswordStrengthAnalyzer
from security.password_generator import PasswordGenerator
from security.totp import TOTPGenerator, TOTPManager
from vault.models import Credential, CredentialCategory, PasswordStrengthLevel


class TestPasswordAnalyzerAndGenerator:
    """Tests for PasswordStrengthAnalyzer, PasswordReuse, and PasswordGenerator."""

    def test_weak_and_strong_passwords(self) -> None:
        empty = PasswordStrengthAnalyzer.analyze("")
        assert empty.strength_level == PasswordStrengthLevel.VERY_WEAK

        common = PasswordStrengthAnalyzer.analyze("password")
        assert common.is_common is True
        assert common.strength_level == PasswordStrengthLevel.VERY_WEAK

        strong = PasswordStrengthAnalyzer.analyze("V9!kL2#mQ8@rT5$x")
        assert strong.strength_level == PasswordStrengthLevel.VERY_STRONG
        assert strong.entropy >= 80

    def test_generator_respects_options(self) -> None:
        pwd = PasswordGenerator.generate(
            length=20,
            include_uppercase=True,
            include_lowercase=True,
            include_digits=True,
            include_symbols=True,
            exclude_ambiguous=True,
            min_uppercase=2,
            min_digits=2,
        )
        assert len(pwd) == 20
        for ch in "IOl01":
            assert ch not in pwd

        phrase = PasswordGenerator.generate_passphrase(
            word_count=4, separator="-", capitalize=True, include_number=True
        )
        assert len(phrase.split("-")) == 5

    def test_password_reuse_detection(self) -> None:
        creds = [
            Credential(website="A", username="u1", password="SamePassword!123"),
            Credential(website="B", username="u2", password="SamePassword!123"),
            Credential(website="C", username="u3", password="UniquePassword!9"),
        ]
        reused = PasswordReuse.find_reused_passwords(creds)
        assert len(reused) == 1
        assert PasswordReuse.get_reuse_count("SamePassword!123", creds) == 2


class TestSecurityAuditEngine:
    """Regression tests for SecurityAuditEngine."""

    def test_detects_reused_weak_old_missing_2fa_and_exposed(self) -> None:
        old_date = datetime.utcnow() - timedelta(days=200)
        creds = [
            Credential(
                id="c1",
                website="Bank",
                username="alice",
                password="password",
                category=CredentialCategory.FINANCE,
                has_2fa=False,
                password_changed_date=old_date,
            ),
            Credential(
                id="c2",
                website="Shop",
                username="alice",
                password="password",
                category=CredentialCategory.PERSONAL,
                has_2fa=True,
            ),
        ]

        engine = SecurityAuditEngine()
        result = engine.audit_credentials(creds, exposed_credentials={"c1"})

        assert result.total_credentials == 2
        assert result.weak_passwords == 2
        assert result.reused_passwords == 2
        assert result.old_passwords == 1
        assert result.missing_2fa == 1
        assert result.exposed_credentials == 1
        assert 0 <= result.overall_score < 100

        reused_findings = [f for f in result.issues if f["finding_type"] == "reused_password"]
        assert len(reused_findings) == 2
        assert reused_findings[0]["details"]["other_sites"] == ["Shop"]

        actions = engine.get_priority_actions(result)
        assert actions[0]["priority"] == "critical"

    def test_empty_vault_score_is_100(self) -> None:
        result = SecurityAuditEngine().audit_credentials([])
        assert result.overall_score == 100


class TestTOTP:
    """Tests for TOTP generation, verification, and whitespace normalization."""

    def test_generate_and_verify_with_spaces(self) -> None:
        gen = TOTPGenerator()
        code = gen.generate("JBSW Y3DP EHPK 3PXP", timestamp=1700000000)
        assert len(code) == 6
        assert code.isdigit()
        assert gen.verify("JBSWY3DPEHPK3PXP", code, timestamp=1700000000) is True
        assert gen.verify("JBSWY3DPEHPK3PXP", "000000", timestamp=1700000000) is False

    def test_manager_generate_secret_returns_base32_str(self) -> None:
        manager = TOTPManager(key_manager=None)
        secret = manager.generate_secret()
        assert isinstance(secret, str)
        assert len(secret) >= 16
        # Generated secret must be immediately usable by TOTPGenerator
        code = manager.get_current_code(secret)
        assert len(code) == 6 and code.isdigit()


class TestBreachChecker:
    """Tests for privacy-preserving HIBP checks (mocked HTTP)."""

    def test_check_password_k_anonymity(self) -> None:
        pwd = "password123"
        sha1 = hashlib.sha1(pwd.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = f"00000000000000000000000000000000000:1\n{suffix}:42\n"

        with patch("security.breach_check.requests.get", return_value=mock_resp) as mock_get:
            exposed, count = BreachChecker.check_password(pwd)
            assert exposed is True
            assert count == 42
            called_url = mock_get.call_args[0][0]
            assert called_url.endswith(f"/{prefix}")
            assert suffix not in called_url

    def test_check_email_url_encodes(self) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 404

        with patch("security.breach_check.requests.get", return_value=mock_resp) as mock_get:
            exposed, breaches = BreachChecker.check_email("user+tag@example.com")
            assert exposed is False
            assert breaches is None
            called_url = mock_get.call_args[0][0]
            assert "user%2Btag%40example.com" in called_url
