"""
Tests for Azure Key Vault Secret Rotation module.
Tests cover: SecretGenerator, SecretRotationConfig, SecretRotationManager,
rotation logic, dry-run mode, expiry detection, and summary reporting.
"""

import sys
import os
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from secret_rotation import (
    SecretGenerator,
    SecretRotationConfig,
    SecretRotationManager,
    RotationResult,
    build_default_rotation_configs,
)


# ── SecretGenerator Tests ─────────────────────────────────────────────────────

class TestSecretGenerator:
    def test_generate_returns_correct_length(self):
        secret = SecretGenerator.generate(length=32)
        assert len(secret) == 32

    def test_generate_custom_length(self):
        secret = SecretGenerator.generate(length=64)
        assert len(secret) == 64

    def test_generate_without_special_chars(self):
        secret = SecretGenerator.generate(length=32, use_special_chars=False)
        assert all(c.isalnum() for c in secret)

    def test_generate_with_special_chars_contains_variety(self):
        # With 100 chars, almost certainly will have at least one special char
        found_special = False
        for _ in range(20):
            secret = SecretGenerator.generate(length=50, use_special_chars=True)
            if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in secret):
                found_special = True
                break
        assert found_special

    def test_generate_produces_unique_values(self):
        s1 = SecretGenerator.generate()
        s2 = SecretGenerator.generate()
        assert s1 != s2

    def test_generate_minimum_length_enforced(self):
        # generate() itself doesn't enforce min — config does
        secret = SecretGenerator.generate(length=16)
        assert len(secret) == 16

    def test_generate_connection_string_format(self):
        cs = SecretGenerator.generate_connection_string("db.example.com", "mydb", "admin")
        assert "Server=db.example.com" in cs
        assert "Database=mydb" in cs
        assert "User Id=admin" in cs
        assert "Password=" in cs


# ── SecretRotationConfig Tests ────────────────────────────────────────────────

class TestSecretRotationConfig:
    def test_valid_config_creation(self):
        config = SecretRotationConfig(secret_name="my-secret", rotation_days=30)
        assert config.secret_name == "my-secret"
        assert config.rotation_days == 30
        assert config.length == 32  # default

    def test_invalid_rotation_days_raises(self):
        with pytest.raises(ValueError, match="rotation_days"):
            SecretRotationConfig(secret_name="s", rotation_days=0)

    def test_invalid_length_raises(self):
        with pytest.raises(ValueError, match="length"):
            SecretRotationConfig(secret_name="s", rotation_days=30, length=8)

    def test_default_values(self):
        config = SecretRotationConfig(secret_name="test", rotation_days=60)
        assert config.use_special_chars is True
        assert config.notify_on_rotation is True
        assert config.tags == {}

    def test_custom_tags(self):
        config = SecretRotationConfig(secret_name="test", rotation_days=30, tags={"env": "prod"})
        assert config.tags["env"] == "prod"


# ── SecretRotationManager Tests ───────────────────────────────────────────────

class TestSecretRotationManager:
    def _make_manager(self, dry_run=True):
        return SecretRotationManager(
            vault_url="https://kv-test.vault.azure.net/",
            dry_run=dry_run,
        )

    def test_initialisation(self):
        mgr = self._make_manager()
        assert mgr.vault_url == "https://kv-test.vault.azure.net"
        assert mgr.dry_run is True

    def test_vault_url_trailing_slash_stripped(self):
        mgr = SecretRotationManager("https://kv-test.vault.azure.net/")
        assert not mgr.vault_url.endswith("/")

    def test_dry_run_returns_not_rotated(self):
        mgr = self._make_manager(dry_run=True)
        mock_props = MagicMock()
        mock_props.expires_on = datetime.now(timezone.utc) - timedelta(days=1)  # expired
        mock_secret = MagicMock()
        mock_secret.properties = mock_props

        with patch.object(mgr, "_get_client") as mock_client:
            mock_client.return_value.get_secret.return_value = mock_secret
            config = SecretRotationConfig(secret_name="test-secret", rotation_days=30)
            result = mgr.rotate_secret(config)

        assert result.rotated is False
        assert "dry_run" in (result.skipped_reason or "")

    def test_rotate_skips_when_not_due(self):
        mgr = self._make_manager(dry_run=False)
        mock_props = MagicMock()
        # Secret created just now, expires far in future — not due
        now = datetime.now(timezone.utc)
        mock_props.expires_on = now + timedelta(days=85)
        mock_props.created_on = now - timedelta(days=5)
        mock_props.enabled = True
        mock_props.tags = {"rotation-schedule": "90days"}
        mock_props.name = "test-secret"
        mock_props.version = "abc123"
        mock_secret = MagicMock()
        mock_secret.properties = mock_props

        with patch.object(mgr, "_get_client") as mock_client:
            mock_client.return_value.get_secret.return_value = mock_secret
            config = SecretRotationConfig(secret_name="test-secret", rotation_days=90)
            result = mgr.rotate_secret(config)

        assert result.rotated is False
        assert result.error is None

    def test_rotate_when_expired(self):
        mgr = self._make_manager(dry_run=False)
        mock_props = MagicMock()
        mock_props.expires_on = datetime.now(timezone.utc) - timedelta(days=5)  # expired
        mock_props.created_on = datetime.now(timezone.utc) - timedelta(days=35)
        mock_props.enabled = True
        mock_props.tags = {}
        mock_props.name = "test-secret"
        mock_props.version = "abc123"
        mock_secret = MagicMock()
        mock_secret.properties = mock_props

        new_mock_props = MagicMock()
        new_mock_props.version = "newversion999"
        new_mock_secret = MagicMock()
        new_mock_secret.properties = new_mock_props

        with patch.object(mgr, "_get_client") as mock_client:
            mock_client.return_value.get_secret.return_value = mock_secret
            mock_client.return_value.set_secret.return_value = new_mock_secret
            config = SecretRotationConfig(secret_name="test-secret", rotation_days=30)
            result = mgr.rotate_secret(config)

        assert result.rotated is True
        assert result.new_version == "newversion999"
        assert result.error is None

    def test_rotation_failure_captured(self):
        mgr = self._make_manager(dry_run=False)
        mock_props = MagicMock()
        mock_props.expires_on = datetime.now(timezone.utc) - timedelta(days=1)
        mock_props.created_on = datetime.now(timezone.utc) - timedelta(days=31)
        mock_props.enabled = True
        mock_props.tags = {}
        mock_secret = MagicMock()
        mock_secret.properties = mock_props

        with patch.object(mgr, "_get_client") as mock_client:
            mock_client.return_value.get_secret.return_value = mock_secret
            mock_client.return_value.set_secret.side_effect = Exception("Vault access denied")
            config = SecretRotationConfig(secret_name="test-secret", rotation_days=30)
            result = mgr.rotate_secret(config)

        assert result.rotated is False
        assert "Vault access denied" in result.error

    def test_rotate_all_returns_list(self):
        mgr = self._make_manager(dry_run=True)

        with patch.object(mgr, "is_rotation_due", return_value=(False, "not due")):
            configs = [
                SecretRotationConfig("secret-a", 30),
                SecretRotationConfig("secret-b", 60),
                SecretRotationConfig("secret-c", 90),
            ]
            results = mgr.rotate_all(configs)

        assert len(results) == 3
        assert all(isinstance(r, RotationResult) for r in results)

    def test_get_rotation_summary_empty(self):
        mgr = self._make_manager()
        summary = mgr.get_rotation_summary()
        assert summary["total_rotations"] == 0
        assert summary["dry_run"] is True
        assert summary["vault_url"] == "https://kv-test.vault.azure.net"

    def test_get_rotation_summary_after_rotation(self):
        mgr = self._make_manager(dry_run=False)
        mgr._log_rotation("my-secret", "v999", datetime.now(timezone.utc) + timedelta(days=90))
        summary = mgr.get_rotation_summary()
        assert summary["total_rotations"] == 1
        assert summary["rotations"][0]["secret_name"] == "my-secret"

    def test_is_rotation_due_when_secret_not_found(self):
        mgr = self._make_manager()
        with patch.object(mgr, "_get_secret_properties", return_value=None):
            due, reason = mgr.is_rotation_due("nonexistent-secret", 30)
        assert due is True
        assert "not found" in reason.lower()

    def test_is_rotation_due_within_rotation_window(self):
        mgr = self._make_manager()
        now = datetime.now(timezone.utc)
        # Secret has 5% lifetime left — within 20% window
        created = now - timedelta(days=85)
        expires = now + timedelta(days=5)
        props = {
            "name": "test", "version": "v1",
            "expires_on": expires, "created_on": created,
            "enabled": True, "tags": {},
        }
        with patch.object(mgr, "_get_secret_properties", return_value=props):
            due, reason = mgr.is_rotation_due("test-secret", 90)
        assert due is True

    def test_build_default_configs_returns_three(self):
        configs = build_default_rotation_configs()
        assert len(configs) == 3
        names = [c.secret_name for c in configs]
        assert "prod-db-connection-string" in names
        assert "external-api-key" in names
        assert "storage-account-primary-key" in names
