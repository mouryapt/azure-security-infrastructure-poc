"""
Azure Key Vault Secret Rotation Automation
Handles automated rotation of secrets with configurable schedules,
version management, and notification on rotation events.
"""

import logging
import os
import secrets
import string
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class SecretRotationConfig:
    """Configuration for a single secret rotation policy."""
    secret_name: str
    rotation_days: int
    length: int = 32
    use_special_chars: bool = True
    notify_on_rotation: bool = True
    tags: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.rotation_days < 1:
            raise ValueError(f"rotation_days must be >= 1, got {self.rotation_days}")
        if self.length < 16:
            raise ValueError(f"Secret length must be >= 16 for security, got {self.length}")


@dataclass
class RotationResult:
    """Result of a secret rotation operation."""
    secret_name: str
    rotated: bool
    new_version: Optional[str] = None
    expiry: Optional[datetime] = None
    error: Optional[str] = None
    skipped_reason: Optional[str] = None


class SecretGenerator:
    """Generates cryptographically secure secret values."""

    ALPHABET_STANDARD = string.ascii_letters + string.digits
    ALPHABET_EXTENDED = ALPHABET_STANDARD + "!@#$%^&*()-_=+[]{}|;:,.<>?"

    @classmethod
    def generate(cls, length: int = 32, use_special_chars: bool = True) -> str:
        """Generate a cryptographically secure random secret."""
        alphabet = cls.ALPHABET_EXTENDED if use_special_chars else cls.ALPHABET_STANDARD
        return "".join(secrets.choice(alphabet) for _ in range(length))

    @classmethod
    def generate_connection_string(cls, host: str, database: str, username: str) -> str:
        """Generate a mock database connection string with a rotated password."""
        password = cls.generate(length=24, use_special_chars=False)
        return f"Server={host};Database={database};User Id={username};Password={password};"


class SecretRotationManager:
    """
    Manages Azure Key Vault secret rotation lifecycle.
    Uses azure-identity DefaultAzureCredential for authentication.
    """

    def __init__(self, vault_url: str, credential=None, dry_run: bool = False):
        """
        Args:
            vault_url: Azure Key Vault URI, e.g. https://myvault.vault.azure.net/
            credential: Azure credential (defaults to DefaultAzureCredential)
            dry_run: If True, simulate rotations without making API calls
        """
        self.vault_url = vault_url.rstrip("/")
        self.dry_run = dry_run
        self._client = None
        self._credential = credential
        self._rotation_log: list[dict] = []

    def _get_client(self):
        """Lazy-initialise the Key Vault SecretClient."""
        if self._client is None:
            from azure.keyvault.secrets import SecretClient
            from azure.identity import DefaultAzureCredential
            credential = self._credential or DefaultAzureCredential()
            self._client = SecretClient(vault_url=self.vault_url, credential=credential)
        return self._client

    def _get_secret_properties(self, secret_name: str) -> Optional[dict]:
        """Retrieve current secret properties including expiry."""
        client = self._get_client()
        try:
            prop = client.get_secret(secret_name).properties
            return {
                "name": prop.name,
                "version": prop.version,
                "expires_on": prop.expires_on,
                "created_on": prop.created_on,
                "enabled": prop.enabled,
                "tags": prop.tags or {},
            }
        except Exception as e:
            logger.warning("Could not retrieve secret '%s': %s", secret_name, e)
            return None

    def is_rotation_due(self, secret_name: str, rotation_days: int) -> tuple[bool, str]:
        """
        Determine if a secret is due for rotation.

        Returns:
            Tuple of (is_due: bool, reason: str)
        """
        props = self._get_secret_properties(secret_name)
        if props is None:
            return True, "Secret not found — initial creation required"

        now = datetime.now(timezone.utc)

        # Check if already expired
        if props["expires_on"] and props["expires_on"] < now:
            return True, f"Secret expired on {props['expires_on'].isoformat()}"

        # Check if within rotation window (rotate when <= 20% lifetime remains)
        if props["expires_on"] and props["created_on"]:
            total_lifetime = (props["expires_on"] - props["created_on"]).total_seconds()
            remaining = (props["expires_on"] - now).total_seconds()
            if total_lifetime > 0 and (remaining / total_lifetime) <= 0.20:
                return True, f"Within 20% rotation window — expires {props['expires_on'].isoformat()}"

        # Check by tag-defined rotation schedule
        rotation_tag = props["tags"].get("rotation-schedule", "")
        if rotation_tag and props["created_on"]:
            age_days = (now - props["created_on"]).days
            if age_days >= rotation_days:
                return True, f"Secret is {age_days} days old — rotation interval is {rotation_days} days"

        return False, "Rotation not due"

    def rotate_secret(self, config: SecretRotationConfig) -> RotationResult:
        """
        Rotate a single secret according to its configuration.

        Args:
            config: SecretRotationConfig defining rotation policy

        Returns:
            RotationResult with outcome details
        """
        logger.info("Evaluating rotation for secret: %s", config.secret_name)

        is_due, reason = self.is_rotation_due(config.secret_name, config.rotation_days)

        if not is_due:
            logger.info("Skipping '%s': %s", config.secret_name, reason)
            return RotationResult(
                secret_name=config.secret_name,
                rotated=False,
                skipped_reason=reason,
            )

        logger.info("Rotating '%s' — reason: %s", config.secret_name, reason)

        if self.dry_run:
            logger.info("[DRY RUN] Would rotate '%s'", config.secret_name)
            return RotationResult(
                secret_name=config.secret_name,
                rotated=False,
                skipped_reason="dry_run mode — no changes made",
            )

        new_value = SecretGenerator.generate(
            length=config.length,
            use_special_chars=config.use_special_chars,
        )
        expiry = datetime.now(timezone.utc) + timedelta(days=config.rotation_days)

        client = self._get_client()
        try:
            tags = {**config.tags, "rotation-schedule": f"{config.rotation_days}days", "last-rotated": datetime.now(timezone.utc).isoformat()}
            set_result = client.set_secret(
                config.secret_name,
                new_value,
                expires_on=expiry,
                tags=tags,
            )
            version = set_result.properties.version
            self._log_rotation(config.secret_name, version, expiry)
            logger.info("Rotated '%s' — new version: %s, expires: %s", config.secret_name, version, expiry.isoformat())
            return RotationResult(
                secret_name=config.secret_name,
                rotated=True,
                new_version=version,
                expiry=expiry,
            )
        except Exception as e:
            logger.error("Failed to rotate '%s': %s", config.secret_name, e)
            return RotationResult(
                secret_name=config.secret_name,
                rotated=False,
                error=str(e),
            )

    def rotate_all(self, configs: list[SecretRotationConfig]) -> list[RotationResult]:
        """Rotate multiple secrets according to their configurations."""
        results = []
        for config in configs:
            result = self.rotate_secret(config)
            results.append(result)
        return results

    def _log_rotation(self, secret_name: str, version: str, expiry: datetime):
        """Record rotation event in internal audit log."""
        self._rotation_log.append({
            "secret_name": secret_name,
            "version": version,
            "rotated_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": expiry.isoformat(),
        })

    def get_rotation_summary(self) -> dict:
        """Return summary of all rotations performed in this session."""
        return {
            "total_rotations": len(self._rotation_log),
            "vault_url": self.vault_url,
            "dry_run": self.dry_run,
            "rotations": self._rotation_log,
        }

    def get_expiring_secrets(self, warning_days: int = 14) -> list[dict]:
        """
        List secrets expiring within warning_days.
        Useful for proactive alerting before rotation is forced.
        """
        client = self._get_client()
        expiring = []
        now = datetime.now(timezone.utc)
        warning_cutoff = now + timedelta(days=warning_days)

        try:
            for prop in client.list_properties_of_secrets():
                full_prop = client.get_secret(prop.name).properties
                if full_prop.expires_on and full_prop.expires_on <= warning_cutoff:
                    days_until = (full_prop.expires_on - now).days
                    expiring.append({
                        "name": prop.name,
                        "expires_on": full_prop.expires_on.isoformat(),
                        "days_until_expiry": days_until,
                        "is_expired": days_until < 0,
                    })
        except Exception as e:
            logger.error("Failed to list secrets for expiry check: %s", e)

        return sorted(expiring, key=lambda x: x["days_until_expiry"])


def build_default_rotation_configs() -> list[SecretRotationConfig]:
    """Build the standard rotation policy set for common secret types."""
    return [
        SecretRotationConfig(
            secret_name="prod-db-connection-string",
            rotation_days=90,
            length=32,
            use_special_chars=False,
            tags={"classification": "confidential", "type": "database"},
        ),
        SecretRotationConfig(
            secret_name="external-api-key",
            rotation_days=30,
            length=40,
            use_special_chars=False,
            tags={"classification": "restricted", "type": "api-key"},
        ),
        SecretRotationConfig(
            secret_name="storage-account-primary-key",
            rotation_days=60,
            length=88,
            use_special_chars=False,
            tags={"classification": "confidential", "type": "storage"},
        ),
    ]


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    vault_url = os.environ.get("KEY_VAULT_URL", "https://kv-sec-infra-poc.vault.azure.net/")
    dry_run = os.environ.get("DRY_RUN", "true").lower() == "true"

    manager = SecretRotationManager(vault_url=vault_url, dry_run=dry_run)
    configs = build_default_rotation_configs()
    results = manager.rotate_all(configs)

    for result in results:
        if result.rotated:
            print(f"ROTATED  {result.secret_name} -> version {result.new_version}, expires {result.expiry}")
        elif result.error:
            print(f"ERROR    {result.secret_name}: {result.error}")
        else:
            print(f"SKIPPED  {result.secret_name}: {result.skipped_reason}")

    summary = manager.get_rotation_summary()
    print(f"\nSummary: {summary['total_rotations']} secret(s) rotated")
