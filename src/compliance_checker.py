"""
Azure Security Compliance Checker
Validates Azure resources against CIS benchmarks, Cyber Essentials,
NCSC cloud security principles, and custom security baselines.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class ComplianceStatus(Enum):
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    WARNING = "WARNING"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


@dataclass
class ComplianceCheck:
    """Represents a single compliance check result."""
    check_id: str
    title: str
    status: ComplianceStatus
    severity: Severity
    resource_id: str
    resource_type: str
    framework: str  # e.g. "CIS", "Cyber Essentials", "NCSC", "Custom"
    description: str = ""
    remediation: str = ""
    details: dict = field(default_factory=dict)
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ComplianceReport:
    """Aggregated compliance report for a scope."""
    scope: str
    framework: str
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    checks: list[ComplianceCheck] = field(default_factory=list)

    @property
    def compliant_count(self) -> int:
        return sum(1 for c in self.checks if c.status == ComplianceStatus.COMPLIANT)

    @property
    def non_compliant_count(self) -> int:
        return sum(1 for c in self.checks if c.status == ComplianceStatus.NON_COMPLIANT)

    @property
    def warning_count(self) -> int:
        return sum(1 for c in self.checks if c.status == ComplianceStatus.WARNING)

    @property
    def total_checks(self) -> int:
        return len(self.checks)

    @property
    def compliance_pct(self) -> float:
        if self.total_checks == 0:
            return 0.0
        return round((self.compliant_count / self.total_checks) * 100, 1)

    @property
    def critical_failures(self) -> list[ComplianceCheck]:
        return [c for c in self.checks if c.status == ComplianceStatus.NON_COMPLIANT and c.severity == Severity.CRITICAL]

    def get_by_severity(self, severity: Severity) -> list[ComplianceCheck]:
        return [c for c in self.checks if c.severity == severity]

    def summary(self) -> dict:
        return {
            "scope": self.scope,
            "framework": self.framework,
            "generated_at": self.generated_at.isoformat(),
            "total_checks": self.total_checks,
            "compliant": self.compliant_count,
            "non_compliant": self.non_compliant_count,
            "warnings": self.warning_count,
            "compliance_pct": self.compliance_pct,
            "critical_failures": len(self.critical_failures),
        }


class KeyVaultComplianceChecker:
    """
    Validates Azure Key Vault configuration against CIS Azure Benchmark
    and Cyber Essentials controls.
    """

    FRAMEWORK = "CIS Azure Benchmark v2.0"

    def __init__(self, credential=None):
        self._credential = credential
        self._client = None

    def _get_client(self, subscription_id: str):
        from azure.mgmt.keyvault import KeyVaultManagementClient
        from azure.identity import DefaultAzureCredential
        credential = self._credential or DefaultAzureCredential()
        return KeyVaultManagementClient(credential, subscription_id)

    def check_vault(self, vault_id: str, subscription_id: str) -> list[ComplianceCheck]:
        """Run all Key Vault compliance checks."""
        checks = []
        client = self._get_client(subscription_id)

        # Parse vault details from ID
        parts = vault_id.split("/")
        rg = parts[4] if len(parts) > 4 else "unknown"
        vault_name = parts[-1]

        try:
            vault = client.vaults.get(rg, vault_name)
            props = vault.properties

            # CIS 8.1 — Ensure soft delete is enabled
            checks.append(self._check_soft_delete(vault_id, props))

            # CIS 8.2 — Ensure purge protection is enabled
            checks.append(self._check_purge_protection(vault_id, props))

            # CIS 8.3 — Ensure RBAC is used (not legacy access policies)
            checks.append(self._check_rbac_auth(vault_id, props))

            # CIS 8.4 — Ensure network access is restricted
            checks.append(self._check_network_acls(vault_id, props))

            # Custom — Ensure diagnostic logging is configured
            checks.append(self._check_diagnostics_enabled(vault_id, vault_name))

        except Exception as e:
            logger.error("Failed to check Key Vault %s: %s", vault_id, e)
            checks.append(ComplianceCheck(
                check_id="KV-ERROR",
                title="Key Vault check failed",
                status=ComplianceStatus.UNKNOWN,
                severity=Severity.HIGH,
                resource_id=vault_id,
                resource_type="Microsoft.KeyVault/vaults",
                framework=self.FRAMEWORK,
                description=f"Could not retrieve vault configuration: {e}",
            ))

        return checks

    def _check_soft_delete(self, vault_id: str, props) -> ComplianceCheck:
        enabled = getattr(props, "enable_soft_delete", False)
        retention = getattr(props, "soft_delete_retention_in_days", 7)
        return ComplianceCheck(
            check_id="KV-CIS-8.1",
            title="Key Vault soft delete enabled with 90-day retention",
            status=ComplianceStatus.COMPLIANT if (enabled and retention >= 90) else ComplianceStatus.NON_COMPLIANT,
            severity=Severity.HIGH,
            resource_id=vault_id,
            resource_type="Microsoft.KeyVault/vaults",
            framework=self.FRAMEWORK,
            description="Soft delete protects secrets from accidental or malicious deletion.",
            remediation="Enable soft_delete with minimum 90 days retention in vault properties.",
            details={"soft_delete_enabled": enabled, "retention_days": retention},
        )

    def _check_purge_protection(self, vault_id: str, props) -> ComplianceCheck:
        enabled = getattr(props, "enable_purge_protection", False)
        return ComplianceCheck(
            check_id="KV-CIS-8.2",
            title="Key Vault purge protection enabled",
            status=ComplianceStatus.COMPLIANT if enabled else ComplianceStatus.NON_COMPLIANT,
            severity=Severity.CRITICAL,
            resource_id=vault_id,
            resource_type="Microsoft.KeyVault/vaults",
            framework=self.FRAMEWORK,
            description="Purge protection prevents permanent deletion during soft-delete retention period.",
            remediation="Set enable_purge_protection=True in vault properties.",
            details={"purge_protection_enabled": enabled},
        )

    def _check_rbac_auth(self, vault_id: str, props) -> ComplianceCheck:
        rbac_enabled = getattr(props, "enable_rbac_authorization", False)
        return ComplianceCheck(
            check_id="KV-CIS-8.3",
            title="Key Vault RBAC authorization enabled",
            status=ComplianceStatus.COMPLIANT if rbac_enabled else ComplianceStatus.NON_COMPLIANT,
            severity=Severity.HIGH,
            resource_id=vault_id,
            resource_type="Microsoft.KeyVault/vaults",
            framework=self.FRAMEWORK,
            description="RBAC provides granular access control vs legacy vault access policies.",
            remediation="Set enable_rbac_authorization=True and migrate from legacy access policies.",
            details={"rbac_authorization_enabled": rbac_enabled},
        )

    def _check_network_acls(self, vault_id: str, props) -> ComplianceCheck:
        network_acls = getattr(props, "network_acls", None)
        default_action = getattr(network_acls, "default_action", "Allow") if network_acls else "Allow"
        restricted = default_action.lower() == "deny"
        return ComplianceCheck(
            check_id="KV-CIS-8.4",
            title="Key Vault network access restricted (default deny)",
            status=ComplianceStatus.COMPLIANT if restricted else ComplianceStatus.NON_COMPLIANT,
            severity=Severity.HIGH,
            resource_id=vault_id,
            resource_type="Microsoft.KeyVault/vaults",
            framework=self.FRAMEWORK,
            description="Default-deny network ACLs restrict Key Vault access to authorised networks only.",
            remediation="Set network_acls.default_action='Deny' and add specific IP/VNet rules.",
            details={"default_action": default_action},
        )

    def _check_diagnostics_enabled(self, vault_id: str, vault_name: str) -> ComplianceCheck:
        # In real implementation, check Monitor diagnostic settings API
        # For POC, check by convention if audit log setting name exists
        return ComplianceCheck(
            check_id="KV-CUSTOM-DIAG",
            title="Key Vault diagnostic logging configured",
            status=ComplianceStatus.WARNING,
            severity=Severity.MEDIUM,
            resource_id=vault_id,
            resource_type="Microsoft.KeyVault/vaults",
            framework="Custom",
            description="Audit logs must be sent to Log Analytics for SIEM integration.",
            remediation="Create diagnostic setting forwarding AuditEvent logs to Log Analytics Workspace.",
            details={"requires_manual_verification": True},
        )


class StorageAccountComplianceChecker:
    """
    Validates Azure Storage Account security configuration.
    """

    FRAMEWORK = "CIS Azure Benchmark v2.0"

    def check_storage_account(self, account_id: str, properties: dict) -> list[ComplianceCheck]:
        """Run storage account compliance checks against provided properties dict."""
        checks = []
        checks.append(self._check_https_only(account_id, properties))
        checks.append(self._check_tls_version(account_id, properties))
        checks.append(self._check_public_access(account_id, properties))
        checks.append(self._check_infrastructure_encryption(account_id, properties))
        return checks

    def _check_https_only(self, account_id: str, props: dict) -> ComplianceCheck:
        https_only = props.get("supportsHttpsTrafficOnly", False)
        return ComplianceCheck(
            check_id="SA-CIS-3.1",
            title="Storage account requires HTTPS traffic only",
            status=ComplianceStatus.COMPLIANT if https_only else ComplianceStatus.NON_COMPLIANT,
            severity=Severity.HIGH,
            resource_id=account_id,
            resource_type="Microsoft.Storage/storageAccounts",
            framework=self.FRAMEWORK,
            description="Enforces encrypted transit for all storage operations.",
            remediation="Set supportsHttpsTrafficOnly=True in storage account properties.",
            details={"https_only": https_only},
        )

    def _check_tls_version(self, account_id: str, props: dict) -> ComplianceCheck:
        min_tls = props.get("minimumTlsVersion", "TLS1_0")
        compliant = min_tls in ("TLS1_2", "TLS1_3")
        return ComplianceCheck(
            check_id="SA-CIS-3.2",
            title="Storage account minimum TLS version is 1.2 or higher",
            status=ComplianceStatus.COMPLIANT if compliant else ComplianceStatus.NON_COMPLIANT,
            severity=Severity.MEDIUM,
            resource_id=account_id,
            resource_type="Microsoft.Storage/storageAccounts",
            framework=self.FRAMEWORK,
            description="TLS 1.2+ prevents known vulnerabilities in older TLS versions.",
            remediation="Set minimumTlsVersion='TLS1_2' in storage account configuration.",
            details={"minimum_tls_version": min_tls},
        )

    def _check_public_access(self, account_id: str, props: dict) -> ComplianceCheck:
        public_blob = props.get("allowBlobPublicAccess", True)
        return ComplianceCheck(
            check_id="SA-CIS-3.5",
            title="Storage account public blob access disabled",
            status=ComplianceStatus.COMPLIANT if not public_blob else ComplianceStatus.NON_COMPLIANT,
            severity=Severity.HIGH,
            resource_id=account_id,
            resource_type="Microsoft.Storage/storageAccounts",
            framework=self.FRAMEWORK,
            description="Public access to blob containers enables unauthenticated data exposure.",
            remediation="Set allowBlobPublicAccess=False at the storage account level.",
            details={"allow_blob_public_access": public_blob},
        )

    def _check_infrastructure_encryption(self, account_id: str, props: dict) -> ComplianceCheck:
        infra_enc = props.get("requireInfrastructureEncryption", False)
        return ComplianceCheck(
            check_id="SA-CIS-3.11",
            title="Storage account infrastructure encryption enabled",
            status=ComplianceStatus.COMPLIANT if infra_enc else ComplianceStatus.WARNING,
            severity=Severity.LOW,
            resource_id=account_id,
            resource_type="Microsoft.Storage/storageAccounts",
            framework=self.FRAMEWORK,
            description="Infrastructure encryption provides double encryption for data at rest.",
            remediation="Enable requireInfrastructureEncryption when creating the storage account.",
            details={"infrastructure_encryption": infra_enc},
        )


class ComplianceReportBuilder:
    """Assembles compliance checks into structured reports."""

    def build_report(self, scope: str, framework: str, checks: list[ComplianceCheck]) -> ComplianceReport:
        report = ComplianceReport(scope=scope, framework=framework)
        report.checks = checks
        return report

    def format_text_report(self, report: ComplianceReport) -> str:
        lines = [
            f"COMPLIANCE REPORT — {report.framework}",
            f"Scope: {report.scope}",
            f"Generated: {report.generated_at.isoformat()}",
            "=" * 60,
            f"Total: {report.total_checks} | Compliant: {report.compliant_count} | "
            f"Non-Compliant: {report.non_compliant_count} | Warnings: {report.warning_count}",
            f"Compliance: {report.compliance_pct}% | Critical Failures: {len(report.critical_failures)}",
            "=" * 60,
        ]
        for check in sorted(report.checks, key=lambda c: (c.status.value, c.severity.value)):
            icon = {"COMPLIANT": "PASS", "NON_COMPLIANT": "FAIL", "WARNING": "WARN"}.get(check.status.value, "????")
            lines.append(f"[{icon}] [{check.severity.value:12s}] {check.check_id}: {check.title}")
            if check.status == ComplianceStatus.NON_COMPLIANT and check.remediation:
                lines.append(f"         Remediation: {check.remediation}")
        return "\n".join(lines)
