"""
Tests for Azure Security Compliance Checker module.
Tests cover: ComplianceCheck, ComplianceReport, KeyVaultComplianceChecker,
StorageAccountComplianceChecker, and ComplianceReportBuilder.
"""

import sys
import os
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from compliance_checker import (
    ComplianceCheck,
    ComplianceReport,
    ComplianceStatus,
    ComplianceReportBuilder,
    KeyVaultComplianceChecker,
    Severity,
    StorageAccountComplianceChecker,
)


# ── ComplianceCheck Tests ─────────────────────────────────────────────────────

class TestComplianceCheck:
    def _make_check(self, status=ComplianceStatus.COMPLIANT, severity=Severity.MEDIUM):
        return ComplianceCheck(
            check_id="TEST-001",
            title="Test Check",
            status=status,
            severity=severity,
            resource_id="/subscriptions/xxx/resourceGroups/rg/providers/test/resource",
            resource_type="Microsoft.Test/resource",
            framework="CIS",
        )

    def test_check_creation(self):
        check = self._make_check()
        assert check.check_id == "TEST-001"
        assert check.status == ComplianceStatus.COMPLIANT

    def test_check_has_timestamp(self):
        check = self._make_check()
        assert isinstance(check.checked_at, datetime)

    def test_non_compliant_status(self):
        check = self._make_check(status=ComplianceStatus.NON_COMPLIANT)
        assert check.status == ComplianceStatus.NON_COMPLIANT

    def test_critical_severity(self):
        check = self._make_check(severity=Severity.CRITICAL)
        assert check.severity == Severity.CRITICAL


# ── ComplianceReport Tests ────────────────────────────────────────────────────

class TestComplianceReport:
    def _make_report(self):
        report = ComplianceReport(scope="/subscriptions/test-sub", framework="CIS Azure v2.0")
        report.checks = [
            ComplianceCheck("C001", "Check 1", ComplianceStatus.COMPLIANT, Severity.HIGH, "r1", "type", "CIS"),
            ComplianceCheck("C002", "Check 2", ComplianceStatus.NON_COMPLIANT, Severity.CRITICAL, "r2", "type", "CIS"),
            ComplianceCheck("C003", "Check 3", ComplianceStatus.WARNING, Severity.MEDIUM, "r3", "type", "CIS"),
            ComplianceCheck("C004", "Check 4", ComplianceStatus.COMPLIANT, Severity.LOW, "r4", "type", "CIS"),
        ]
        return report

    def test_compliant_count(self):
        report = self._make_report()
        assert report.compliant_count == 2

    def test_non_compliant_count(self):
        report = self._make_report()
        assert report.non_compliant_count == 1

    def test_warning_count(self):
        report = self._make_report()
        assert report.warning_count == 1

    def test_total_checks(self):
        report = self._make_report()
        assert report.total_checks == 4

    def test_compliance_pct(self):
        report = self._make_report()
        assert report.compliance_pct == 50.0  # 2/4

    def test_compliance_pct_empty_report(self):
        report = ComplianceReport(scope="test", framework="CIS")
        assert report.compliance_pct == 0.0

    def test_critical_failures(self):
        report = self._make_report()
        assert len(report.critical_failures) == 1
        assert report.critical_failures[0].check_id == "C002"

    def test_get_by_severity(self):
        report = self._make_report()
        high = report.get_by_severity(Severity.HIGH)
        assert len(high) == 1
        assert high[0].check_id == "C001"

    def test_summary_structure(self):
        report = self._make_report()
        summary = report.summary()
        assert "scope" in summary
        assert "compliance_pct" in summary
        assert "critical_failures" in summary
        assert summary["total_checks"] == 4


# ── KeyVaultComplianceChecker Tests ──────────────────────────────────────────

class TestKeyVaultComplianceChecker:
    def _make_props(self, soft_delete=True, retention=90, purge=True, rbac=True, network_deny=True):
        props = MagicMock()
        props.enable_soft_delete = soft_delete
        props.soft_delete_retention_in_days = retention
        props.enable_purge_protection = purge
        props.enable_rbac_authorization = rbac
        network_acls = MagicMock()
        network_acls.default_action = "Deny" if network_deny else "Allow"
        props.network_acls = network_acls
        return props

    def test_soft_delete_compliant(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(soft_delete=True, retention=90)
        result = checker._check_soft_delete("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.COMPLIANT

    def test_soft_delete_non_compliant_disabled(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(soft_delete=False, retention=90)
        result = checker._check_soft_delete("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT

    def test_soft_delete_non_compliant_short_retention(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(soft_delete=True, retention=7)
        result = checker._check_soft_delete("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT

    def test_purge_protection_compliant(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(purge=True)
        result = checker._check_purge_protection("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.COMPLIANT
        assert result.severity == Severity.CRITICAL

    def test_purge_protection_non_compliant(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(purge=False)
        result = checker._check_purge_protection("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT

    def test_rbac_compliant(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(rbac=True)
        result = checker._check_rbac_auth("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.COMPLIANT

    def test_rbac_non_compliant(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(rbac=False)
        result = checker._check_rbac_auth("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT

    def test_network_acls_compliant(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(network_deny=True)
        result = checker._check_network_acls("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.COMPLIANT

    def test_network_acls_non_compliant(self):
        checker = KeyVaultComplianceChecker()
        props = self._make_props(network_deny=False)
        result = checker._check_network_acls("/sub/rg/kv/myvault", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT


# ── StorageAccountComplianceChecker Tests ────────────────────────────────────

class TestStorageAccountComplianceChecker:
    def _compliant_props(self):
        return {
            "supportsHttpsTrafficOnly": True,
            "minimumTlsVersion": "TLS1_2",
            "allowBlobPublicAccess": False,
            "requireInfrastructureEncryption": True,
        }

    def test_https_only_compliant(self):
        checker = StorageAccountComplianceChecker()
        result = checker._check_https_only("/sub/rg/sa/mysa", self._compliant_props())
        assert result.status == ComplianceStatus.COMPLIANT

    def test_https_only_non_compliant(self):
        checker = StorageAccountComplianceChecker()
        props = {**self._compliant_props(), "supportsHttpsTrafficOnly": False}
        result = checker._check_https_only("/sub/rg/sa/mysa", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT

    def test_tls_version_compliant(self):
        checker = StorageAccountComplianceChecker()
        result = checker._check_tls_version("/sub/rg/sa/mysa", self._compliant_props())
        assert result.status == ComplianceStatus.COMPLIANT

    def test_tls_version_non_compliant(self):
        checker = StorageAccountComplianceChecker()
        props = {**self._compliant_props(), "minimumTlsVersion": "TLS1_0"}
        result = checker._check_tls_version("/sub/rg/sa/mysa", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT

    def test_public_access_compliant(self):
        checker = StorageAccountComplianceChecker()
        result = checker._check_public_access("/sub/rg/sa/mysa", self._compliant_props())
        assert result.status == ComplianceStatus.COMPLIANT

    def test_public_access_non_compliant(self):
        checker = StorageAccountComplianceChecker()
        props = {**self._compliant_props(), "allowBlobPublicAccess": True}
        result = checker._check_public_access("/sub/rg/sa/mysa", props)
        assert result.status == ComplianceStatus.NON_COMPLIANT

    def test_check_storage_returns_four_checks(self):
        checker = StorageAccountComplianceChecker()
        results = checker.check_storage_account("/sub/rg/sa/mysa", self._compliant_props())
        assert len(results) == 4


# ── ComplianceReportBuilder Tests ─────────────────────────────────────────────

class TestComplianceReportBuilder:
    def _sample_checks(self):
        return [
            ComplianceCheck("X001", "Pass check", ComplianceStatus.COMPLIANT, Severity.HIGH, "r1", "type", "CIS"),
            ComplianceCheck("X002", "Fail check", ComplianceStatus.NON_COMPLIANT, Severity.CRITICAL, "r2", "type", "CIS",
                            remediation="Fix this immediately"),
        ]

    def test_build_report_structure(self):
        builder = ComplianceReportBuilder()
        report = builder.build_report("/subscriptions/xxx", "CIS", self._sample_checks())
        assert report.scope == "/subscriptions/xxx"
        assert report.total_checks == 2

    def test_format_text_report_contains_checks(self):
        builder = ComplianceReportBuilder()
        report = builder.build_report("/subscriptions/xxx", "CIS", self._sample_checks())
        text = builder.format_text_report(report)
        assert "PASS" in text
        assert "FAIL" in text
        assert "X001" in text
        assert "X002" in text

    def test_format_text_report_contains_remediation(self):
        builder = ComplianceReportBuilder()
        report = builder.build_report("/subscriptions/xxx", "CIS", self._sample_checks())
        text = builder.format_text_report(report)
        assert "Fix this immediately" in text

    def test_format_text_report_contains_summary(self):
        builder = ComplianceReportBuilder()
        report = builder.build_report("/subscriptions/xxx", "CIS", self._sample_checks())
        text = builder.format_text_report(report)
        assert "Compliance:" in text
        assert "50.0%" in text
