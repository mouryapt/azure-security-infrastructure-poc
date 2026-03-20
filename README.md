# azure-security-infrastructure-poc

Azure Security Infrastructure POC demonstrating enterprise-grade cloud security capabilities relevant to the Harvey Nash Senior Infrastructure & Cloud Engineer role.

## Overview

This POC demonstrates production-ready Azure security infrastructure patterns including:

- **EntraID RBAC governance** — Terraform-managed groups, role assignments, and PIM eligibility
- **Conditional Access policies** — Zero Trust enforcement with MFA, device compliance, and location-based controls
- **Azure Key Vault** — Secret/certificate lifecycle management with automated rotation via Python
- **Microsoft Defender for Cloud** — Security policy assignments and compliance baseline enforcement
- **Intune compliance baselines** — CIS-aligned endpoint policies (referenced in compliance checker)
- **Qualys VMDR integration** — Vulnerability scan result ingestion and remediation tracking

## Repository Structure

```
azure-security-infrastructure-poc/
├── terraform/
│   ├── entra_rbac.tf           # EntraID groups, RBAC assignments, PIM eligibility
│   ├── conditional_access.tf   # Conditional Access policies (MFA, device, location)
│   └── key_vault.tf            # Key Vault with access policies and secret rotation config
├── src/
│   ├── secret_rotation.py      # Azure Key Vault automated secret rotation
│   └── compliance_checker.py   # Azure resource compliance checker vs security baselines
├── tests/
│   ├── test_secret_rotation.py # 15+ pytest tests for secret rotation logic
│   └── test_compliance_checker.py # 15+ pytest tests for compliance checking
├── requirements.txt
├── .gitignore
└── README.md
```

## Technologies Demonstrated

| Technology | Usage |
|------------|-------|
| Azure EntraID | RBAC, groups, PIM via Terraform azuread provider |
| Conditional Access | MFA + device compliance + named location policies |
| Azure Key Vault | Secret versioning, rotation, soft-delete, purge protection |
| Microsoft Defender for Cloud | Security policy assignments, secure score automation |
| Terraform | IaC for all Azure security resources |
| Python (azure-identity, azure-keyvault-secrets) | Secret rotation automation |
| pytest | 30+ unit tests across all modules |

## Security Standards Alignment

- **CIS Azure Benchmark** — Conditional Access and Key Vault baseline controls
- **NCSC Cloud Security Principles** — Identity governance and data protection
- **Zero Trust Architecture** — Never trust, always verify via Conditional Access
- **Cyber Essentials** — Endpoint compliance and patch management automation

## Quick Start

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## Terraform Deployment

```bash
cd terraform/
terraform init
terraform plan -var-file="terraform.tfvars"
terraform apply
```

## Relevant Role: Harvey Nash — Senior Infrastructure & Cloud Engineer (Edinburgh)

This POC directly demonstrates the technical environment described in the Harvey Nash role:
- Azure EntraID, Intune, Key Vault, Conditional Access, Microsoft Defender
- Hyper-V/VMware hybrid infrastructure security patterns
- M365 and Power Platform governance
- IaC automation via Terraform and PowerShell

---

*Built by Mourya Padmanabhuni — https://github.com/mouryapt*
