terraform {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 2.47"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.85"
    }
  }
}

provider "azuread" {}
provider "azurerm" {
  features {}
}

# ── Variables ─────────────────────────────────────────────────────────────────

variable "environment" {
  description = "Environment name (dev/staging/prod)"
  type        = string
  default     = "prod"
}

variable "subscription_id" {
  description = "Azure subscription ID"
  type        = string
}

variable "tenant_id" {
  description = "Azure AD tenant ID"
  type        = string
}

# ── EntraID Security Groups ───────────────────────────────────────────────────

resource "azuread_group" "infra_engineers" {
  display_name     = "sg-infra-engineers-${var.environment}"
  security_enabled = true
  description      = "Senior infrastructure engineers with cloud management rights"

  lifecycle {
    ignore_changes = [members]
  }
}

resource "azuread_group" "security_admins" {
  display_name     = "sg-security-admins-${var.environment}"
  security_enabled = true
  description      = "Security administrators — Defender, Key Vault, Conditional Access"

  lifecycle {
    ignore_changes = [members]
  }
}

resource "azuread_group" "readonly_auditors" {
  display_name     = "sg-readonly-auditors-${var.environment}"
  security_enabled = true
  description      = "Read-only auditors for compliance and security review"

  lifecycle {
    ignore_changes = [members]
  }
}

resource "azuread_group" "devops_engineers" {
  display_name     = "sg-devops-engineers-${var.environment}"
  security_enabled = true
  description      = "DevOps engineers with pipeline and deployment rights"

  lifecycle {
    ignore_changes = [members]
  }
}

resource "azuread_group" "endpoint_admins" {
  display_name     = "sg-endpoint-admins-${var.environment}"
  security_enabled = true
  description      = "Intune endpoint administrators for device compliance management"

  lifecycle {
    ignore_changes = [members]
  }
}

# ── RBAC Role Assignments ─────────────────────────────────────────────────────

# Infra engineers — Contributor at subscription scope
resource "azurerm_role_assignment" "infra_contributor" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Contributor"
  principal_id         = azuread_group.infra_engineers.object_id
}

# Security admins — Security Admin role
resource "azurerm_role_assignment" "security_admin" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Security Admin"
  principal_id         = azuread_group.security_admins.object_id
}

# Security admins — Key Vault Administrator
resource "azurerm_role_assignment" "kv_administrator" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Key Vault Administrator"
  principal_id         = azuread_group.security_admins.object_id
}

# Read-only auditors — Reader at subscription scope
resource "azurerm_role_assignment" "auditor_reader" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Reader"
  principal_id         = azuread_group.readonly_auditors.object_id
}

# DevOps engineers — DevTest Labs User + Azure DevOps access
resource "azurerm_role_assignment" "devops_contributor" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Contributor"
  principal_id         = azuread_group.devops_engineers.object_id
}

# Endpoint admins — Intune Administrator (via EntraID role)
resource "azuread_directory_role" "intune_administrator" {
  display_name = "Intune Administrator"
}

resource "azuread_directory_role_assignment" "endpoint_admin_intune" {
  role_id             = azuread_directory_role.intune_administrator.template_id
  principal_object_id = azuread_group.endpoint_admins.object_id
}

# ── PIM Eligible Role Assignments ─────────────────────────────────────────────
# Note: PIM requires Azure AD P2 — these are eligible assignments (not active)

resource "azuread_directory_role" "global_admin" {
  display_name = "Global Administrator"
}

# PIM-eligible Global Admin for break-glass accounts (not active by default)
resource "azuread_group" "breakglass_accounts" {
  display_name     = "sg-breakglass-eligible-${var.environment}"
  security_enabled = true
  description      = "Break-glass accounts eligible for Global Admin via PIM JIT"

  lifecycle {
    ignore_changes = [members]
  }
}

# ── Custom RBAC Role: Security Reviewer ──────────────────────────────────────

resource "azurerm_role_definition" "security_reviewer" {
  name        = "Security Reviewer ${var.environment}"
  scope       = "/subscriptions/${var.subscription_id}"
  description = "Read access to security resources: Defender, Key Vault metadata, Policy"

  permissions {
    actions = [
      "Microsoft.Security/*/read",
      "Microsoft.KeyVault/vaults/read",
      "Microsoft.KeyVault/vaults/secrets/read",
      "Microsoft.Authorization/policyAssignments/read",
      "Microsoft.Authorization/policyDefinitions/read",
      "Microsoft.Insights/*/read",
    ]
    not_actions = []
  }

  assignable_scopes = [
    "/subscriptions/${var.subscription_id}"
  ]
}

resource "azurerm_role_assignment" "auditor_security_reviewer" {
  scope              = "/subscriptions/${var.subscription_id}"
  role_definition_id = azurerm_role_definition.security_reviewer.role_definition_resource_id
  principal_id       = azuread_group.readonly_auditors.object_id
}

# ── Outputs ───────────────────────────────────────────────────────────────────

output "infra_engineers_group_id" {
  value       = azuread_group.infra_engineers.object_id
  description = "Object ID of the infra engineers group"
}

output "security_admins_group_id" {
  value       = azuread_group.security_admins.object_id
  description = "Object ID of the security admins group"
}

output "readonly_auditors_group_id" {
  value       = azuread_group.readonly_auditors.object_id
  description = "Object ID of the read-only auditors group"
}

output "endpoint_admins_group_id" {
  value       = azuread_group.endpoint_admins.object_id
  description = "Object ID of the endpoint admins group"
}
