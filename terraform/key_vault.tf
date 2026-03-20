# Azure Key Vault — Secret lifecycle management with rotation configuration

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.85"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 2.47"
    }
  }
}

# ── Variables ─────────────────────────────────────────────────────────────────

variable "resource_group_name" {
  description = "Resource group for Key Vault"
  type        = string
  default     = "rg-security-infra-prod"
}

variable "location" {
  description = "Azure region"
  type        = string
  default     = "uksouth"
}

variable "key_vault_name" {
  description = "Globally unique Key Vault name"
  type        = string
  default     = "kv-sec-infra-poc"
}

variable "rotation_function_app_id" {
  description = "Object ID of the rotation Function App managed identity"
  type        = string
  default     = ""
}

# ── Data Sources ──────────────────────────────────────────────────────────────

data "azurerm_client_config" "current" {}

data "azurerm_resource_group" "security" {
  name = var.resource_group_name
}

# ── Key Vault ─────────────────────────────────────────────────────────────────

resource "azurerm_key_vault" "security_kv" {
  name                        = var.key_vault_name
  location                    = data.azurerm_resource_group.security.location
  resource_group_name         = data.azurerm_resource_group.security.name
  tenant_id                   = data.azurerm_client_config.current.tenant_id
  sku_name                    = "premium"

  # Security hardening
  soft_delete_retention_days  = 90
  purge_protection_enabled    = true
  enable_rbac_authorization   = true

  # Network access — restrict to trusted networks only
  network_acls {
    default_action             = "Deny"
    bypass                     = "AzureServices"
    ip_rules                   = ["203.0.113.0/24"]  # Trusted IP ranges
    virtual_network_subnet_ids = []
  }

  tags = {
    Environment = var.environment
    ManagedBy   = "Terraform"
    Purpose     = "SecretManagement"
    CostCentre  = "Security"
  }
}

# ── RBAC Assignments for Key Vault ────────────────────────────────────────────

# Security admins — full Key Vault Administrator
resource "azurerm_role_assignment" "kv_security_admin" {
  scope                = azurerm_key_vault.security_kv.id
  role_definition_name = "Key Vault Administrator"
  principal_id         = azuread_group.security_admins.object_id
}

# Rotation function app — Key Vault Secrets Officer (rotate only)
resource "azurerm_role_assignment" "kv_rotation_officer" {
  count                = var.rotation_function_app_id != "" ? 1 : 0
  scope                = azurerm_key_vault.security_kv.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = var.rotation_function_app_id
}

# Application workloads — Key Vault Secrets User (read only)
resource "azurerm_role_assignment" "kv_app_reader" {
  scope                = azurerm_key_vault.security_kv.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azuread_group.devops_engineers.object_id
}

# Auditors — read-only metadata
resource "azurerm_role_assignment" "kv_auditor_reader" {
  scope                = azurerm_key_vault.security_kv.id
  role_definition_name = "Key Vault Reader"
  principal_id         = azuread_group.readonly_auditors.object_id
}

# ── Secrets with Rotation Metadata ───────────────────────────────────────────

resource "azurerm_key_vault_secret" "db_connection_string" {
  name         = "prod-db-connection-string"
  value        = "placeholder-rotate-on-first-use"
  key_vault_id = azurerm_key_vault.security_kv.id

  expiration_date = timeadd(timestamp(), "2160h")  # 90-day rotation

  tags = {
    rotation-schedule = "90days"
    managed-by        = "secret-rotation-function"
    classification    = "confidential"
  }

  lifecycle {
    ignore_changes = [value, expiration_date]
  }
}

resource "azurerm_key_vault_secret" "api_key_external" {
  name         = "external-api-key"
  value        = "placeholder-rotate-on-first-use"
  key_vault_id = azurerm_key_vault.security_kv.id

  expiration_date = timeadd(timestamp(), "720h")  # 30-day rotation

  tags = {
    rotation-schedule = "30days"
    managed-by        = "secret-rotation-function"
    classification    = "restricted"
  }

  lifecycle {
    ignore_changes = [value, expiration_date]
  }
}

resource "azurerm_key_vault_secret" "storage_account_key" {
  name         = "storage-account-primary-key"
  value        = "placeholder-rotate-on-first-use"
  key_vault_id = azurerm_key_vault.security_kv.id

  expiration_date = timeadd(timestamp(), "1440h")  # 60-day rotation

  tags = {
    rotation-schedule = "60days"
    managed-by        = "secret-rotation-function"
    classification    = "confidential"
  }

  lifecycle {
    ignore_changes = [value, expiration_date]
  }
}

# ── Key Vault Certificate (TLS) ───────────────────────────────────────────────

resource "azurerm_key_vault_certificate" "tls_cert" {
  name         = "prod-tls-certificate"
  key_vault_id = azurerm_key_vault.security_kv.id

  certificate_policy {
    issuer_parameters {
      name = "Self"
    }

    key_properties {
      exportable = true
      key_size   = 4096
      key_type   = "RSA"
      reuse_key  = false
    }

    lifetime_action {
      action {
        action_type = "AutoRenew"
      }
      trigger {
        days_before_expiry = 30
      }
    }

    secret_properties {
      content_type = "application/x-pkcs12"
    }

    x509_certificate_properties {
      extended_key_usage = ["1.3.6.1.5.5.7.3.1"]
      key_usage          = ["cRLSign", "dataEncipherment", "digitalSignature", "keyAgreement", "keyCertSign", "keyEncipherment"]
      subject            = "CN=prod-infra-poc"
      validity_in_months = 12
    }
  }
}

# ── Diagnostic Settings (Audit Logging) ──────────────────────────────────────

resource "azurerm_monitor_diagnostic_setting" "kv_diagnostics" {
  name               = "kv-audit-logs"
  target_resource_id = azurerm_key_vault.security_kv.id

  log_analytics_workspace_id = azurerm_log_analytics_workspace.security_logs.id

  enabled_log {
    category = "AuditEvent"
  }

  metric {
    category = "AllMetrics"
    enabled  = true
  }
}

resource "azurerm_log_analytics_workspace" "security_logs" {
  name                = "law-security-infra-poc"
  location            = data.azurerm_resource_group.security.location
  resource_group_name = data.azurerm_resource_group.security.name
  sku                 = "PerGB2018"
  retention_in_days   = 90

  tags = {
    Environment = var.environment
    Purpose     = "SecurityAuditLogs"
  }
}

# ── Outputs ───────────────────────────────────────────────────────────────────

output "key_vault_id" {
  value       = azurerm_key_vault.security_kv.id
  description = "Resource ID of the Key Vault"
}

output "key_vault_uri" {
  value       = azurerm_key_vault.security_kv.vault_uri
  description = "URI of the Key Vault"
}

output "log_analytics_workspace_id" {
  value       = azurerm_log_analytics_workspace.security_logs.id
  description = "Resource ID of the Log Analytics Workspace"
}
