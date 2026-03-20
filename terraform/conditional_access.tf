# Conditional Access Policies — Zero Trust Enforcement
# Requires Azure AD P1/P2 and appropriate permissions

terraform {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 2.47"
    }
  }
}

# ── Named Locations ───────────────────────────────────────────────────────────

resource "azuread_named_location" "trusted_uk_offices" {
  display_name = "Trusted UK Office Locations"

  ip {
    ip_ranges                         = ["203.0.113.0/24", "198.51.100.0/24"]
    trusted                           = true
    skip_unknown_countries_and_regions = false
  }
}

resource "azuread_named_location" "high_risk_countries" {
  display_name = "High Risk Countries"

  countries {
    countries_and_regions                 = ["KP", "IR", "RU", "BY"]
    include_unknown_countries_and_regions = false
  }
}

# ── Policy 1: Require MFA for All Users ──────────────────────────────────────

resource "azuread_conditional_access_policy" "require_mfa_all_users" {
  display_name = "CA001 - Require MFA for All Users"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]

    applications {
      included_applications = ["All"]
      excluded_applications = []
    }

    users {
      included_users  = ["All"]
      excluded_groups = [azuread_group.breakglass_accounts.object_id]
      excluded_roles  = ["d29b2b05-8046-44ba-8758-1e26182fcf32"] # Directory Synchronization Account
    }

    locations {
      included_locations = ["All"]
      excluded_locations = [azuread_named_location.trusted_uk_offices.id]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}

# ── Policy 2: Block High Risk Sign-ins ───────────────────────────────────────

resource "azuread_conditional_access_policy" "block_high_risk_countries" {
  display_name = "CA002 - Block Sign-ins from High Risk Countries"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users  = ["All"]
      excluded_groups = [azuread_group.breakglass_accounts.object_id]
    }

    locations {
      included_locations = [azuread_named_location.high_risk_countries.id]
      excluded_locations = []
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}

# ── Policy 3: Require Compliant Device for Corp Resources ────────────────────

resource "azuread_conditional_access_policy" "require_compliant_device" {
  display_name = "CA003 - Require Compliant Device for Corporate Apps"
  state        = "enabled"

  conditions {
    client_app_types = ["browser", "mobileAppsAndDesktopClients"]

    applications {
      included_applications = ["All"]
      excluded_applications = [
        "0000000a-0000-0000-c000-000000000000", # Microsoft Intune enrollment
      ]
    }

    users {
      included_groups = [azuread_group.infra_engineers.object_id, azuread_group.security_admins.object_id]
      excluded_groups = [azuread_group.breakglass_accounts.object_id]
    }

    platforms {
      included_platforms = ["windows", "iOS", "android"]
      excluded_platforms = []
    }
  }

  grant_controls {
    operator          = "AND"
    built_in_controls = ["mfa", "compliantDevice"]
  }
}

# ── Policy 4: Privileged Admins — MFA + Compliant Device ────────────────────

resource "azuread_conditional_access_policy" "privileged_admin_protection" {
  display_name = "CA004 - Privileged Admins Require MFA + Compliant Device"
  state        = "enabled"

  conditions {
    client_app_types = ["all"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_roles  = [
        "62e90394-69f5-4237-9190-012177145e10", # Global Administrator
        "194ae4cb-b126-40b2-bd5b-6091b380977d", # Security Administrator
        "f28a1f50-f6e7-4571-818b-6a12f2af6b6c", # SharePoint Administrator
        "29232cdf-9323-42fd-abe3-bce374f13dca", # Exchange Administrator
      ]
      excluded_groups = [azuread_group.breakglass_accounts.object_id]
    }

    locations {
      included_locations = ["All"]
    }
  }

  grant_controls {
    operator          = "AND"
    built_in_controls = ["mfa", "compliantDevice"]
  }

  session_controls {
    sign_in_frequency                            = 4
    sign_in_frequency_period                     = "hours"
    sign_in_frequency_authentication_type        = "primaryAndSecondaryAuthentication"
    sign_in_frequency_interval                   = "timeBased"
    persistent_browser_session_mode             = "never"
  }
}

# ── Policy 5: Block Legacy Authentication ────────────────────────────────────

resource "azuread_conditional_access_policy" "block_legacy_auth" {
  display_name = "CA005 - Block Legacy Authentication Protocols"
  state        = "enabled"

  conditions {
    client_app_types = ["exchangeActiveSync", "other"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users  = ["All"]
      excluded_groups = [azuread_group.breakglass_accounts.object_id]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}

# ── Policy 6: Session Control for Unmanaged Devices ─────────────────────────

resource "azuread_conditional_access_policy" "unmanaged_device_session" {
  display_name = "CA006 - Restrict Sessions on Unmanaged Devices"
  state        = "enabled"

  conditions {
    client_app_types = ["browser"]

    applications {
      included_applications = ["All"]
    }

    users {
      included_users = ["All"]
      excluded_groups = [azuread_group.breakglass_accounts.object_id]
    }

    devices {
      filter {
        mode = "include"
        rule = "device.isCompliant -ne True -and device.trustType -ne \"ServerAD\""
      }
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }

  session_controls {
    application_enforced_restrictions_enabled = true
    persistent_browser_session_mode           = "never"
  }
}

# ── Outputs ───────────────────────────────────────────────────────────────────

output "ca_mfa_policy_id" {
  value       = azuread_conditional_access_policy.require_mfa_all_users.id
  description = "ID of the MFA for all users policy"
}

output "ca_block_high_risk_id" {
  value       = azuread_conditional_access_policy.block_high_risk_countries.id
  description = "ID of the high-risk country block policy"
}

output "ca_compliant_device_id" {
  value       = azuread_conditional_access_policy.require_compliant_device.id
  description = "ID of the compliant device requirement policy"
}
