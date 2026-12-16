variable "sentinel_alert_rule_nrts" {
  description = <<EOT
Map of sentinel_alert_rule_nrts, attributes below
Required:
    - display_name
    - log_analytics_workspace_id
    - name
    - query
    - severity
    - event_grouping (block):
        - aggregation_method (required)
Optional:
    - alert_rule_template_guid
    - alert_rule_template_version
    - custom_details
    - description
    - enabled
    - suppression_duration
    - suppression_enabled
    - tactics
    - techniques
    - alert_details_override (block):
        - description_format (optional)
        - display_name_format (optional)
        - dynamic_property (optional, block):
            - name (required)
            - value (required)
        - severity_column_name (optional)
        - tactics_column_name (optional)
    - entity_mapping (block):
        - entity_type (required)
        - field_mapping (required, block):
            - column_name (required)
            - identifier (required)
    - incident (block):
        - create_incident_enabled (required)
        - grouping (required, block):
            - by_alert_details (optional)
            - by_custom_details (optional)
            - by_entities (optional)
            - enabled (optional)
            - entity_matching_method (optional)
            - lookback_duration (optional)
            - reopen_closed_incidents (optional)
    - sentinel_entity_mapping (block):
        - column_name (required)
    - timeouts (block):
        - create (optional)
        - delete (optional)
        - read (optional)
        - update (optional)
EOT

  type = map(object({
    display_name                = string
    log_analytics_workspace_id  = string
    name                        = string
    query                       = string
    severity                    = string
    alert_rule_template_guid    = optional(string)
    alert_rule_template_version = optional(string)
    custom_details              = optional(map(string))
    description                 = optional(string)
    enabled                     = optional(bool)
    suppression_duration        = optional(string)
    suppression_enabled         = optional(bool)
    tactics                     = optional(set(string))
    techniques                  = optional(set(string))
    event_grouping = object({
      aggregation_method = string
    })
    alert_details_override = optional(list(object({
      description_format  = optional(string)
      display_name_format = optional(string)
      dynamic_property = optional(list(object({
        name  = string
        value = string
      })))
      severity_column_name = optional(string)
      tactics_column_name  = optional(string)
    })))
    entity_mapping = optional(list(object({
      entity_type = string
      field_mapping = list(object({
        column_name = string
        identifier  = string
      }))
    })))
    incident = optional(object({
      create_incident_enabled = bool
      grouping = object({
        by_alert_details        = optional(list(string))
        by_custom_details       = optional(list(string))
        by_entities             = optional(list(string))
        enabled                 = optional(bool)
        entity_matching_method  = optional(string)
        lookback_duration       = optional(string)
        reopen_closed_incidents = optional(bool)
      })
    }))
    sentinel_entity_mapping = optional(list(object({
      column_name = string
    })))
    timeouts = optional(object({
      create = optional(string)
      delete = optional(string)
      read   = optional(string)
      update = optional(string)
    }))
  }))
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.entity_mapping == null || (length(v.entity_mapping) <= 5)
      )
    ])
    error_message = "Each entity_mapping list must contain at most 5 items"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.entity_mapping == null || alltrue([for item in v.entity_mapping : (length(item.field_mapping) >= 1 && length(item.field_mapping) <= 3)])
      )
    ])
    error_message = "Each field_mapping list must contain between 1 and 3 items"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.sentinel_entity_mapping == null || (length(v.sentinel_entity_mapping) <= 5)
      )
    ])
    error_message = "Each sentinel_entity_mapping list must contain at most 5 items"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        length(v.name) > 0
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        can(regex("^(/[^/]+/[^/]+)+$", v.log_analytics_workspace_id))
      )
    ])
    error_message = "must be a valid Azure resource ID"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        length(v.display_name) > 0
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.alert_rule_template_guid == null || (can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", v.alert_rule_template_guid)))
      )
    ])
    error_message = "must be a valid UUID"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.description == null || (length(v.description) > 0)
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        contains(["AlertPerResult", "SingleAlert"], v.event_grouping.aggregation_method)
      )
    ])
    error_message = "must be one of: \"AlertPerResult\", \"SingleAlert\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.tactics == null || (alltrue([for x in v.tactics : contains(["Collection", "CommandAndControl", "CredentialAccess", "DefenseEvasion", "Discovery", "Execution", "Exfiltration", "Impact", "ImpairProcessControl", "InhibitResponseFunction", "InitialAccess", "LateralMovement", "Persistence", "PreAttack", "PrivilegeEscalation", "Reconnaissance", "ResourceDevelopment"], x)]))
      )
    ])
    error_message = "must be one of: \"Collection\", \"CommandAndControl\", \"CredentialAccess\", \"DefenseEvasion\", \"Discovery\", \"Execution\", \"Exfiltration\", \"Impact\", \"ImpairProcessControl\", \"InhibitResponseFunction\", \"InitialAccess\", \"LateralMovement\", \"Persistence\", \"PreAttack\", \"PrivilegeEscalation\", \"Reconnaissance\", \"ResourceDevelopment\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.techniques == null || (alltrue([for x in v.techniques : length(x) > 0]))
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.incident == null || (v.incident.grouping.entity_matching_method == null || (contains(["AllEntities", "AnyAlert", "Selected"], v.incident.grouping.entity_matching_method)))
      )
    ])
    error_message = "must be one of: \"AllEntities\", \"AnyAlert\", \"Selected\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.incident == null || (v.incident.grouping.by_entities == null || (alltrue([for x in v.incident.grouping.by_entities : contains(["Account", "AzureResource", "CloudApplication", "DNS", "File", "FileHash", "Host", "IP", "MailCluster", "MailMessage", "Mailbox", "Malware", "Process", "RegistryKey", "RegistryValue", "SecurityGroup", "SubmissionMail", "URL"], x)])))
      )
    ])
    error_message = "must be one of: \"Account\", \"AzureResource\", \"CloudApplication\", \"DNS\", \"File\", \"FileHash\", \"Host\", \"IP\", \"MailCluster\", \"MailMessage\", \"Mailbox\", \"Malware\", \"Process\", \"RegistryKey\", \"RegistryValue\", \"SecurityGroup\", \"SubmissionMail\", \"URL\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.incident == null || (v.incident.grouping.by_alert_details == null || (alltrue([for x in v.incident.grouping.by_alert_details : contains(["DisplayName", "Severity"], x)])))
      )
    ])
    error_message = "must be one of: \"DisplayName\", \"Severity\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.incident == null || (v.incident.grouping.by_custom_details == null || (alltrue([for x in v.incident.grouping.by_custom_details : length(x) > 0])))
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        contains(["High", "Informational", "Low", "Medium"], v.severity)
      )
    ])
    error_message = "must be one of: \"High\", \"Informational\", \"Low\", \"Medium\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        length(v.query) > 0
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.alert_details_override == null || alltrue([for item in v.alert_details_override : (item.description_format == null || (length(item.description_format) > 0))])
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.alert_details_override == null || alltrue([for item in v.alert_details_override : (item.display_name_format == null || (length(item.display_name_format) > 0))])
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.alert_details_override == null || alltrue([for item in v.alert_details_override : (item.severity_column_name == null || (length(item.severity_column_name) > 0))])
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.alert_details_override == null || alltrue([for item in v.alert_details_override : (item.tactics_column_name == null || (length(item.tactics_column_name) > 0))])
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.alert_details_override == null || alltrue([for item in v.alert_details_override : (item.dynamic_property == null || alltrue([for item in item.dynamic_property : (contains(["AlertLink", "ConfidenceLevel", "ConfidenceScore", "ExtendedLinks", "ProductComponentName", "ProductName", "ProviderName", "RemediationSteps", "SubTechniques", "Techniques"], item.name))]))])
      )
    ])
    error_message = "must be one of: \"AlertLink\", \"ConfidenceLevel\", \"ConfidenceScore\", \"ExtendedLinks\", \"ProductComponentName\", \"ProductName\", \"ProviderName\", \"RemediationSteps\", \"SubTechniques\", \"Techniques\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.alert_details_override == null || alltrue([for item in v.alert_details_override : (item.dynamic_property == null || alltrue([for item in item.dynamic_property : (length(item.value) > 0)]))])
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.custom_details == null || (alltrue([for x in v.custom_details : length(x) > 0]))
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.entity_mapping == null || alltrue([for item in v.entity_mapping : (contains(["Account", "AzureResource", "CloudApplication", "DNS", "File", "FileHash", "Host", "IP", "MailCluster", "MailMessage", "Mailbox", "Malware", "Process", "RegistryKey", "RegistryValue", "SecurityGroup", "SubmissionMail", "URL"], item.entity_type))])
      )
    ])
    error_message = "must be one of: \"Account\", \"AzureResource\", \"CloudApplication\", \"DNS\", \"File\", \"FileHash\", \"Host\", \"IP\", \"MailCluster\", \"MailMessage\", \"Mailbox\", \"Malware\", \"Process\", \"RegistryKey\", \"RegistryValue\", \"SecurityGroup\", \"SubmissionMail\", \"URL\""
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.entity_mapping == null || alltrue([for item in v.entity_mapping : (alltrue([for item in item.field_mapping : (length(item.identifier) > 0)]))])
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.entity_mapping == null || alltrue([for item in v.entity_mapping : (alltrue([for item in item.field_mapping : (length(item.column_name) > 0)]))])
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.sentinel_alert_rule_nrts : (
        v.sentinel_entity_mapping == null || alltrue([for item in v.sentinel_entity_mapping : (length(item.column_name) > 0)])
      )
    ])
    error_message = "must not be empty"
  }
  # Note: 3 additional provider-side validators are enforced at apply time but not mirrored as validation{} blocks here (bespoke or non-mechanically-translatable).
}

