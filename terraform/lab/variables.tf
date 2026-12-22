variable "location" {
  description = "Azure region for the lab. Sweden Central: an EU region where the small B2ats_v2 VM size is open to this Free Trial subscription."
  type        = string
  default     = "swedencentral"
}

variable "prefix" {
  description = "Short name used in every resource name."
  type        = string
  default     = "asl"
}

variable "log_daily_cap_gb" {
  description = "Hard daily ingestion cap for Log Analytics, so logs can never eat the free credit."
  type        = number
  default     = 0.5
}

variable "vm_size" {
  description = "Smallest size this Free Trial can get in the region. B2ats_v2 failed twice with AllocationFailed (no capacity), so the Intel twin is used."
  type        = string
  default     = "Standard_B2ts_v2"
}

variable "admin_ip" {
  description = "Public IPv4 address of the admin's laptop, the only address the storage and Key Vault firewalls let in. Set it in local.auto.tfvars, which is never committed."
  type        = string

  validation {
    condition     = can(cidrnetmask("${var.admin_ip}/32"))
    error_message = "admin_ip must be a single IPv4 address, without a mask."
  }
}

variable "admin_ssh_public_key" {
  description = "Public half of the admin SSH key for the VM. Set it in local.auto.tfvars. The private half never leaves the laptop."
  type        = string
}
