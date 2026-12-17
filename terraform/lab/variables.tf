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
