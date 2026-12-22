# -----------------------------------------------------------------------------
# Workload (M2, version v0): storage, Key Vault, a small Linux VM and its identity.
# Lines marked "PLANTED #n" are deliberate mistakes; M3 fixes each one in its own commit.
# Everything here holds fake data only.
# -----------------------------------------------------------------------------

resource "azurerm_resource_group" "workload" {
  name     = "rg-${var.prefix}-workload"
  location = var.location
  tags     = local.tags
}

# ---------- Storage (fixed #1) ----------
resource "azurerm_storage_account" "data" {
  # checkov:skip=CKV_AZURE_59: the public endpoint stays, but the firewall denies everyone except the admin IP; a private endpoint would need a VPN
  # checkov:skip=CKV2_AZURE_33: same reason (no private endpoint)
  # checkov:skip=CKV2_AZURE_1: fake data only; Microsoft-managed encryption keys are enough
  # checkov:skip=CKV_AZURE_206: fake data only; local redundancy is enough
  # checkov:skip=CKV_AZURE_33: the queue service is not used
  name                     = "stasldata${local.sfx}"
  resource_group_name      = azurerm_resource_group.workload.name
  location                 = azurerm_resource_group.workload.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  allow_nested_items_to_be_public = false    # no container can ever be opened to anonymous readers
  shared_access_key_enabled       = false    # Entra ID sign-in only, so there is no key to leak
  min_tls_version                 = "TLS1_2" # old TLS versions refused
  https_traffic_only_enabled      = true
  public_network_access_enabled   = true # needed for the IP rule below

  network_rules {
    default_action = "Deny"
    ip_rules       = [var.admin_ip]
    bypass         = ["AzureServices"]
  }

  sas_policy {
    expiration_period = "00.01:00:00" # one hour
  }

  blob_properties {
    delete_retention_policy {
      days = 7
    }
    container_delete_retention_policy {
      days = 7
    }
  }

  tags = local.tags
}

resource "azurerm_storage_container" "reports" {
  # checkov:skip=CKV2_AZURE_21: reads are logged by the diagnostic setting "storage_blob" below; this check only knows an older method
  name                  = "reports"
  storage_account_id    = azurerm_storage_account.data.id
  container_access_type = "private"
}

# The admin (the Terraform runner) reads and writes data with Entra ID, not with account keys.
resource "azurerm_role_assignment" "admin_data" {
  scope                = azurerm_storage_account.data.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = data.azurerm_client_config.current.object_id
}

resource "azurerm_storage_blob" "fake_report" {
  depends_on           = [azurerm_role_assignment.admin_data] # role must exist before the upload
  name                 = "q4-customer-report.csv"
  storage_container_id = azurerm_storage_container.reports.id
  type                 = "Block"
  source_content       = "id,name,email\n1,Fake Person,fake.person@example.invalid\n2,Test User,test.user@example.invalid\n"
}

# ---------- Key Vault (fixed #2) ----------
resource "azurerm_key_vault" "main" {
  # checkov:skip=CKV_AZURE_189: the public endpoint stays, but the firewall denies everyone except the admin IP; a private endpoint would need a VPN
  # checkov:skip=CKV2_AZURE_32: same reason (no private endpoint)
  name                       = "kv-${var.prefix}-${local.sfx}"
  resource_group_name        = azurerm_resource_group.workload.name
  location                   = azurerm_resource_group.workload.location
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  soft_delete_retention_days = 7

  rbac_authorization_enabled    = true # permissions are Azure roles, visible and audited in one place
  purge_protection_enabled      = true # nobody can destroy the secrets for good before the 7 days are over
  public_network_access_enabled = true # needed for the IP rule below

  network_acls {
    default_action = "Deny"
    ip_rules       = ["${var.admin_ip}/32"]
    bypass         = "AzureServices"
  }

  tags = local.tags
}

# With Azure roles, even the subscription Owner needs a data role to touch secrets.
resource "azurerm_role_assignment" "admin_secrets" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = data.azurerm_client_config.current.object_id
}

resource "random_password" "fake_db" {
  length  = 24
  special = false
}

resource "azurerm_key_vault_secret" "fake_db" {
  depends_on      = [azurerm_role_assignment.admin_secrets]
  name            = "fake-db-password"
  value           = random_password.fake_db.result
  key_vault_id    = azurerm_key_vault.main.id
  content_type    = "text/plain"
  expiration_date = "2027-03-31T00:00:00Z" # secrets must be renewed
}

# ---------- Managed identity (fixed #4) ----------
resource "azurerm_user_assigned_identity" "vm" {
  name                = "id-${var.prefix}-vm"
  resource_group_name = azurerm_resource_group.workload.name
  location            = azurerm_resource_group.workload.location
  tags                = local.tags
}

# Least privilege: the VM may read the files of one container, and nothing else.
resource "azurerm_role_assignment" "vm_read_reports" {
  scope                = azurerm_storage_container.reports.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.vm.principal_id
}

# ---------- Network + VM (PLANTED #3) ----------
resource "azurerm_virtual_network" "main" {
  name                = "vnet-${var.prefix}"
  resource_group_name = azurerm_resource_group.workload.name
  location            = azurerm_resource_group.workload.location
  address_space       = ["10.40.0.0/16"]
  tags                = local.tags
}

resource "azurerm_subnet" "vm" {
  name                 = "snet-vm"
  resource_group_name  = azurerm_resource_group.workload.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.40.1.0/24"]
}

resource "azurerm_network_security_group" "vm" {
  name                = "nsg-${var.prefix}-vm"
  resource_group_name = azurerm_resource_group.workload.name
  location            = azurerm_resource_group.workload.location

  security_rule {
    name                       = "allow-ssh-any"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*" # PLANTED #3: SSH open to the whole internet
    destination_address_prefix = "*"
  }

  tags = local.tags
}

resource "azurerm_subnet_network_security_group_association" "vm" {
  subnet_id                 = azurerm_subnet.vm.id
  network_security_group_id = azurerm_network_security_group.vm.id
}

resource "azurerm_public_ip" "vm" {
  name                = "pip-${var.prefix}-vm" # PLANTED #3: VM directly on the internet
  resource_group_name = azurerm_resource_group.workload.name
  location            = azurerm_resource_group.workload.location
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_network_interface" "vm" {
  name                = "nic-${var.prefix}-vm"
  resource_group_name = azurerm_resource_group.workload.name
  location            = azurerm_resource_group.workload.location

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.vm.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.vm.id
  }

  tags = local.tags
}

resource "random_password" "vm_admin" {
  length           = 32
  special          = true
  override_special = "!#%*-_=+"
}

resource "azurerm_linux_virtual_machine" "app" {
  name                  = "vm-${var.prefix}-app"
  resource_group_name   = azurerm_resource_group.workload.name
  location              = azurerm_resource_group.workload.location
  size                  = var.vm_size
  network_interface_ids = [azurerm_network_interface.vm.id]

  admin_username                  = "labadmin"
  admin_password                  = random_password.vm_admin.result
  disable_password_authentication = false # PLANTED #3: password login allowed

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.vm.id]
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
    disk_size_gb         = 30
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  tags = local.tags
}

# ---------- Data and secret access logs (fixed #7) ----------
# Every read, write and delete of the files, and every use of the vault, is now recorded.
resource "azurerm_monitor_diagnostic_setting" "storage_blob" {
  name                       = "blob-access-to-law"
  target_resource_id         = "${azurerm_storage_account.data.id}/blobServices/default"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log { category = "StorageRead" }
  enabled_log { category = "StorageWrite" }
  enabled_log { category = "StorageDelete" }
}

resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  name                           = "vault-audit-to-law"
  target_resource_id             = azurerm_key_vault.main.id
  log_analytics_workspace_id     = azurerm_log_analytics_workspace.main.id
  log_analytics_destination_type = "Dedicated" # own table (AZKVAuditLogs), easier to query

  enabled_log { category = "AuditEvent" }
}

output "v0_summary" {
  value = {
    storage_account = azurerm_storage_account.data.name
    public_blob_url = "${azurerm_storage_account.data.primary_blob_endpoint}${azurerm_storage_container.reports.name}/${azurerm_storage_blob.fake_report.name}"
    key_vault       = azurerm_key_vault.main.name
    vm_name         = azurerm_linux_virtual_machine.app.name
    vm_public_ip    = azurerm_public_ip.vm.ip_address
    log_workspace   = azurerm_log_analytics_workspace.main.name
  }
}
