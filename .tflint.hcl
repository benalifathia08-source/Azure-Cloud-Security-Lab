# TFLint: catches mistakes `terraform validate` misses (invalid VM sizes,
# unused variables, deprecated syntax, missing version pins).
plugin "terraform" {
  enabled = true
  preset  = "recommended"
}

plugin "azurerm" {
  enabled = true
  version = "0.31.1"
  source  = "github.com/terraform-linters/tflint-ruleset-azurerm"
}

# Asks for prevent_destroy on everything that holds data. Right for production, wrong here:
# the data is fake and the whole lab must be deleted at the end.
rule "azurerm_resources_missing_prevent_destroy" {
  enabled = false
}
