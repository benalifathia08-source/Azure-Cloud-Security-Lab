# Run the lab yourself

**You need**

- an Azure subscription where you are **Owner**, in a tenant where you are **Global Administrator**
- Terraform, the Azure CLI, Python 3.12, and an SSH key pair
- **an empty test subscription.** The tag `v0` is insecure on purpose.

Check prices first. The log workspace stops at 0.5 GB per day to limit the cost.

## 1. Prepare (about 5 minutes)

```powershell
az login
pip install -r requirements.txt
.\scripts\00-budget.ps1 -Email you@example.com   # budget alert first
.\scripts\01-register-providers.ps1              # the first time, this can take up to 20 minutes
```

## 2. Create the storage for the Terraform state

```powershell
terraform -chdir=terraform/bootstrap init
terraform -chdir=terraform/bootstrap apply
```

Then:

1. Put `storage_account_name` from the output into `terraform/lab/versions.tf`.
2. Copy `terraform/lab/local.auto.tfvars.example` to `terraform/lab/local.auto.tfvars`. Fill in your public IP and your SSH **public** key.
3. Wait about 5 minutes. Your new access to the storage needs time to become active.

## 3. Build the lab

```powershell
terraform -chdir=terraform/lab init
terraform -chdir=terraform/lab apply
```

This takes about 5 minutes.

## 4. Test it

**First, wait about one hour.** Azure starts a new log export slowly. In my rebuild, storage logs came after 1 minute, Key Vault logs after
37 minutes and the activity log after 51 minutes. Before that, live check 7 says "AT RISK" and the detection tests find no logs.

```powershell
python scripts/live_checks.py v1       # are the 7 mistakes fixed?
az vm deallocate -g rg-asl-workload -n vm-asl-app   # the tests start the VM when they need it
python tests/simulate.py harmless      # then: python tests/collect.py harmless
python tests/simulate.py attack        # then: python tests/collect.py attack
python tests/simulate.py bypass        # then: python tests/collect.py bypass
```

The collect scripts wait for the logs and the alerts, so each one takes 15 to 45 minutes.

## 5. Delete everything

```powershell
python tests/simulate.py cleanup
terraform -chdir=terraform/lab destroy
terraform -chdir=terraform/bootstrap destroy    # last, it holds the state of the lab
```

The deleted Key Vault stays recoverable for 7 days, then disappears by itself. That is purge protection doing its job.
