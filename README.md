# Azure Cloud Security Lab

[![checks](https://github.com/benalifathia08-source/Azure-Cloud-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/benalifathia08-source/Azure-Cloud-Security-Lab/actions/workflows/ci.yml)

I built a small Azure environment with **7 security mistakes on purpose**, measured them, fixed them in code, and then built the
**Microsoft Sentinel** detections that would catch someone attacking it. Every detection was tested with a real attack on my own lab.

Everything is code: Terraform for Azure, KQL for the detections, Python for the tests. All data is fake.

![Sentinel dashboard: 35 incidents, 1 false alarm, median of 12.4 minutes to alert](docs/screenshots/06-dashboard.png)

## Results

| | Before | After |
|---|---|---|
| Planted mistakes safe in the live lab | 0 of 7 | **7 of 7** |
| Checkov failed checks (Terraform scan) | 25 | **0** (17 skipped, each with a written reason) |
| Microsoft Defender secure score | 24% | **36%** (measured the same day; free plan only) |

| Detection tests | |
|---|---|
| Attacks caught | **10 of 10**, one alert each |
| Harder attacks, aimed at gaps in my first rules | **6 of 6**, after I improved the rules |
| Time from attack to incident | **8 to 17 minutes** |
| False alarms | None in 10 harmless tests. **One found later**, then fixed and retested ([the story](#what-went-wrong-and-what-i-learned)) |

## How it works

```mermaid
flowchart TB
    A[Attack script<br/>16 attacks, 10 harmless actions] --> B[Azure lab<br/>storage, Key Vault, VM, Entra ID]
    B -->|change, identity and access logs| C[Log Analytics]
    C --> D[Microsoft Sentinel<br/>10 KQL rules]
    D --> E[Incident]
    E --> F[Playbook writes<br/>a 4-step checklist]
    F --> G[Analyst investigates]
```

## 1. The mistakes and the fixes

Each fix is one commit, so the change is easy to read. Compare the tags `v0` (broken) and `v1` (fixed).

| # | Mistake (v0) | Fix (v1) |
|---|---|---|
| 1 | Storage files open to anyone, account keys on, old TLS | Private, Entra ID only, TLS 1.2, firewall |
| 2 | Key Vault on a public network, no purge protection | Azure roles, purge protection, firewall, expiry dates |
| 3 | VM with a public IP, SSH open to the internet, password login | No public IP, no open port, SSH keys only |
| 4 | The VM's identity owns the whole subscription | Can read one storage container |
| 5 | App secret valid for 2 years | No secret: federated credential |
| 6 | An everyday user is Owner all the time | Reader |
| 7 | No logs of file or secret access | Every access is logged |

No single scanner found all seven. Defender missed the open SSH port and the identity problems, so I wrote
[live checks](scripts/live_checks.py) that ask Azure itself, not the code.

## 2. The detections

One file per rule in [`detections/`](detections), with the query, the MITRE ATT&CK technique and the first response steps.

| Rule | Detects | ATT&CK | Alert after |
|---|---|---|---|
| [D01](detections/D01-owner-granted-at-subscription.yaml) | Owner-level role granted on the subscription or a resource group | T1098.003 | 15.7 min |
| [D02](detections/D02-logging-turned-off.yaml) | Security logging turned off or reduced | T1562.008 | 10.8 min |
| [D03](detections/D03-admin-port-open-to-internet.yaml) | SSH or RDP opened to the internet | T1562.007 | 10.7 min |
| [D04](detections/D04-vm-run-command.yaml) | Command run on a VM through Azure | T1651 | 17.3 min |
| [D05](detections/D05-storage-protection-weakened.yaml) | Storage account protection weakened | T1530 | 10.7 min |
| [D06](detections/D06-key-vault-secret-burst.yaml) | Many Key Vault secrets read in a short time | T1555.006 | 10.8 min |
| [D07](detections/D07-self-granted-key-vault-access.yaml) | Identity gave itself access to a Key Vault | T1098.003 | 15.7 min |
| [D08](detections/D08-app-credential-added.yaml) | New credential added to an app | T1098.001 | 8.2 min |
| [D09](detections/D09-privileged-entra-role-added.yaml) | User added to a privileged Entra role | T1098.003 | 12.4 min |
| [D10](detections/D10-risky-app-permission-granted.yaml) | High-risk permission granted to an app | T1528 | 12.4 min |

Rules look at when a log **arrived**, not when the event happened. Azure delivered logs 5 to 9 minutes late, so a rule that only reads
the last 5 minutes of events would miss them.

**Attacking my own rules.** After the first 10 of 10, I looked for ways around the rules and found several: for example, D02 saw a log export being
*deleted*, but not one being *edited* to record less. I improved six rules, wrote six attacks that use those gaps, and ran every test again
([results](results/detections)).

## 3. The response

- **[Playbook](terraform/lab/playbook.tf):** writes a checklist into each new incident. It has no password, may only touch incidents in this
  workspace, and takes no action by itself: blocking someone stays a human decision.
- **Two incident reports**, from timeline to verdict:
  - [Owner role given to a normal user](docs/incidents/INC-007-owner-granted.md), the most serious alert
  - [Storage logs changed to hide deletions](docs/incidents/INC-033-log-export-reduced.md): was something deleted while the log was blind?

## What went wrong, and what I learned

- **Terraform said "success", but SSH was still open.** Removing a firewall rule from the code did not remove it in Azure. Only my live check
  caught it. *Check the real system, not the tool's message.*
- **One event raised two alerts.** The rule windows overlapped. All 10 rules now have a clear start and end.
- **A false alarm.** D08 (new app credential) also fired when Azure created a managed identity, because Azure gives each one a certificate.
  I excluded exactly that case, then replayed it together with the real attack: only the attack raised an alert.
- **My internet dropped in the middle of an attack test.** A test user kept Owner rights for about 15 minutes. The logs show no use of it.
  The tests now retry every undo step and look for leftovers at the end of each run.

## Limits

- Each rule was tested with one or a few attacks in a small, quiet lab. A real company would see more false alarms.
- The attacks came from my own admin account, by script. No outside attacker was simulated.
- No sign-in detections: Entra ID sign-in logs need a paid licence.
- The secure score is still low at 36%. Most missing points are for VM updates, VM disk encryption at host and private endpoints.
  Both VM settings are now on in the code; the score had not been recalculated yet when I measured it.
- The rules still have known blind spots:
  - D01 does not see roles given on a management group or on a single resource.
  - D02 does not see a Sentinel rule being switched off (deleting one is seen). Azure logs that a rule was changed, but not what changed.
  - D03 can be avoided by opening many smaller address ranges.
  - D06 misses slow reading: fewer than 10 secrets in 15 minutes.
  - D07 misses access that comes through a group.
- No logs from inside the VM are collected.
- The setup steps below were rehearsed from a fresh copy up to `terraform plan` (55 resources), but not yet built on an empty subscription.

## Run it yourself

You need an Azure subscription where you are **Owner** and **Global Administrator**, Terraform, the Azure CLI and Python 3.12
(`pip install -r requirements.txt`). **Use an empty test subscription: v0 is insecure on purpose.**
Check prices first; the log workspace stops at 0.5 GB per day to limit the cost.

```powershell
az login
.\scripts\00-budget.ps1 -Email you@example.com   # budget alert first
.\scripts\01-register-providers.ps1
terraform -chdir=terraform/bootstrap init
terraform -chdir=terraform/bootstrap apply
# 1. put the storage name from the output into terraform/lab/versions.tf
# 2. copy terraform/lab/local.auto.tfvars.example to local.auto.tfvars, and fill in your IP and SSH public key
# 3. wait about 5 minutes: your new access to the state storage needs time to become active
terraform -chdir=terraform/lab init
terraform -chdir=terraform/lab apply

python scripts/live_checks.py v1       # are the 7 mistakes fixed?
python tests/simulate.py harmless      # then: python tests/collect.py harmless
python tests/simulate.py attack        # then: python tests/collect.py attack
python tests/simulate.py cleanup
terraform -chdir=terraform/lab destroy
terraform -chdir=terraform/bootstrap destroy    # last, it holds the state of the lab
```

## Folders

| Folder | Content |
|---|---|
| [`terraform/`](terraform) | The lab, Sentinel, playbook and dashboard as code |
| [`detections/`](detections) | The 10 rules |
| [`dashboard/`](dashboard) | Dashboard queries |
| [`tests/`](tests) | Attack and harmless actions, and the scripts that score the rules |
| [`scripts/`](scripts) | Live checks, scan reports, budget alert |
| [`results/`](results) | Raw results before (`v0`), after (`v1`) and from the detection tests |
| [`docs/`](docs) | Incident reports and screenshots |

GitHub Actions checks every change with `terraform validate`, TFLint and Checkov. It has no access to Azure.

## License

[MIT](LICENSE)
