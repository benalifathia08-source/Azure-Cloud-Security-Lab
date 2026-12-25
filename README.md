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
| Microsoft Defender secure score (free plan) | [24%](docs/screenshots/01-defender-score-before.jpg) | [**60%**](docs/screenshots/07-defender-score-after.jpg) |

| Detection tests | |
|---|---|
| Attacks caught | **10 of 10**, one alert each |
| Harder attacks, aimed at gaps in my first rules | **6 of 6**, after I improved the rules |
| Time from attack to alert | **8 to 17 minutes** over two full test rounds; the table below shows the latest |
| False alarms | None in 10 harmless tests. **One found later**, then fixed and retested |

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

Each fix is one commit. Compare the tags `v0` (broken) and `v1` (fixed).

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

One file per rule, with the query, the ATT&CK technique and the first response steps.

| Rule | Detects | ATT&CK | Alert after |
|---|---|---|---|
| [D01](detections/D01-owner-granted-at-subscription.yaml) | Owner-level role granted on the subscription or a resource group | T1098.003 | 11.7 min |
| [D02](detections/D02-logging-turned-off.yaml) | Security logging turned off or reduced | T1685.002 | 11.8 min |
| [D03](detections/D03-admin-port-open-to-internet.yaml) | SSH or RDP opened to the internet | T1686.001 | 11.7 min |
| [D04](detections/D04-vm-run-command.yaml) | Command run on a VM through Azure | T1651 | 13.2 min |
| [D05](detections/D05-storage-protection-weakened.yaml) | Storage account protection weakened | T1530 | 11.7 min |
| [D06](detections/D06-key-vault-secret-burst.yaml) | Many Key Vault secrets read in a short time | T1555.006 | 8.1 min |
| [D07](detections/D07-self-granted-key-vault-access.yaml) | Identity gave itself access to a Key Vault | T1098.003 | 11.6 min |
| [D08](detections/D08-app-credential-added.yaml) | New credential added to an app | T1098.001 | 13.0 min |
| [D09](detections/D09-privileged-entra-role-added.yaml) | User added to a privileged Entra role | T1098.003 | 8.1 min |
| [D10](detections/D10-risky-app-permission-granted.yaml) | High-risk permission granted to an app | T1528 | 10.9 min |

- **ATT&CK IDs:** MITRE replaced T1562.008 and T1562.007 with the two new IDs in this table. The rules in Sentinel still send the older T1562, as tested.
- **Late logs:** Azure delivered logs 5 to 9 minutes late, so the rules look at when a log **arrived**, not when the event happened.
- **Attacking my own rules:** after the first 10 of 10, I looked for ways around them. For example, D02 saw a log export being *deleted*,
  but not *edited* to record less. I improved six rules and ran every test again ([results](results/detections)).

## 3. The response

| The 10 rules in Sentinel | The playbook, run by each new incident |
|---|---|
| <img src="docs/screenshots/02-sentinel-10-rules-enabled.jpg" width="380" alt="Sentinel page with the 10 rules enabled"> | <img src="docs/screenshots/05-playbook-runs.jpg" width="380" alt="Logic App run history, all runs succeeded in about 2 seconds"> |

- **[Playbook](terraform/lab/playbook.tf):** writes a checklist into each new incident. It has no password, may only touch incidents in this
  workspace, and never blocks anyone: that stays a human decision.
- **Two incident reports**, from timeline to verdict:
  [Owner role given to a normal user](docs/incidents/INC-007-owner-granted.md) and
  [Storage logs changed to hide deletions](docs/incidents/INC-033-log-export-reduced.md).

## What went wrong, and what I learned

- **Terraform said "success", but SSH was still open.** Removing a firewall rule from the code did not remove it in Azure. Only my live
  check caught it. *Check the real system, not the tool's message.*
- **Rebuilding the lab found a bug that all my tests had missed.** Azure logs a change as several records, and they can arrive minutes apart, in
  any order. One attack then raised two alerts. Worse: with another order, five rules would have raised **none**. They now wait until both
  records are there. [47 made-up log cases](tests/test_late_logs.py) check this; the old rules failed 10 of them.
- **A false alarm.** D08 also fired when Azure created a managed identity, because Azure gives each one a certificate. I excluded exactly
  that case, then replayed it together with the real attack: only the attack raised an alert.
- **My internet dropped in the middle of an attack test.** A test user kept Owner rights for about 15 minutes. The logs show no use of it.
  The tests now retry every undo step and look for leftovers at the end of each run.

## Limits

- A small, quiet lab: a real company would see more false alarms. The attacks came from my own admin account, by script.
- No sign-in detections (Entra ID sign-in logs need a paid licence) and no logs from inside the VM.
- Rules only see logs that arrive. After the rebuild, the new Entra ID log export lost most records in its first hour, and some later ones.
  In that time, D08, D09 and D10 can miss an attack.
- Most points still missing from the secure score need private endpoints, or an agent on the VM to confirm its disk encryption.
- Known blind spots:
  - D01: roles given on a management group or on a single resource.
  - D02: a Sentinel rule being switched off (deleting one is seen).
  - D03: many smaller address ranges instead of a big one.
  - D06: slow reading, fewer than 10 secrets in 15 minutes.
  - D07: access that comes through a group.

## Run it yourself

Follow [docs/setup.md](docs/setup.md). I tested these steps: I deleted my whole lab and rebuilt it from a fresh copy of this repository.
All 50 resources were created on the first try, in about 5 minutes.

GitHub Actions checks every change with `terraform validate`, TFLint and Checkov. It has no access to Azure.

[MIT license](LICENSE)

---
**Author:** Fathia Ben Ali · [LinkedIn](https://www.linkedin.com/in/fathia-ben-ali) · [All projects](https://github.com/benalifathia08-source)
