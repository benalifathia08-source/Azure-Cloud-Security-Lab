# Incident 33: storage logs changed to hide deletions

> **This was a planned attack simulation in my own lab.** No real company, person or data was involved.
> The investigation below was done from the logs, as for a real alert.

| | |
|---|---|
| **Alert** | D02 Security logging turned off or reduced |
| **Severity** | High |
| **MITRE ATT&CK** | T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log |
| **Detected** | 2026-12-22 15:45:50 UTC, about 14 minutes after the event |
| **Who did it** | Lab admin account (name and IP address removed from this report) |
| **What was changed** | `blob-access-to-law`, the log export of the storage account with the customer report |
| **Verdict** | Benign positive: suspicious, but expected (planned test) |
| **Status** | Closed |

## Summary

The admin account edited the storage log export so that **deleted files were no longer recorded**. Reads and writes were still logged, so the
export looked healthy. The setting was put back about three seconds later. I found no sign that a file was deleted in between.

## Timeline (UTC, 2026-12-22)

| Time | Event | Source |
|---|---|---|
| 15:31:36.2 | Request: Owner on a test resource group for a normal user (incident 29) | AzureActivity |
| 15:31:36.8 | Request: a Sentinel rule is deleted (incident 34) | AzureActivity |
| 15:31:37.0 | Request: storage log export without `StorageDelete` | AzureActivity |
| 15:31:38.8 | **Reduced logging active** | AzureActivity |
| 15:31:39.2 | Request: export with all three log types again | AzureActivity |
| 15:31:42.0 | **Full logging active again** | AzureActivity |
| 15:38:13 | The log of the change reaches the workspace, 6 to 7 minutes late | AzureActivity |
| 15:45:50 | Sentinel opens this incident | SecurityIncident |
| 15:46:00 | The playbook writes the checklist into it | SecurityIncident |

## Investigation

**1. What exactly was changed?** The alert says `no longer logged: StorageDelete`. The request confirms it: the new setting contained only
`StorageRead` and `StorageWrite`.

```kql
AzureActivity
| where OperationNameValue =~ "Microsoft.Insights/diagnosticSettings/write" and ActivityStatusValue == "Start"
| extend P = parse_json(Properties)
| project TimeGenerated, Caller, Setting = split(tostring(P.entity), "/")[-1], NewValue = tostring(P.requestbody)
```

**2. Was something deleted while the log was blind?** The storage log can't answer this, because it is the log that was changed.
I used two sources that do not depend on it, then the log itself:

| Source | Result |
|---|---|
| Storage metrics (Azure counts every operation itself), 14:30 to 17:00 | Only read operations. **No delete** |
| Soft delete (deleted files are kept for 7 days) | No deleted file. The one report is there, unchanged since 17 December |
| Storage log, outside the gap | No delete recorded at any time |

*Limit:* someone with enough rights could switch soft delete off first. The metrics would still show the delete operation.

**3. Is logging complete again?** Yes. The live setting has all three log types on, and new read records arrived after the change (last one at
15:58:42). No file has been deleted since, so the delete log itself has no new record to show.

**4. What else did this account do?** Between 15:29 and 15:40, every change request in the subscription came from this account and its usual IP address.
In the seconds around the edit it also gave out two roles, opened SSH to half of the internet, allowed an old TLS version and deleted a Sentinel rule.
Each of these has its own incident (29 to 32 and 34). The test plan confirmed that all of them were ours.

*Limit:* sign-in logs need a paid Entra licence, so the sign-in itself could not be checked.

## Response

| Step | Done here | In a real incident |
|---|---|---|
| See again | Full logging restored (by the test script), then checked | Restore it **first**: until then, every other answer is incomplete |
| Contain | Not needed | Block the account, end its sessions |
| Find the reason | Checked for deletions in the gap: none | Same check. People hide logs to cover something, so look for that something |
| Recover | Not needed | Restore deleted files from soft delete |
| Close | Benign positive, with a comment | True positive, with escalation to the incident lead |

## Why this alert exists

My first version of D02 only looked for a log export being **deleted**. This attack would have passed without an alert. I found the gap while
reviewing my own rules, extended the rule and then replayed the attack to prove that it works.

## What I would improve

1. **Speed.** 14 minutes is a long time to be blind. Automation could put the export back as soon as the change is logged.
2. **Prevention.** Few people need to change log settings. An Azure Policy could restore missing exports, and a custom role could take this right away
   from everyday admins.
3. **Baseline.** The rule compares with a fixed list of three exports. A new export has to be added to that list by hand.
4. **Checklist.** The D02 checklist did not say how to look into the gap. It now names storage metrics and soft-deleted files.
