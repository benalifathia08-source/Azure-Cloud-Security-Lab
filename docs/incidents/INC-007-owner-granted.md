# Incident 7: Owner role granted on the whole subscription

> **This was a planned attack simulation in my own lab.** No real company, person or data was involved.
> The investigation below was done from the logs, as for a real alert.

| | |
|---|---|
| **Alert** | D01 Owner-level role granted on the whole subscription |
| **Severity** | High |
| **MITRE ATT&CK** | T1098.003 Account Manipulation: Additional Cloud Roles |
| **Detected** | 2026-12-22 11:42:29 UTC, about 10 minutes after the event |
| **Who did it** | Lab admin account (name and IP address removed from this report) |
| **Who received it** | `lab-analyst`, a normal user |
| **Verdict** | Benign positive: suspicious, but expected (planned test) |
| **Status** | Closed |

## Summary

The admin account gave full control of the subscription to a normal user. The role was removed less than two seconds later. The user
account made no change with it. The same admin did nine other risky actions in the same minute.

## Timeline (UTC, 2026-12-22)

| Time | Event | Source |
|---|---|---|
| 11:32:22.5 | Request: Owner on the subscription for `lab-analyst` | AzureActivity |
| 11:32:23.3 | Request: Key Vault Reader for the admin itself (incident 6) | AzureActivity |
| 11:32:24.0 | New password added to the app `app-asl-reporting` (incident 3) | AuditLogs |
| 11:32:25.1 | **Owner role active** | AzureActivity |
| 11:32:26.7 | **Owner role removed** | AzureActivity |
| 11:32:27.3 | User added to Application Administrator (incident 5), removed at 11:32:32 | AuditLogs |
| 11:32:35.2 | Command run on the VM through Azure (incident 11) | AzureActivity |
| 11:42:29 | Sentinel opens this incident | SecurityIncident |

## Investigation

**1. What was granted, and to whom?** The request held role ID `8e3af657-a8ff-443c-a75c-2fe8c4bcb635` (Owner) at subscription level. That is
the highest right in Azure: it can read, change and delete everything, and give access to others.

**2. Did the new Owner use it?** No Azure change was made by `lab-analyst` in the 24 hours checked:

```kql
AzureActivity
| where TimeGenerated > ago(1d)
| where Caller has "lab-analyst" or Claims has "<object ID of lab-analyst>"
| count        // 0
```

*Limit:* this log records changes, not reads. It can't prove that nothing was looked at.

**3. Is the admin account itself compromised?** All ten actions came from the admin's usual IP address. Three other callers were checked:

- 16 events in the admin's name came from two unknown addresses (`50.85.240.x`). They carry the **same session ID** as the admin's own work and
  happened exactly when Sentinel was switched on and off. This is an Azure service acting for the admin.
- 3 events came from "Managed Disks Resource Provider", a Microsoft service, while the VM was being rebuilt.

*Limit:* sign-in logs need a paid Entra licence, so the sign-in itself could not be checked. In a company this would be the next step.

**4. Were there other traces?** Yes. Ten alerts from one account within one minute look like an account takeover followed by several back doors.
Alone, each alert is easy to explain away. Together they are not. The test plan confirmed that all ten were ours.

## Response

| Step | Done here | In a real incident |
|---|---|---|
| Contain | Owner role removed (by the test script) | Remove the role, block both accounts, end their sessions |
| Remove back doors | Checked: 0 extra roles, app passwords, app permissions or firewall rules left | Same check, plus new users and apps |
| Recover | Not needed | Reset passwords, check MFA methods, change every secret that was readable |
| Close | Benign positive, with a comment | True positive, with escalation to the incident lead |

## What I would improve

1. **Speed.** Detection took about 10 minutes, mostly waiting for Azure to deliver the log. For this alert, automatic removal of the role would help.
2. **Correlation.** Ten separate incidents should become one. A rule for "3 or more high alerts from one account in 10 minutes" would do it.
3. **Context.** The alert shows the admin but only an ID for the person who received the role. It should show the name.
4. **Prevention.** Owner should be given for a limited time after approval (Privileged Identity Management, paid licence).
