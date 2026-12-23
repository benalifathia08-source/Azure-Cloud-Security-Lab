"""Waits for the logs and alerts of the last simulation and writes the verdict for each rule.

Usage: python tests/collect.py harmless|attack|bypass [max minutes, default 45] [rule IDs, default all]

harmless: PASS = the action reached the logs AND no alert came, at least 12 minutes after the last log arrived.
attack:   PASS = exactly one alert per attack, also 6 minutes after the last alert (a rule that alerts twice fails).
          Time to alert = from the start of the attack to the alert in the workspace.
bypass:   as attack. Two attacks on one rule need exactly two alerts.
"""
import collections
import datetime
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
from check_rules import kql  # noqa: E402

SETTLE = datetime.timedelta(minutes=6)  # one more rule run, to catch double alerts
QUIET = datetime.timedelta(minutes=12)  # two full 5-minute rule cycles plus a margin


def activity(op, target=""):
    where = f' and tostring(parse_json(Properties).entity) has "{target}"' if target else ""
    return f'AzureActivity | where OperationNameValue =~ "{op}"{where}'


ROLE = "Microsoft.Authorization/roleAssignments/write"
SEEN = {
    "D01": {"harmless": activity(ROLE, "rg-asl-test"), "attack": activity(ROLE)},
    "D02": {"harmless": activity("Microsoft.Insights/diagnosticSettings/write"), "attack": activity("Microsoft.Insights/diagnosticSettings/delete")},
    "D03": activity("Microsoft.Network/networkSecurityGroups/securityRules/write"),
    "D04": {"harmless": activity("Microsoft.Compute/virtualMachines/start/action"), "attack": activity("Microsoft.Compute/virtualMachines/runCommand/action")},
    "D05": activity("Microsoft.Storage/storageAccounts/write", "rg-asl-test"),
    "D06": 'AZKVAuditLogs | where OperationName == "SecretGet"',
    "D07": activity(ROLE, "Microsoft.KeyVault"),
    "D08": 'AuditLogs | where OperationName startswith "Update application"',
    "D09": 'AuditLogs | where OperationName has "Add" and OperationName has "member to role"',
    "D02-edit": activity("Microsoft.Insights/diagnosticSettings/write", "blob-access-to-law"),
    "D02-rule": activity("Microsoft.SecurityInsights/alertRules/delete"),
    "D10": 'AuditLogs | where OperationName =~ "Add app role assignment to service principal"',
}


def when(text):
    whole = text.replace("Z", "").split("+")[0].split(".")[0]  # whole seconds are precise enough
    return datetime.datetime.fromisoformat(whole).replace(tzinfo=datetime.timezone.utc)


def main(phase, minutes, only=()):
    folder = pathlib.Path("results/detections")
    actions = {a["rule"]: a for a in json.loads((folder / f"{phase}-actions.json").read_text(encoding="utf-8"))}
    everything, actions = actions, {k: v for k, v in actions.items() if not only or k in only}
    begin = min(a["started_utc"] for a in actions.values())
    expected = collections.Counter(k[:3] for k in actions)  # alerts that each rule should raise
    stop = time.time() + minutes * 60
    def look():
        """One look at the workspace: which logs arrived, and which alerts exist."""
        logs = {}
        for rule in actions:
            q = SEEN.get(rule, SEEN[rule[:3]])
            q = q if isinstance(q, str) else q["harmless" if phase == "harmless" else "attack"]
            row = kql(f"{q} | where TimeGenerated >= datetime({begin}) | summarize n = count(), arrived = max(ingestion_time())")[0]
            if row["n"]:
                logs[rule] = when(row["arrived"])
        alerts = {}
        # Alerts are counted from the alert table AND from the incidents. On 2026-12-22 one alert (D08) had an incident,
        # which is what an analyst sees, but its row never reached the alert table.
        for a in kql(f"""union
              (SecurityAlert | where TimeGenerated >= datetime({begin}) | project Name = AlertName, Id = tostring(SystemAlertId), Seen = ingestion_time(), Source = "alert"),
              (SecurityIncident | where CreatedTime >= datetime({begin}) | mv-expand A = AlertIds to typeof(string) | project Name = Title, Id = A, Seen = CreatedTime, Source = "incident")
            | where Name matches regex "^D[0-9]{{2}} "
            | summarize Seen = min(Seen), Source = make_set(Source), Name = take_any(Name) by Id | mv-expand Source to typeof(string)
            | summarize alerts = dcount(Id), last_seen = max(Seen), sources = make_set(Source) by rule = substring(Name, 0, 3)"""):
            alerts[a["rule"]] = a
        return logs, alerts

    problems = 0
    while True:
        try:
            logs, alerts = look()
            problems = 0
        except (RuntimeError, LookupError, OSError) as e:  # one bad answer from Azure must not end a 40-minute run
            problems += 1
            print("Azure gave no usable answer, trying again:", type(e).__name__, flush=True)
            if problems == 5:
                raise
            time.sleep(30)
            continue
        now = datetime.datetime.now(datetime.timezone.utc)
        print(now.strftime("%H:%M:%S"), f"logs {len(logs)}/{len(actions)}, alerts {sorted(alerts)}", flush=True)
        if phase != "harmless" and all(alerts.get(r, {}).get("alerts", 0) >= n for r, n in expected.items()) \
                and now - max(when(a["last_seen"]) for a in alerts.values()) > SETTLE:
            break
        if phase == "harmless" and len(logs) == len(actions) and now - max(logs.values()) > QUIET:
            break
        if time.time() > stop:
            print("time is up")
            break
        time.sleep(60)
    rows = []
    for rule, a in actions.items():
        got = alerts.get(rule[:3])
        quiet = rule in logs and now - logs[rule] > QUIET
        if not a["played"]:
            verdict = "NOT TESTED"
        elif phase != "harmless":
            verdict = "PASS" if got and got["alerts"] == expected[rule[:3]] else "FAIL"
        else:
            verdict = "FAIL" if got else ("PASS" if quiet else "INCONCLUSIVE (log not seen in time)")
        rows.append({"rule": rule, "action": a["action"], "log_seen": rule in logs, "alerts": got["alerts"] if got else 0, "alerts_expected": 0 if phase == "harmless" else expected[rule[:3]], "verdict": verdict})
        if phase != "harmless" and got:
            rows[-1]["incident_opened"] = "incident" in got["sources"]
            rows[-1]["in_alert_table"] = "alert" in got["sources"]
            rows[-1]["minutes_to_alert"] = round((when(got["last_seen"]) - when(a["started_utc"])).total_seconds() / 60, 1)
    if only:  # keep the verdicts of the rules that were not replayed
        old = json.loads((folder / f"{phase}-results.json").read_text(encoding="utf-8"))["rules"]
        rows = sorted([r for r in old if r["rule"] not in only] + rows, key=lambda r: r["rule"])
    out = {"phase": phase, "started_utc": min(a["started_utc"] for a in everything.values()), "passed": sum(r["verdict"] == "PASS" for r in rows), "total": len(rows), "rules": rows}
    (folder / f"{phase}-results.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    for r in rows:
        print(r["rule"], r["verdict"], f"alerts={r['alerts']}", f"{r.get('minutes_to_alert', '')}", "-", r["action"])
    print(f"{out['passed']}/{out['total']} passed")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 45, sys.argv[3:])
