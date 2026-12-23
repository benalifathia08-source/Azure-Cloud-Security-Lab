"""Feeds the rules made-up logs that arrive late or in the wrong order, because real ones cannot be ordered. Changes nothing in Azure.

Usage: python tests/test_late_logs.py [folder with the rules, default detections]
"""
import json
import pathlib
import sys
from concurrent.futures import ThreadPoolExecutor

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
from check_rules import kql  # noqa: E402

RULES = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "detections")
SUB = "/subscriptions/11111111-1111-1111-1111-111111111111"
ME = "22222222-2222-2222-2222-222222222222"
OWNER, VAULT_READER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "21090545-7ca7-4776-b22c-e363652d74d2"


def query(rule):
    text = yaml.safe_load(next(RULES.glob(f"{rule}*.yaml")).read_text(encoding="utf-8"))["query"]
    return text.replace("ingestion_time()", "Ing")


def role(role_id, who=ME):
    return {"properties": {"roleDefinitionId": f"/x/roleDefinitions/{role_id}", "principalId": who}}


def port(source):
    return {"properties": {"access": "Allow", "direction": "Inbound", "sourceAddressPrefix": source, "destinationPortRange": "22"}}


def export(*kept):
    return {"properties": {"workspaceId": "/x/workspaces/law-asl-1", "logs": [{"category": c, "enabled": True} for c in kept]}}


# rule: operation, resource, request of an attack, harmless request
CHANGES = {
    "D01": ("Microsoft.Authorization/roleAssignments/write", f"{SUB}/providers/Microsoft.Authorization/roleAssignments/1", role(OWNER), role("acdd72a7-3385-48ef-bd42-f606fba81ae7")),
    "D02": ("Microsoft.Insights/diagnosticSettings/write", f"{SUB}/x/blob-access-to-law", export("StorageRead"), export("StorageRead", "StorageWrite", "StorageDelete")),
    "D03": ("Microsoft.Network/networkSecurityGroups/securityRules/write", f"{SUB}/x/rule", port("*"), port("10.0.0.0/8")),
    "D05": ("Microsoft.Storage/storageAccounts/write", f"{SUB}/x/storage", {"properties": {"allowSharedKeyAccess": True}}, {"properties": {"allowSharedKeyAccess": False}}),
    "D07": ("Microsoft.Authorization/roleAssignments/write", f"{SUB}/providers/Microsoft.KeyVault/vaults/v/providers/Microsoft.Authorization/roleAssignments/1", role(VAULT_READER), role(VAULT_READER, "33333333-3333-3333-3333-333333333333")),
}
BAD, GOOD = 2, 3
# name: records as (status, seconds after the request, minutes since the record arrived, which request), alerts wanted
ORDERS = {
    "both just arrived": ([("Start", 0, 2, BAD), ("Success", 2, 2, BAD)], 1),
    "result first, request not here yet": ([("Success", 2, 2, BAD)], 0),
    "result first, request arrives in a later run": ([("Success", 2, 9, BAD), ("Start", 0, 2, BAD)], 1),
    "the run after that": ([("Success", 2, 14, BAD), ("Start", 0, 7, BAD)], 0),
    "request first, result in a later run": ([("Start", 0, 9, BAD), ("Success", 2, 2, BAD)], 1),
    "pair complete earlier, a second result arrives now": ([("Success", 2, 9, BAD), ("Start", 0, 9, BAD), ("Accept", 1, 2, BAD), ("Success", 2, 2, BAD)], 0),
    "harmless change first, attack hidden behind the same ID": ([("Start", -300, 14, GOOD), ("Success", -298, 14, GOOD), ("Start", 0, 2, BAD), ("Success", 2, 2, BAD)], 1),
    "harmless change": ([("Start", 0, 2, GOOD), ("Success", 2, 2, GOOD)], 0),
}


def changes(rule, records):
    operation, resource, *requests = CHANGES[rule]
    claims = json.dumps({"http://schemas.microsoft.com/identity/claims/objectidentifier": ME})
    rows = []
    for status, after, arrived, which in records:
        # KQL reads the body as text inside JSON, as Azure sends it
        properties = {"entity": resource, **({"requestbody": json.dumps(requests[which - 2])} if status == "Start" else {})}
        rows.append(f"(print TimeGenerated = now() - 15m + {after}s, Ing = now() - {arrived}m, ActivityStatusValue = '{status}', Properties = {json.dumps(json.dumps(properties))})")
    if len(rows) == 1:
        rows.append(f"({rows[0]} | take 0)")
    return (f"let AzureActivity = union {', '.join(rows)} | extend OperationNameValue = '{operation}', CorrelationId = 'c', Caller = 'x', "
            f"CallerIpAddress = '192.0.2.1', Claims = {json.dumps(claims)};\n")


def reads(groups):
    """Key Vault reads as (minutes since the read, minutes since the log arrived, number of reads)."""
    rows = ", ".join(f"(range i from 1 to {n} step 1 | extend TimeGenerated = now() - {read}m - i * 1s, Ing = now() - {arrived}m)" for read, arrived, n in groups)
    return (f"let AZKVAuditLogs = union {rows} | extend OperationName = 'SecretGet', HttpStatusCode = 200, "
            "Identity = dynamic({'claim': {'upn': 'x'}}), CallerIpAddress = '192.0.2.1', _ResourceId = 'v';\n")


BURSTS = {
    "15 reads, normal delay": ([(8, 2, 15)], 1),
    "15 reads, logs 30 minutes late": ([(32, 2, 15)], 1),
    "5 reads": ([(8, 2, 5)], 0),
    "same burst, one run later": ([(13, 7, 15)], 0),
    "15 old reads and 2 new": ([(13, 7, 15), (8, 2, 2)], 0),
    "6 old reads and 6 new": ([(13, 7, 6), (8, 2, 6)], 1),
    "15 reads over two half hours": ([(45, 40, 8), (8, 2, 7)], 0),
}


def main():
    cases = [(rule, name, changes(rule, records), want) for rule in CHANGES for name, (records, want) in ORDERS.items()]
    cases += [("D06", name, reads(groups), want) for name, (groups, want) in BURSTS.items()]

    def play(case):
        rule, name, logs, want = case
        got = len(kql(logs + query(rule)))
        return f"{'ok ' if got == want else 'BAD'} {rule} {name}: {got} alert(s), wanted {want}", got == want

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(play, cases))
    for line, _ in results:
        print(line)
    good = sum(ok for _, ok in results)
    print(f"{good}/{len(results)} passed")
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
