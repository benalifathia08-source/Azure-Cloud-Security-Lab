"""Tests the 7 planted mistakes against the LIVE lab (read-only).

Usage: python scripts/live_checks.py v0     -> results/v0/live-checks.json
Every check looks at Azure itself, not at the Terraform code, so it proves that a fix was really deployed.
"""
import datetime
import json
import pathlib
import sys
from concurrent.futures import ThreadPoolExecutor

from check_rules import kql
from azlab import GRAPH, RG, account, call, redact, sub_path, token, ARM

WL = f"/resourceGroups/{RG}/providers"


def get(path, api):
    status, data = call(sub_path(path, api))
    if status != 200:
        raise RuntimeError(f"HTTP {status} for {path}")
    return data


def first(kind, api):
    return get(f"{WL}/{kind}", api)["value"][0]


def storage():
    acc = first("Microsoft.Storage/storageAccounts", "2023-05-01")
    p = acc["properties"]
    status, _ = call(f"https://{acc['name']}.blob.core.windows.net/reports/q4-customer-report.csv", resource=None)
    facts = {"anonymous_download_http": status, "public_blobs_allowed": p.get("allowBlobPublicAccess"),
             "account_keys_allowed": p.get("allowSharedKeyAccess", True), "minimum_tls": p.get("minimumTlsVersion")}
    return facts, status != 200 and not facts["public_blobs_allowed"] and facts["account_keys_allowed"] is False \
        and facts["minimum_tls"] == "TLS1_2"


def vault():
    p = first("Microsoft.KeyVault/vaults", "2023-07-01")["properties"]
    facts = {"uses_azure_rbac": bool(p.get("enableRbacAuthorization")), "purge_protection": bool(p.get("enablePurgeProtection")),
             "network_default": p.get("networkAcls", {}).get("defaultAction", "Allow")}
    return facts, facts["uses_azure_rbac"] and facts["purge_protection"] and facts["network_default"] == "Deny"


def vm():
    nsg = first("Microsoft.Network/networkSecurityGroups", "2024-05-01")["properties"]["securityRules"]
    ssh_open = [r["name"] for r in nsg if r["properties"]["access"] == "Allow" and r["properties"]["direction"] == "Inbound"
                and r["properties"].get("sourceAddressPrefix") in ("*", "Internet", "0.0.0.0/0")]
    ips = get(f"{WL}/Microsoft.Network/publicIPAddresses", "2024-05-01")["value"]
    machines = get(f"{WL}/Microsoft.Compute/virtualMachines", "2024-07-01")["value"]
    pw = [not m["properties"]["osProfile"]["linuxConfiguration"]["disablePasswordAuthentication"] for m in machines]
    facts = {"inbound_rules_open_to_internet": ssh_open, "public_ips": len(ips), "vms_found": len(machines),
             "password_login": any(pw)}
    return facts, bool(machines) and not ssh_open and not ips and not any(pw)


def owners():
    path = "/providers/Microsoft.Authorization/roleAssignments"
    sub = f"/subscriptions/{account()['id']}"
    # Owner and User Access Administrator have the same fixed IDs in every tenant
    top = {"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator"}
    return [(top[x["properties"]["roleDefinitionId"].split("/")[-1]], x["properties"]["principalType"], x["properties"]["principalId"])
            for x in get(path, "2022-04-01")["value"]
            if x["properties"]["roleDefinitionId"].split("/")[-1] in top and x["properties"]["scope"].lower() == sub.lower()]


def machine_identity():
    bad = [o for o in owners() if o[1] == "ServicePrincipal"]
    return {"machine_identities_with_owner_level_rights": len(bad)}, not bad


def human_owner():
    status, me = call(f"{GRAPH}/v1.0/me?$select=id", GRAPH)
    if status != 200:
        raise RuntimeError(f"Graph HTTP {status}")
    extra = [o for o in owners() if o[1] == "User" and o[2] != me["id"]]
    return {"users_with_owner_level_rights_besides_the_lab_admin": len(extra)}, not extra


def app_secrets():
    status, apps = call(f"{GRAPH}/v1.0/applications?$select=displayName,passwordCredentials", GRAPH)
    if status != 200:
        raise RuntimeError(f"Graph HTTP {status}")
    found = [{"app": a["displayName"], "expires": p["endDateTime"][:10]} for a in apps["value"] for p in a["passwordCredentials"]]
    return {"client_secrets": found}, not found


def data_logs():
    acc = first("Microsoft.Storage/storageAccounts", "2023-05-01")["id"] + "/blobServices/default"
    kv = first("Microsoft.KeyVault/vaults", "2023-07-01")["id"]
    counts = {}
    for name, rid in (("storage", acc), ("key_vault", kv)):
        status, d = call(f"{ARM}{rid}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview")
        if status != 200:
            raise RuntimeError(f"HTTP {status} for {name} diagnostic settings")
        counts[f"{name}_log_exports"] = len(d["value"])
    # An export can exist and still deliver nothing, so also check that records really arrive.
    for name, table in (("storage", "StorageBlobLogs"), ("key_vault", "AZKVAuditLogs")):
        counts[f"{name}_records_last_24h"] = kql(f"{table} | where TimeGenerated > ago(24h) | count")[0]["Count"]
    return counts, all(counts.values())


CHECKS = [(1, "Storage locked down", storage), (2, "Key Vault locked down", vault), (3, "VM not reachable from the internet", vm),
          (4, "No machine identity with Owner", machine_identity), (5, "No long-lived app secret", app_secrets),
          (6, "No everyday user with Owner", human_owner), (7, "Data and secret reads are logged", data_logs)]


def main(version):
    account(), token(ARM), token(GRAPH)  # sign in once, before the threads start

    def run(check):
        number, name, fn = check
        try:
            facts, ok = fn()
            return {"mistake": number, "check": name, "result": "SAFE" if ok else "AT RISK", "facts": facts}
        except Exception as e:  # an error is never reported as safe
            return {"mistake": number, "check": name, "result": "ERROR", "facts": str(e)}

    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(run, CHECKS))
    out = {"tool": "scripts/live_checks.py", "version": version, "taken_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "safe": sum(r["result"] == "SAFE" for r in rows), "total": len(rows), "checks": rows}
    path = pathlib.Path("results") / version / "live-checks.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(redact(json.dumps(out, indent=2)) + "\n", encoding="utf-8", newline="\n")
    for r in rows:
        print(f"{r['mistake']}. {r['result']:8} {r['check']}: {redact(json.dumps(r['facts']))}")
    print(f"{out['safe']}/{out['total']} safe")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "scratch")
