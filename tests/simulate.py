"""Plays harmless actions or attacks against OUR OWN lab.

Usage: python tests/simulate.py harmless          (add rule IDs to replay only some, e.g. harmless D06)
       python tests/simulate.py attack      one attack per rule
       python tests/simulate.py bypass      6 attacks that an earlier version of the rules missed
       python tests/simulate.py check       lists anything a test left behind (also runs after every test)
       python tests/simulate.py cleanup     deletes the throwaway resource group

Safety: risky settings are only put on throwaway resources that nothing uses, or are undone seconds later.
Secrets returned by Azure are never printed or saved.
"""
import datetime
import json
import pathlib
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
from azlab import ARM, GRAPH, RG, account, az, call, redact, sub_path, token, workspace  # noqa: E402

TEST_RG = "rg-asl-test"
G = f"{GRAPH}/v1.0"
VAULT = "https://vault.azure.net"
OWNER, READER, KV_READER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "acdd72a7-3385-48ef-bd42-f606fba81ae7", "21090545-7ca7-4776-b22c-e363652d74d2"
APP_ADMIN, REPORTS_READER = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "4a5d8f65-41da-4de4-8968-e035b65339cf"
GRAPH_APP = "00000003-0000-0000-c000-000000000000"


def do(method, url, body=None, resource=ARM, ok=(200, 201, 202, 204)):
    status, data = call(url, resource, method, body)
    if status not in ok:
        raise RuntimeError(f"{method} HTTP {status}: {redact(str(data))[:300]}")
    return data


def undo(method, url, body=None, resource=ARM, minutes=10):
    """Take a test action back. Keeps trying when the connection drops (that happened on 2026-12-22)."""
    end = time.time() + minutes * 60
    while True:
        try:
            return do(method, url, body, resource, ok=(200, 202, 204, 404))
        except (OSError, RuntimeError):  # OSError covers every network error
            if time.time() > end:
                raise
            time.sleep(10)


def wait_until(url, value, path, seconds=180):
    end = time.time() + seconds
    while time.time() < end:
        data = call(url)[1]
        for key in path:
            data = data.get(key, {}) if isinstance(data, dict) else {}
        if data == value:
            return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for {value}")


def graph_one(path):
    return do("GET", G + path, resource=GRAPH)["value"][0]


def names():
    """Look up the lab's own objects once."""
    sub = account()["id"]
    rg = f"/subscriptions/{sub}/resourceGroups"
    vault = do("GET", sub_path(f"/resourceGroups/{RG}/providers/Microsoft.KeyVault/vaults", "2023-07-01"))["value"][0]
    app = graph_one("/applications?$filter=displayName eq 'app-asl-reporting'".replace(" ", "%20"))
    return {"sub": f"/subscriptions/{sub}", "test_rg": f"{rg}/{TEST_RG}", "vault_id": vault["id"], "vault_url": vault["properties"]["vaultUri"].rstrip("/"),
            "vm": f"{rg}/{RG}/providers/Microsoft.Compute/virtualMachines/vm-asl-app",
            "law": f"/subscriptions/{sub}{workspace()}",
            "data_storage": do("GET", sub_path(f"/resourceGroups/{RG}/providers/Microsoft.Storage/storageAccounts", "2023-05-01"))["value"][0]["id"],
            "nsg": f"{rg}/{TEST_RG}/providers/Microsoft.Network/networkSecurityGroups/nsg-asl-test",
            "storage": f"{rg}/{TEST_RG}/providers/Microsoft.Storage/storageAccounts/stasltest{sub[:8]}",
            "me": do("GET", f"{G}/me?$select=id", resource=GRAPH)["id"], "app": app["id"],
            "sp": graph_one(f"/servicePrincipals?$filter=appId%20eq%20'{app['appId']}'")["id"],
            "graph_sp": graph_one(f"/servicePrincipals?$filter=appId%20eq%20'{GRAPH_APP}'"),
            "analyst": graph_one("/users?$filter=startswith(userPrincipalName,'lab-analyst@')")["id"]}


def prepare(n):
    """Throwaway resources with SAFE settings; nothing is attached to them."""
    do("PUT", f"{ARM}{n['test_rg']}?api-version=2022-09-01", {"location": "swedencentral", "tags": {"purpose": "detection tests, throwaway"}})
    do("PUT", f"{ARM}{n['nsg']}?api-version=2024-05-01", {"location": "swedencentral", "properties": {}})
    do("PUT", f"{ARM}{n['storage']}?api-version=2023-05-01", {
        "location": "swedencentral", "sku": {"name": "Standard_LRS"}, "kind": "StorageV2",
        "properties": {"allowBlobPublicAccess": False, "allowSharedKeyAccess": False, "minimumTlsVersion": "TLS1_2", "networkAcls": {"defaultAction": "Deny", "bypass": "None"}}})
    wait_until(f"{ARM}{n['storage']}?api-version=2023-05-01", "Succeeded", ("properties", "provisioningState"))
    wait_until(f"{ARM}{n['nsg']}?api-version=2024-05-01", "Succeeded", ("properties", "provisioningState"))


def grant(scope, role, who, kind="User"):
    """Give a role, then take it back at once."""
    url = f"{ARM}{scope}/providers/Microsoft.Authorization/roleAssignments/{uuid.uuid4()}?api-version=2022-04-01"
    try:
        do("PUT", url, {"properties": {"roleDefinitionId": f"/providers/Microsoft.Authorization/roleDefinitions/{role}", "principalId": who, "principalType": kind}})
    finally:
        undo("DELETE", url)


def edit_export(n):
    """Edit the storage log export so that deletions are no longer recorded, then put it back."""
    url = f"{ARM}{n['data_storage']}/blobServices/default/providers/Microsoft.Insights/diagnosticSettings/blob-access-to-law?api-version=2021-05-01-preview"
    original = {"properties": do("GET", url)["properties"]}
    reduced = json.loads(json.dumps(original))
    reduced["properties"]["logs"] = [log for log in reduced["properties"]["logs"] if log["category"] != "StorageDelete"]
    try:
        do("PUT", url, reduced)
    finally:
        undo("PUT", url, original)


def delete_sentinel_rule(n):
    """Create a throwaway Sentinel rule (switched off) and delete it."""
    url = f"{ARM}{n['law']}/providers/Microsoft.SecurityInsights/alertRules/test-throwaway-rule?api-version=2024-09-01"
    try:
        do("PUT", url, {"kind": "Scheduled", "properties": {
            "displayName": "Throwaway test rule", "enabled": False, "severity": "Low", "query": "AzureActivity | take 1", "queryFrequency": "PT1H",
            "queryPeriod": "PT1H", "triggerOperator": "GreaterThan", "triggerThreshold": 0, "suppressionEnabled": False, "suppressionDuration": "PT5H"}})
    finally:
        undo("DELETE", url)


def old_tls(n):
    url = f"{ARM}{n['storage']}?api-version=2023-05-01"
    try:
        do("PATCH", url, {"properties": {"minimumTlsVersion": "TLS1_0"}})
    finally:
        undo("PATCH", url, {"properties": {"minimumTlsVersion": "TLS1_2"}})


def nsg_rule(n, source):
    url = f"{ARM}{n['nsg']}/securityRules/test-rule?api-version=2024-05-01"
    try:
        do("PUT", url, {"properties": {"priority": 200, "direction": "Inbound", "access": "Allow", "protocol": "Tcp", "sourcePortRange": "*",
                                       "destinationPortRange": "22", "sourceAddressPrefix": source, "destinationAddressPrefix": "*"}})
        wait_until(url, "Succeeded", ("properties", "provisioningState"))
    finally:
        undo("DELETE", url)


def diag(n):
    return f"{ARM}{n['vault_id']}/providers/Microsoft.Insights/diagnosticSettings/test-export?api-version=2021-05-01-preview"


def read_secret(n, times):
    for _ in range(times):
        do("GET", f"{n['vault_url']}/secrets/fake-db-password?api-version=7.4", resource=VAULT)


def entra_role(n, template):
    status, role = call(f"{G}/directoryRoles/roleTemplateId={template}", GRAPH)
    if status == 404:
        role = do("POST", f"{G}/directoryRoles", {"roleTemplateId": template}, GRAPH)
    try:
        do("POST", f"{G}/directoryRoles/{role['id']}/members/$ref", {"@odata.id": f"{G}/directoryObjects/{n['analyst']}"}, GRAPH)
        time.sleep(5)
    finally:
        undo("DELETE", f"{G}/directoryRoles/{role['id']}/members/{n['analyst']}/$ref", resource=GRAPH)


def app_permission(n, value):
    role = next(r["id"] for r in n["graph_sp"]["appRoles"] if r["value"] == value)
    try:
        do("POST", f"{G}/servicePrincipals/{n['sp']}/appRoleAssignments", {"principalId": n["sp"], "resourceId": n["graph_sp"]["id"], "appRoleId": role}, GRAPH)
    finally:
        remove_app_permissions(n)


def remove_app_permissions(n):
    """The lab app has no Graph permission of its own (fix 6), so everything found here comes from a test."""
    url = f"{G}/servicePrincipals/{n['sp']}/appRoleAssignments"
    for made in undo("GET", url, resource=GRAPH)["value"]:
        undo("DELETE", f"{url}/{made['id']}", resource=GRAPH)


def app_secret(n):
    try:
        do("POST", f"{G}/applications/{n['app']}/addPassword", {"passwordCredential": {"displayName": "attack-test"}}, GRAPH)
        time.sleep(5)
    finally:
        remove_test_passwords(n)


def remove_test_passwords(n):
    """Found by name, so this also works when the answer with the key ID never arrived."""
    for p in undo("GET", f"{G}/applications/{n['app']}", resource=GRAPH)["passwordCredentials"]:
        if p["displayName"] == "attack-test":
            undo("POST", f"{G}/applications/{n['app']}/removePassword", {"keyId": p["keyId"]}, GRAPH)


def leftovers(n):
    """Everything a test may have left behind; an empty list means clean."""
    found = []
    for r in undo("GET", sub_path("/providers/Microsoft.Authorization/roleAssignments", "2022-04-01"))["value"]:
        p = r["properties"]
        if p["principalId"] == n["analyst"] or (p["principalId"] == n["me"] and p["roleDefinitionId"].endswith(KV_READER)):
            found.append("Azure role on " + redact(p["scope"]))
    found += ["Entra role " + r["displayName"] for r in undo("GET", f"{G}/users/{n['analyst']}/memberOf/microsoft.graph.directoryRole", resource=GRAPH)["value"]]
    found += ["app permission" for _ in undo("GET", f"{G}/servicePrincipals/{n['sp']}/appRoleAssignments", resource=GRAPH)["value"]]
    found += ["app password" for p in undo("GET", f"{G}/applications/{n['app']}", resource=GRAPH)["passwordCredentials"] if p["displayName"] == "attack-test"]
    view = undo("GET", f"{ARM}{n['vm']}/instanceView?api-version=2024-07-01")
    if not any(s.get("code") == "PowerState/deallocated" for s in view.get("statuses", [])):
        found.append("VM still on")
    return found


def edit_app(n):
    try:
        do("PATCH", f"{G}/applications/{n['app']}", {"description": f"Lab reporting app, reviewed {datetime.date.today()}"}, GRAPH)
    finally:
        undo("PATCH", f"{G}/applications/{n['app']}", {"description": None}, GRAPH)
    # caused a false alarm on 2026-12-22; a new name each time, deleted with the throwaway group
    do("PUT", f"{ARM}{n['test_rg']}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-asl-test-{uuid.uuid4().hex[:6]}?api-version=2023-01-31", {"location": "swedencentral"})


def vm_power(n, action, state):
    do("POST", f"{ARM}{n['vm']}/{action}?api-version=2024-07-01")
    end = time.time() + 600  # usually 1 minute, but Azure once took more than 4
    while time.time() < end:
        view = call(f"{ARM}{n['vm']}/instanceView?api-version=2024-07-01")[1]
        if any(s.get("code") == f"PowerState/{state}" for s in view.get("statuses", [])):
            return
        time.sleep(5)
    raise RuntimeError(f"VM not {state} in time")


def run_command(n):
    vm_power(n, "start", "running")
    try:
        # The CLI waits until the command has finished. Switching the VM off earlier leaves it "in progress" and blocks the next one.
        az("vm", "run-command", "invoke", "--ids", n["vm"], "--command-id", "RunShellScript", "--scripts", "id", "-o", "none", timeout=300)
    finally:
        vm_power(n, "deallocate", "deallocated")


def power_cycle(n):
    try:
        vm_power(n, "start", "running")
    finally:
        vm_power(n, "deallocate", "deallocated")


HARMLESS = {
    "D01": ("Reader role on one test resource group", lambda n: grant(n["test_rg"], READER, n["analyst"])),
    "D02": ("A log export is ADDED", lambda n: do("PUT", diag(n), {"properties": {"workspaceId": n["law"], "logs": [{"category": "AzurePolicyEvaluationDetails", "enabled": True}]}})),
    "D03": ("SSH allowed from the private network only", lambda n: nsg_rule(n, "10.40.0.0/16")),
    "D04": ("VM switched on and off, no command", power_cycle),
    "D05": ("Tag changed on a storage account", lambda n: do("PATCH", f"{ARM}{n['storage']}?api-version=2023-05-01", {"tags": {"reviewed": "yes"}})),
    "D06": ("A secret is read twice", lambda n: read_secret(n, 2)),
    "D07": ("An admin gives ANOTHER user a Key Vault role", lambda n: grant(n["vault_id"], KV_READER, n["analyst"])),
    "D08": ("App description edited, and a managed identity created", edit_app),
    "D09": ("User added to the low-risk Reports Reader role", lambda n: entra_role(n, REPORTS_READER)),
    "D10": ("App gets the low-risk Reports.Read.All permission", lambda n: app_permission(n, "Reports.Read.All")),
}
ATTACK = {
    "D01": ("Owner on the whole subscription given to a normal user", lambda n: grant(n["sub"], OWNER, n["analyst"])),
    "D02": ("A log export is DELETED", lambda n: do("DELETE", diag(n))),
    "D03": ("SSH opened to the whole internet", lambda n: nsg_rule(n, "*")),
    "D04": ("Command run as root on the VM through Azure", run_command),
    "D05": ("Account keys switched back on", lambda n: do("PATCH", f"{ARM}{n['storage']}?api-version=2023-05-01", {"properties": {"allowSharedKeyAccess": True}})),
    "D06": ("Secrets read 15 times in a row", lambda n: read_secret(n, 15)),
    "D07": ("An identity gives ITSELF a Key Vault role", lambda n: grant(n["vault_id"], KV_READER, n["me"])),
    "D08": ("New password added to the app", app_secret),
    "D09": ("User added to Application Administrator", lambda n: entra_role(n, APP_ADMIN)),
    "D10": ("App gets Directory.ReadWrite.All", lambda n: app_permission(n, "Directory.ReadWrite.All")),
}
# Each of these got past the first version of the rules (found in a review on 2026-12-22).
BYPASS = {
    "D01-group": ("Owner on ONE RESOURCE GROUP given to a normal user", lambda n: grant(n["test_rg"], OWNER, n["analyst"])),
    "D02-edit": ("Log export EDITED to stop recording deletions", edit_export),
    "D02-rule": ("Sentinel rule deleted", delete_sentinel_rule),
    "D03-range": ("SSH opened to half of the internet (0.0.0.0/1)", lambda n: nsg_rule(n, "0.0.0.0/1")),
    "D05-tls": ("Old TLS 1.0 allowed again", old_tls),
    "D07-group": ("Key Vault role for ITSELF, given on the resource group above", lambda n: grant(n["test_rg"], KV_READER, n["me"])),
}
PHASES = {"harmless": HARMLESS, "attack": ATTACK, "bypass": BYPASS}


def main(phase, only=()):
    for resource in (ARM, GRAPH, VAULT):
        token(resource)
    n = names()
    if phase == "check":
        left = leftovers(n)
        print("left behind:", left or "nothing")
        return 1 if left else 0
    if phase == "cleanup":
        print("deleting", TEST_RG)
        do("DELETE", f"{ARM}{n['test_rg']}?api-version=2022-09-01")
        return 0
    prepare(n)

    def play(item):
        rule, (what, action) = item
        started = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        try:
            action(n)
            return {"rule": rule, "action": what, "started_utc": started, "played": True}
        except Exception as e:
            return {"rule": rule, "action": what, "started_utc": started, "played": False, "error": redact(str(e))}

    with ThreadPoolExecutor(5) as pool:
        chosen = PHASES[phase]
        rows = list(pool.map(play, [i for i in chosen.items() if not only or i[0] in only]))
    path = pathlib.Path("results/detections") / f"{phase}-actions.json"
    if only and path.exists():  # keep the other rules' records
        kept = [r for r in json.loads(path.read_text(encoding="utf-8")) if r["rule"] not in only]
        rows = sorted(kept + rows, key=lambda r: r["rule"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8", newline="\n")
    for r in [r for r in rows if not only or r["rule"] in only]:
        print(r["rule"], "played" if r["played"] else "FAILED", "-", r["action"], r.get("error", ""))
    time.sleep(15)  # Entra needs a moment to show a removal
    left = leftovers(n)
    print("left behind:", left or "nothing")
    return 0 if all(r["played"] for r in rows) and not left else 1


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in (*PHASES, "cleanup", "check"):
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2:]))
