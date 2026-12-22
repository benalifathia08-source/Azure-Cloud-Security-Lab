"""Checks that the playbook wrote the right checklist into incidents.

Usage: python tests/check_playbook.py run 7        starts it by hand on incident 7, then checks
       python tests/check_playbook.py wait 13 30   waits up to 30 minutes for incidents number 13 and higher
"""
import pathlib
import sys
import time

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
from azlab import account, call, redact, sub_path  # noqa: E402

BASE = ("/resourceGroups/rg-asl-monitor/providers/Microsoft.OperationalInsights/workspaces/law-asl-cmcvp"
        "/providers/Microsoft.SecurityInsights/incidents")
API = "2024-09-01"
FLOW = "/resourceGroups/rg-asl-playbooks/providers/Microsoft.Logic/workflows/pb-asl-checklist"
STEPS = {r["id"]: r["response"] for r in (yaml.safe_load(p.read_text(encoding="utf-8")) for p in pathlib.Path("detections").glob("*.yaml"))}


def incidents():
    return {i["properties"]["incidentNumber"]: i for i in call(sub_path(BASE, API) + "&$top=100")[1]["value"]}


def checklist_written(incident):
    rule = incident["properties"]["title"][:3]
    comments = [c["properties"]["message"] for c in call(sub_path(f"{BASE}/{incident['name']}/comments", API))[1]["value"]]
    return any(all(step.replace("'", "") in c.replace("'", "").replace("&#39;", "") for step in STEPS[rule]) for c in comments)


def last_runs():
    status, data = call(sub_path(f"{FLOW}/runs", "2019-05-01"))
    return [(r["properties"]["startTime"][:19], r["properties"]["status"], (r["properties"].get("error") or {}).get("message", "")[:200]) for r in data.get("value", [])[:5]]


def main():
    mode, number = sys.argv[1], int(sys.argv[2])
    if mode == "run":
        incident = incidents()[number]
        status, data = call(sub_path(f"{BASE}/{incident['name']}/runPlaybook", "2024-10-01-preview"), method="POST",
                            body={"logicAppsResourceId": f"/subscriptions/{account()['id']}{FLOW}", "tenantId": account()["tenantId"]})
        print("start:", status, redact(str(data))[:300])
        minutes = 1
    else:
        minutes = int(sys.argv[3])
    end = time.time() + minutes * 60
    while True:
        chosen = {n: i for n, i in incidents().items() if (n == number if mode == "run" else n >= number)}
        result = {n: checklist_written(i) for n, i in chosen.items()}
        if (result and all(result.values())) or time.time() > end:
            break
        time.sleep(10 if mode == "run" else 45)
    for n, ok in sorted(result.items()):
        print(f"incident {n} {chosen[n]['properties']['title']}: {'CHECKLIST WRITTEN' if ok else 'MISSING'}, opened {chosen[n]['properties']['createdTimeUtc'][:19]}")
    print("playbook runs:", redact(str(last_runs())))
    sys.exit(0 if result and all(result.values()) else 1)


if __name__ == "__main__":
    main()
