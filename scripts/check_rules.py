"""Runs every rule query on the real logs (read-only) to catch syntax errors and preview what it finds.

Usage: python scripts/check_rules.py 7d     looks back 7 days instead of the last 5 minutes
"""
import pathlib
import re
import sys

import yaml

from azlab import call, redact, sub_path

LA = "https://api.loganalytics.io"
WORKSPACE = "/resourceGroups/rg-asl-monitor/providers/Microsoft.OperationalInsights/workspaces/law-asl-cmcvp"


def kql(query):
    workspace_id = call(sub_path(WORKSPACE, "2023-09-01"))[1]["properties"]["customerId"]
    status, data = call(f"{LA}/v1/workspaces/{workspace_id}/query", LA, "POST", {"query": query})
    if status != 200:
        raise RuntimeError(str(data)[:600])
    table = data["tables"][0]
    names = [c["name"] for c in table["columns"]]
    return [dict(zip(names, row)) for row in table["rows"]]


if __name__ == "__main__":
    back = sys.argv[1] if len(sys.argv) > 1 else "7d"
    failed = 0
    for path in sorted(pathlib.Path("detections").glob("*.yaml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        try:
            rows = kql(re.sub(r"ago\(\d+m\)", f"ago({back})", rule["query"]))
            print(f"{rule['id']} ok, {len(rows)} match(es) in {back}")
            for row in rows[:4]:
                print("    ", redact(str({k: v for k, v in row.items() if k != 'CallerIpAddress'}))[:330])
        except RuntimeError as e:
            failed += 1
            print(f"{rule['id']} QUERY ERROR {redact(str(e))}")
    sys.exit(1 if failed else 0)
