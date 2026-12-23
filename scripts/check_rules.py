"""Runs every rule query on the real logs (read-only) to catch syntax errors and preview what it finds.

Usage: python scripts/check_rules.py 7d     looks back 7 days instead of the last 5 minutes
"""
import pathlib
import re
import sys
import time

import yaml

from azlab import call, redact, sub_path, workspace

LA = "https://api.loganalytics.io"


def kql(query):
    workspace_id = call(sub_path(workspace(), "2023-09-01"))[1]["properties"]["customerId"]
    for wait in (2, 5, 10, None):
        status, data = call(f"{LA}/v1/workspaces/{workspace_id}/query", LA, "POST", {"query": query})
        if status == 200 and "error" not in data:
            break
        # Azure sometimes answers 200 with an incomplete result and an error inside; asking again helps. A wrong query (400) stays wrong.
        if status == 400 or wait is None:
            raise RuntimeError(str(data)[-600:])
        time.sleep(wait)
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
