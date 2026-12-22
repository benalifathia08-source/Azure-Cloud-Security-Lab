"""Runs Checkov and saves its report without the laptop's folder names. Usage: python scripts/checkov_report.py v1"""
import json
import pathlib
import re
import subprocess
import sys

version = sys.argv[1]
run = subprocess.run([sys.executable, "-m", "checkov.main", "--config-file", ".checkov.yaml", "-o", "json"], capture_output=True, text=True)
report = json.loads(run.stdout)
report = report if "results" in report else {"results": {"failed_checks": []}, "summary": report}
text = re.sub(r'"[A-Za-z]:\\\\[^"]*?\\\\terraform\\\\', '"<repo>\\\\\\\\terraform\\\\\\\\', json.dumps(report, indent=2))
path = pathlib.Path("results") / version / "checkov.json"
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(text + "\n", encoding="utf-8", newline="\n")
print(report["summary"])
sys.exit(run.returncode)
