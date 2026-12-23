"""Small helper shared by the lab scripts: Azure REST calls with the Azure CLI's own sign-in.

Standard library only. Tokens stay in memory and are never printed or written to disk.
"""
import functools
import json
import re
import shutil
import subprocess
import urllib.error
import urllib.request

ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"
RG = "rg-asl-workload"
MONITOR_RG = "rg-asl-monitor"


def az(*args, timeout=120):
    exe = shutil.which("az")
    if not exe:
        raise SystemExit("Azure CLI not found on PATH")
    run = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout)
    if run.returncode:
        raise RuntimeError(run.stderr.strip()[-400:])
    return run.stdout.strip()


@functools.lru_cache(maxsize=None)
def account():
    return json.loads(az("account", "show", "-o", "json"))


@functools.lru_cache(maxsize=None)
def token(resource):
    return az("account", "get-access-token", "--resource", resource, "--query", "accessToken", "-o", "tsv")


def call(url, resource=ARM, method="GET", body=None, headers=None, retried=False):
    """Return (HTTP status, parsed JSON or text). resource=None sends an anonymous request."""
    req = urllib.request.Request(url, method=method, headers=dict(headers or {}))
    if resource:
        req.add_header("Authorization", "Bearer " + token(resource))
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            status, raw = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read().decode("utf-8", "replace")
    if status == 401 and resource and not retried:  # a token lasts about an hour and long test runs outlive it: get a new one, once
        token.cache_clear()
        return call(url, resource, method, body, headers, retried=True)
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw


def sub_path(path, api):
    return f"{ARM}/subscriptions/{account()['id']}{path}{'&' if '?' in path else '?'}api-version={api}"


@functools.lru_cache(maxsize=None)
def workspace():
    """Path of the lab's log workspace; its name ends with a random suffix, so it is looked up."""
    group = f"/resourceGroups/{MONITOR_RG}/providers/Microsoft.OperationalInsights/workspaces"
    return f"{group}/{call(sub_path(group, '2023-09-01'))[1]['value'][0]['name']}"


def redact(text):
    """Remove the subscription, tenant and personal account names before anything is saved."""
    a = account()
    for value, label in ((a["id"], "<subscription-id>"), (a["tenantId"], "<tenant-id>"), (a["user"]["name"], "<lab-owner>")):
        text = re.sub(re.escape(value), label, text, flags=re.I)
    text = re.sub(r"[\w.\-]+#EXT#@[\w.\-]+", "<lab-owner>", text)
    return re.sub(r"@[\w\-]+\.onmicrosoft\.com", "@<tenant>.onmicrosoft.com", text)
