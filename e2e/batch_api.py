"""Drives the web UI's batch-run API against the e2e project. Called by e2e/batch-api.sh:
batch_api.py BASE_URL TOKEN PROJECT_DIR"""
import glob
import json
import re
import sys
import time
import urllib.error
import urllib.request

base, token, project = sys.argv[1:4]


def call(method, path, body=None, tok=token, host=None):
    req = urllib.request.Request(base + "/api" + path, method=method, data=None if body is None else json.dumps(body).encode())
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    if body is not None:
        req.add_header("content-type", "application/json")
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, None


def run_batch(**sel):
    status, res = call("POST", "/batches", {"environment": "local", **sel})
    assert status == 200, (status, sel)
    version = 0
    while True:  # follows the batch like the UI does
        status, b = call("GET", f"/batches/{res['id']}?after={version}")
        assert status == 200
        version = b["version"]
        if b["done"]:
            return res["id"], b["items"]


def flows_without(tag):
    out = []
    for f in sorted(glob.glob(project + "/flows/*.toml")):
        tags = re.search(r"^tags = \[(.*)\]", open(f).read(), re.M)
        if not (tags and f'"{tag}"' in tags.group(1)):
            out.append("flows/" + f.rsplit("/", 1)[1])
    return out


# Security model: the token is required on every batch call, and the Host check applies.
assert call("POST", "/batches", {}, tok=None)[0] == 401
assert call("GET", "/batches/nope", tok="wrong")[0] == 401
assert call("POST", "/batches", {}, host="evil.example")[0] in (400, 403)
assert call("POST", "/batches", {"paths": ["../etc"]})[0] == 404
assert call("POST", "/batches", {"paths": ["grantcentral.toml"]})[0] == 404
assert call("POST", "/batches", {"tags": ["no-such-tag"]})[0] == 400

# Run all, skipping the flows that need a browser.
_, items = run_batch(skip_tags=["chromium"])
assert [i["flow"] for i in items] == flows_without("chromium"), items
assert all(i["status"] == "passed" and i["run"] and i["duration_ms"] is not None for i in items), items

# Run by tag: only the smoke flows, run one at a time in order.
_, items = run_batch(tags=["smoke"])
assert len(items) == 3 and all(i["status"] == "passed" for i in items), items

# Run folder: the flows folder, minus a tag.
_, items = run_batch(paths=["flows"], tags=["security"])
assert len(items) == 2 and all(i["status"] == "passed" for i in items), items

# Each row's run is an ordinary run: its events are readable and end in run_finished.
status, ev = call("GET", f"/runs/{items[0]['run']}/events?after=0")
assert status == 200 and ev["done"] and ev["events"][-1]["event"] == "run_finished"

# Stop: the running flow and the queued ones end as cancelled.
status, res = call("POST", "/batches", {"environment": "local", "skip_tags": ["chromium"]})
assert call("POST", f"/batches/{res['id']}/cancel")[0] == 204
status, b = call("GET", f"/batches/{res['id']}?after=0")
assert b["done"] and any(i["status"] == "cancelled" for i in b["items"]), b
time.sleep(0.2)
print("batch API ok")
