#!/bin/bash
# Offline source-export checks only. No pinned Rust executable is required.
set -euo pipefail
cd -- "$(dirname -- "$0")"
python3 -B - <<'PY'
import copy, hashlib, json, pathlib
import compatibility as c
import market_catalog as m
import realworld as r
p=pathlib.Path
catalog=json.loads(p("catalog.json").read_text())
receipt=json.loads(p("reference-evidence/report.json").read_text())
attempt=json.loads(p("reference-evidence/attempt.json").read_text())
def require(condition, message):
    if not condition:
        raise SystemExit(message)
m.verify_catalog(catalog)
require(catalog["production_ready"] is False, "catalogue must not authorize production")
require(receipt["live_upgrade_authorized"] is False and receipt["production_ready"] is False, "receipt scope")
require(receipt["sha256"] == c.digest({k:v for k,v in receipt.items() if k!="sha256"}), "receipt digest")
require(attempt["state"] == "FINISHED" and attempt["sha256"] == receipt["sha256"], "receipt attempt binding")
require(catalog["source_receipt_sha256"] == receipt["sha256"], "catalogue receipt binding")
require(catalog["probe_sha256"] == receipt["probe_sha256"] == hashlib.sha256(p("sdk-realworld-probe.mjs").read_bytes()).hexdigest(), "probe source digest")
observations={(v["sdk"],v["zod"]):v for v in receipt["observations"]}
require(len(observations)==len(receipt["observations"])==len(catalog["profiles"]) and len(observations)>0, "profile coverage")
for profile in catalog["profiles"]:
    v,z=profile["sdk"],profile["zod"]
    observed=observations[(v,z)]
    raw=(p("reference-locks")/(v+"-z"+z+".json")).read_bytes()
    require(hashlib.sha256(raw).hexdigest()==profile["lock_sha256"]==observed["lock_sha256"], "lock provenance")
    require(profile["checks"]=={k:observed["cases"][k]["pass"] for k in r.CASES}, "profile result drift")
passed=m.query(catalog,"1.25.0","3.25.76",["1302"])
require(passed["candidate"]["sdk"]=="1.25.3" and passed["live_upgrade_authorized"] is False, "known alternative regression")
blocked=m.query(catalog,"1.29.0","4.4.3",["2464","2084"],True)
require(blocked["status"]=="NO_TESTED_COMBINATION" and blocked["candidate"] is None, "blocked combination regression")
unknown=m.query(catalog,"1.99.0","3.25.76",["1302"])
require(unknown["status"]=="UNKNOWN_BASELINE" and unknown["candidate"] is None, "unknown baseline regression")
altered=copy.deepcopy(catalog)
altered["profiles"][0]["checks"]["1302"]=not altered["profiles"][0]["checks"]["1302"]
try:
    m.verify_catalog(altered)
except ValueError:
    pass
else:
    raise SystemExit("modified catalogue was accepted")
print("PASS_SOURCE_CATALOG_ONLY: %d profiles; no core execution or release qualification" % len(observations))
PY
