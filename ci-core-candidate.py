#!/usr/bin/env python3
"""Offline comparison of a new core with the exact released Assurance core.

Original receipts are not rewritten. No candidate pin, release, installation,
or live upgrade authority is established. Use the existing demo.sh to produce
fresh local fixture receipts with the released core before invoking this check.
"""
import argparse,hashlib,json,pathlib,subprocess
import compatibility as c
import market_catalog as market
import realworld as native
import selfservice as s
import workspace as w

P=pathlib.Path
APP=P(__file__).resolve().parent

def need(ok,msg):
    if not ok:raise ValueError(msg)

def inspect(core,inp):
    p=subprocess.run([str(core),"inspect","--stdin"],input=json.dumps(inp),capture_output=True,text=True,timeout=5)
    j=json.loads(p.stdout)
    need(p.returncode in (0,2) and p.returncode==(2 if j["decision"]=="BLOCKED" else 0),"native exit")
    need(j["production_ready"] is False and j["authority"] and all(v is False for v in j["authority"].values()),"native authority")
    return j

def run(baseline,candidate,digest,demo):
    old=w.core_path(baseline)
    candidate=candidate.resolve(strict=True)
    need(native.sha(candidate)==digest and digest!=native.sha(old),"candidate digest")
    # The released distribution and its historical evidence must still reject
    # substitution of an unpromoted binary.
    try:w.core_path(candidate)
    except ValueError:pass
    else:raise ValueError("release pin unexpectedly accepted candidate")
    corpus=market.verify_evidence(APP/"reference-evidence",APP/"reference-locks",old)
    actual=native.gates(candidate,native.decision(corpus["observations"]))
    need(actual==corpus["cases"],"retained corpus decision drift")
    try:market.verify_evidence(APP/"reference-evidence",APP/"reference-locks",candidate)
    except ValueError as exc:need(str(exc)=="source or authority mismatch","unexpected corpus rejection")
    else:raise ValueError("historical corpus accepted under different core")
    base=s.verify(w.private_read(demo/"baseline.json"))
    broken=s.verify(w.private_read(demo/"breaking.json"))
    resolved=s.verify(w.private_read(demo/"resolution.json"))
    need(base["kind"]=="baseline" and base["observation"]["replay"]["match"] is True,"baseline replay")
    need(broken["kind"]=="check" and resolved["kind"]=="resolution","demo receipt kind")
    need(broken["decision"]=="BLOCKED" and broken["ci_exit"]==1 and resolved["decision"]=="REVIEW_REQUIRED" and resolved["ci_exit"]==0 and resolved["selected"]["version"]=="1.1.1","demo result")
    rows=[]
    for report in (broken,resolved):
        need(report["baseline_sha256"]==base["sha256"] and report["production_ready"] is False,"demo binding")
        for row in report["candidates"]:
            old_package=base["observation"]["package"];new_package=row["package"]
            need(old_package["name"]==new_package["name"]=="example-mcp" and row["live_upgrade_authorized"] is False,"fixture scope")
            fail=bool(row["diff_summary"]["breaking"]) or not row["replay"]["match"]
            inp={"schema":"tredven.upstream.preflight-input.v1","project":new_package["name"],"baseline":{"tag":old_package["version"]},"candidate":{"tag":new_package["version"]},"compare_coverage":"unknown","changed_paths":[],"checks":[{"name":"runtime_compatibility","status":"not_run"},{"name":"mcp_contract","status":"failed" if row["diff_summary"]["breaking"] else "passed"},{"name":"isolated_replay","status":"passed" if row["replay"]["match"] else "failed"}]}
            a,b=inspect(old,inp),inspect(candidate,inp)
            need(a==b==row["native"] and b["decision"]==("BLOCKED" if fail else "UNKNOWN"),"actual consumer decision drift")
            rows.append({"operation":report["kind"],"version":new_package["version"],"decision":b["decision"],"input_sha256":c.digest(inp)})
    need(len(rows)==3,"demo coverage")
    return {"schema":"tredven.assurance.core-candidate-review.v1","status":"PASS_RETAINED_CORPUS_AND_FRESH_DEMO_DECISION_REPLAY","baseline_sha256":native.sha(old),"candidate_sha256":digest,"corpus_receipt_sha256":corpus["sha256"],"corpus_profiles":len(corpus["observations"]),"corpus_cases":len(actual),"corpus_native_gates":sum(1+bool(x["alternative"]) for x in actual),"demo_receipts":{n:native.sha(demo/n) for n in ("baseline.json","breaking.json","resolution.json")},"demo_decisions":rows,"release_pin_changed":False,"original_receipts_rewritten":False,"candidate_full_corpus_reexecuted":False,"production_ready":False,"execution_authority":"NONE"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("released_core",type=P);p.add_argument("candidate_core",type=P);p.add_argument("candidate_sha256");p.add_argument("demo_evidence",type=P)
    a=p.parse_args()
    print(json.dumps(run(a.released_core,a.candidate_core,a.candidate_sha256,a.demo_evidence),sort_keys=True))
