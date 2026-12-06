#!/usr/bin/env python3
"""One-shot publication of the exact accepted R5 UAT artifact. No rebuild or overwrite."""
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import zipfile

REPO="vcdog/Xboard-Node"
SOURCE="vcdog/xboard-snell-extension"
BRANCH="release/m6.9-uat-r5-rc1"
TAG="m6.9-uat-r5-rc1"
PANEL="a178e38aee27ba7d95ee69fb25383dff8aa75222"
NODE="a474cfbcdd7fd87aecbd96eedbe9322fc56b6dd5"
CORE="2195fa289c26ed3c6fd2fe9a6a7a600aeca3b9c0"
UPSTREAM="e68fec50ef48d86f7666c5ff5e758f2a6e9fa313"
CLOSEOUT=47650868027
PACKAGE_RUN=47650868017
OUTER_ID=15988861110
OUTER_SHA="556285eaea84da71bfe98365406b68c7cd122c58bb5c7b91df30dc3ead819648"
ASSETS={
 "linux-amd64":(15988751028,"0bdba0732317fae1d43ce1f4b6577c5c7b41ca1a36d820000b5db25835e6d3f2",25848804),
 "linux-arm64":(15987999201,"f810e433263b4a001be6bca8e0cc4f5c1c6f67fc2049560aa407da1ba221e658",23664851),
}
RUNS={"ci.yml":47650868028,"snell-m5-dev2.yml":47650868008,"r4-machine-ui.yml":47650868007,
 "snell-m53-http-dev2.yml":47650868124,"snell-r5-managed.yml":47650868053,"snell-r5-candidate.yml":PACKAGE_RUN}
def need(x,msg):
    if not x: raise RuntimeError(msg)
def run(*args,**kw):
    return subprocess.run(args,check=True,timeout=240,**kw)
def api(path):
    return json.loads(subprocess.check_output(["gh","api","--method","GET",path],timeout=60))
def public_api(path):
    return json.loads(subprocess.check_output(["curl","-fsSL","--proto","=https","--retry","3",
        "https://api.github.com/"+path],timeout=90))
def digest(path):
    with path.open("rb") as stream: return hashlib.file_digest(stream,"sha256").hexdigest()
def name(arch): return f"xboard-node-snell-{arch}.zip"
def check_source():
    for workflow,rid in dict(RUNS,**{"snell-r5-closeout.yml":CLOSEOUT}).items():
        row=public_api(f"repos/{SOURCE}/actions/runs/{rid}")
        need(row["repository"]["full_name"]==SOURCE and row["head_sha"]==PANEL and
            row["path"]==".github/workflows/"+workflow and row["status"]=="completed" and row["conclusion"]=="success",
            "required CI evidence mismatch: "+workflow)
    row=public_api(f"repos/{SOURCE}/actions/artifacts/{OUTER_ID}")
    need(row["name"]=="xboard-snell-r5-ci-accepted-uat-unpublished" and not row["expired"] and
         row["digest"]=="sha256:"+OUTER_SHA and row["size_in_bytes"]==49468604 and
         row["workflow_run"]["id"]==CLOSEOUT and row["workflow_run"]["head_sha"]==PANEL,"wrong acceptance artifact")
def download_acceptance(path):
    url=f"https://api.github.com/repos/{SOURCE}/actions/artifacts/{OUTER_ID}/zip"
    result=subprocess.run(["curl","-fsSL","--proto","=https","--retry","2","--max-time","180",url,"-o",str(path)],timeout=200)
    if result.returncode:
        path.unlink(missing_ok=True)
        with path.open("xb") as f: run("gh","api","--method","GET",f"repos/{SOURCE}/actions/artifacts/{OUTER_ID}/zip",stdout=f)
    need(path.stat().st_size==49468604 and digest(path)==OUTER_SHA,"acceptance archive SHA256 mismatch")
def extract_and_verify(path,work):
    spec=importlib.util.spec_from_file_location("r5",pathlib.Path("accepted-panel/scripts/r5-ci-closeout.py").resolve())
    r5=importlib.util.module_from_spec(spec);spec.loader.exec_module(r5)
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        expected={name(a) for a in ASSETS}|{"r5-acceptance.json"}
        need(len(infos)==len(expected) and set(z.namelist())==expected,"unexpected acceptance archive contents")
        for i in infos:
            need(not i.is_dir() and not i.flag_bits&1 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),"unsafe acceptance archive entry")
        need(z.getinfo("r5-acceptance.json").file_size<=65536,"oversized evidence")
        evidence=json.loads(z.read("r5-acceptance.json"))
        for k,v in {"schema":1,"stage":"r5_exact_ci_accepted_uat_candidate","repository":SOURCE,
                    "branch":"feature/snell-m69-r5-consolidation","panel":PANEL,"node":NODE,"core":CORE,"upstream":UPSTREAM,
                    "ci_acceptance_verified":True,"arm64_ci_runtime_verified":True,
                    "live_uat_verified":False,"production_ready":False,"release_published":False}.items():
            need(evidence.get(k)==v,"acceptance mismatch: "+k)
        need(set(evidence["workflows"])==set(RUNS),"CI list mismatch")
        for k,rid in RUNS.items():
            r=evidence["workflows"][k]
            need(r["run_id"]==rid and r["head_sha"]==PANEL and r["status"]=="success" and len(r["job_ids"])==r5.WORKFLOWS[k],"CI evidence mismatch: "+k)
        need(set(evidence["artifacts"])==set(ASSETS),"architecture list mismatch")
        for arch,(aid,sha,size) in ASSETS.items():
            row=evidence["artifacts"][arch]
            need(row["id"]==aid and row["run_id"]==PACKAGE_RUN and row["sha256"]==sha and row["name"]==name(arch) and
                 all(row.get(k) is True for k in ("download_verified","payload_manifest_verified","elf_arch_verified")),"package evidence mismatch")
            need(z.getinfo(name(arch)).file_size==size,"package size mismatch")
            out=work/name(arch)
            with z.open(name(arch)) as s,out.open("xb") as d:
                while chunk:=s.read(1024*1024): d.write(chunk)
            r5.verify_package(out,arch,PANEL,NODE,CORE,PACKAGE_RUN,sha)
        (work/"r5-acceptance.json").write_bytes(z.read("r5-acceptance.json"))
    print("PASS same-SHA CI and exact accepted AMD64 / ARM64 release bytes",flush=True)
def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")==REPO and
         os.environ.get("GITHUB_REF_NAME")==BRANCH,"approved release branch only")
    need(subprocess.check_output(["git","-C","accepted-panel","rev-parse","HEAD"],text=True).strip()==PANEL,"panel checkout mismatch")
    need(api(f"repos/{REPO}/commits/{NODE}")["sha"]==NODE,"node commit mismatch")
    listing=api(f"repos/{REPO}/releases?per_page=100")
    need(len(listing)<100 and all(r["tag_name"]!=TAG for r in listing),"tag already has a release or release listing is incomplete")
    tags=subprocess.run(["git","ls-remote","--exit-code","--tags",f"https://github.com/{REPO}.git",f"refs/tags/{TAG}"],capture_output=True,text=True,timeout=60)
    need(tags.returncode==2,"tag already exists or tag lookup failed")
    check_source()
    with tempfile.TemporaryDirectory() as td:
        work=pathlib.Path(td);outer=work/"accepted.zip"
        download_acceptance(outer);extract_and_verify(outer,work)
        checks=work/"SHA256SUMS.txt"
        checks.write_text("".join(f"{v[1]}  {name(a)}\n" for a,v in ASSETS.items()))
        notes=work/"notes.md"
        notes.write_text(f"""R5 RC1 - isolated UAT prerelease only.

- Panel: `{PANEL}`
- Node: `{NODE}`
- Core: `{CORE}`
- Upstream XBoard: `{UPSTREAM}`
- Exact seven-workflow acceptance: https://github.com/{SOURCE}/actions/runs/{CLOSEOUT}
- Both archive bytes are unchanged from the accepted Actions artifacts. ARM64 native CI lifecycle passed.
- Native Machine, independent node service, ordinary subscription, group authorization, managed network and Shadow-TLS support.
- Live VPS UAT is NOT yet verified. Production readiness is NOT claimed. Do not deploy to production.
- UAT procedure: https://github.com/{SOURCE}/blob/{PANEL}/docs/DEV2-M6.9-R5-C7-LIVE-UAT.md
- The attached acceptance JSON is historical CI evidence recorded before publication, not a new live-environment certification.
""")
        release_data={"tag_name":TAG,"target_commitish":NODE,"name":"Snell R5 RC1 - UAT only",
            "body":notes.read_text(),"draft":True,"prerelease":True,"make_latest":"false"}
        request=work/"release-request.json";request.write_text(json.dumps(release_data))
        draft=json.loads(subprocess.check_output(["gh","api","--method","POST",f"repos/{REPO}/releases","--input",str(request)],timeout=90))
        rid=draft["id"]
        need(draft["draft"] and draft["prerelease"] and draft["tag_name"]==TAG and draft["target_commitish"]==NODE,"unexpected draft state")
        files=[work/name(a) for a in ASSETS]+[work/"r5-acceptance.json",checks]
        run("gh","release","upload",TAG,"--repo",REPO,*map(str,files))
        d=api(f"repos/{REPO}/releases/{rid}")
        need(d["draft"] and d["prerelease"] and d["tag_name"]==TAG and d["target_commitish"]==NODE,"draft changed")
        remote={a["name"]:a for a in d["assets"]}
        need(len(d["assets"])==len(files) and set(remote)=={p.name for p in files},"unexpected uploaded assets")
        for f in files:
            a=remote[f.name]
            need(a["state"]=="uploaded" and a["size"]==f.stat().st_size and a.get("digest")=="sha256:"+digest(f),"uploaded asset digest mismatch: "+f.name)
        patch=work/"publish.json";patch.write_text(json.dumps({"draft":False,"prerelease":True,"make_latest":"false"}))
        run("gh","api","--method","PATCH",f"repos/{REPO}/releases/{rid}","--input",str(patch),stdout=subprocess.DEVNULL)
        d=api(f"repos/{REPO}/releases/tags/{TAG}")
        need(not d["draft"] and d["prerelease"] and d["id"]==rid and d["target_commitish"]==NODE,"release publication verification failed")
        ref=api(f"repos/{REPO}/git/ref/tags/{TAG}")["object"]
        if ref["type"]=="tag": ref=api(f"repos/{REPO}/git/tags/{ref['sha']}")["object"]
        need(ref["type"]=="commit" and ref["sha"]==NODE,"tag commit mismatch")
        print("PASS published verified UAT prerelease:",d["html_url"],flush=True)
if __name__=="__main__":
    main()
