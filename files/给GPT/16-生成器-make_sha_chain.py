# -*- coding: utf-8 -*-
"""make_sha_chain.py — regenerate the v1.3 DRAFT SHA binding chain in GPT128 §6.2 order:
scripts -> v13-script-sha256.txt -> taskbook (patch_v13.py, embeds script + manifest SHAs) -> v13-version-binding.json
-> authorization draft (embeds taskbook/scripts/manifest/binding SHAs). Draft only: never freezes, never authorizes."""
import hashlib, json, pathlib, re, subprocess, sys
sys.stdout.reconfigure(encoding="utf-8")
ROOT = pathlib.Path(r"D:/desk-top/NVIDIA DGX Spark黑客松")
ARENA = ROOT / "假期计划/阿里云Agent攻防挑战赛"
EV = ROOT / "ic27-tmp/g3-r3-20270101"
HERE = pathlib.Path(__file__).parent
TB = ARENA / "外部Docker试跑-阶段B-G3-第2题FlagCommand单题任务书-v1.3-草案-20270101.md"
AUTH = ARENA / "G3-r3-S06续执行授权文本-草案-20270101.md"
SHA_SET = EV / "00-precheck/v13-script-sha256.txt"
BIND = EV / "00-precheck/v13-version-binding.json"
RULE = EV / "00-precheck/v13-entitlement-evidence-rule.json"
SCRIPTS = ["g3_driver_v13.py", "g3_build_v13.sh", "g3_s06_precheck_v13.sh"]

def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()

# 1. manifest (relative to EV; LF only)
man = "".join("%s  scripts/%s\n" % (sha(EV / "scripts" / f), f) for f in SCRIPTS)
SHA_SET.write_bytes(man.encode("utf-8"))
print("manifest", sha(SHA_SET))

# 2. taskbook
old_tb = sha(TB) if TB.exists() else None
r = subprocess.run([sys.executable, "-X", "utf8", str(HERE / "patch_v13.py")], capture_output=True, cwd=str(HERE))
print(r.stdout.decode("utf-8", "replace").strip()[-300:])
assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
new_tb = sha(TB)

# 3. binding
bind = json.loads(BIND.read_text(encoding="utf-8"))
for f in SCRIPTS:
    bind["scripts"][f]["sha256"] = sha(EV / "scripts" / f)
bind["script_manifest"]["sha256"] = sha(SHA_SET)
bind["entitlement_evidence_rule"]["sha256"] = sha(RULE)
bind["new_taskbook_sha256"] = new_tb
bind["keepalive_identity_record"] = {
    "pid": 474, "cmdline": "sleep 14400", "starttime_ticks_field22": 442, "ppid": 322,
    "ppid_note": "322 = /init of the launching wsl.exe session; 1 accepted if reparented after that /init exits (recorded)",
    "recorded_readonly": "2027-01-01T16:50:36+08:00", "start_wall_clock": "2027-01-01T15:03:38+08:00", "expires": "2027-01-01T19:03:38+08:00",
    "min_remaining_s": 10920, "no_renew_no_restart": True}
for g in ("GPT建议129 (rev2 targeted fix: P0-1/P0-2/P0-3 + P1-1..P1-8; draft resubmitted, not frozen)"):
    if not any(x.startswith(g.split(" ")[0]) for x in bind.get("gpt_rulings", [])): bind.setdefault("gpt_rulings", []).append(g)
raw = BIND.read_text(encoding="utf-8")
indent = 1 if raw.startswith('{\n "') else 2
BIND.write_bytes((json.dumps(bind, ensure_ascii=False, indent=indent) + "\n").encode("utf-8"))
new_bind = sha(BIND)
print("binding", new_bind, "indent", indent)

# 4. authorization draft: rewrite each binding-table row by its label (order-independent; exactly one row per label)
a = AUTH.read_text(encoding="utf-8")
a2 = a
rows = {
    "v1.3 任务书 SHA-256": new_tb,
    "`g3_driver_v13.py` SHA-256": bind["scripts"]["g3_driver_v13.py"]["sha256"],
    "`g3_build_v13.sh` SHA-256": bind["scripts"]["g3_build_v13.sh"]["sha256"],
    "`g3_s06_precheck_v13.sh` SHA-256": bind["scripts"]["g3_s06_precheck_v13.sh"]["sha256"],
    "`v13-script-sha256.txt` SHA-256": bind["script_manifest"]["sha256"],
    "`v13-version-binding.json` SHA-256": new_bind,
    "`v13-entitlement-evidence-rule.json` SHA-256": bind["entitlement_evidence_rule"]["sha256"],
}
for label, val in rows.items():
    pat = re.compile(r"(\| " + re.escape(label) + r" \| `)[0-9a-f]{64}(`)")
    n = len(pat.findall(a2))
    if n == 0 and label.startswith("`v13-entitlement"):
        continue  # row not present in this draft; binding still carries it
    assert n == 1, (label, n)
    a2 = pat.sub(lambda m: m.group(1) + val + m.group(2), a2)
if a2 != a:
    AUTH.write_bytes(a2.encode("utf-8"))
print("auth", sha(AUTH), "changed", a2 != a)
print("TASKBOOK", new_tb, TB.stat().st_size)
for f in SCRIPTS: print(f, bind["scripts"][f]["sha256"])
print("SUMMARY", json.dumps({"taskbook": new_tb, "manifest": sha(SHA_SET), "binding": new_bind, "auth": sha(AUTH)}))
