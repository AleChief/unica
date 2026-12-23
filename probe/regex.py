import json, os, subprocess, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from tests.ci import test_acceptance_scenarios as t
from tests.ci.acceptance_profiles import isolated_environment
t.BINARY = ROOT / "target/release" / ("unica.exe" if os.name == "nt" else "unica")
work = Path(sys.argv[1]).resolve(); N = int(sys.argv[2]); in_git = sys.argv[3] == "git"
ws = work / "ws"; state = work / "state"; state.mkdir(parents=True); cf = ws / "src/cf"
NS = 'xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.20"'
def put(p, s): p.parent.mkdir(parents=True, exist_ok=True); p.write_text(s, encoding="utf-8", newline="\n")
put(ws / "v8project.yaml", "format: DESIGNER\nsource-set:\n  - name: main\n    type: CONFIGURATION\n    path: src/cf\n")
names = [f"SampleModule{i:05d}" for i in range(N)]
put(cf / "Configuration.xml", f'<MetaDataObject {NS}><Configuration uuid="{uuid.uuid4()}"><Properties><Name>Demo</Name></Properties><ChildObjects>' + "".join(f"<CommonModule>{n}</CommonModule>" for n in names) + "</ChildObjects></Configuration></MetaDataObject>")
filler = "".join(f"\n// Block {k}\nFunction Block{k}(Item)\n\tResult = Item + {k};\n\tReturn Result;\nEndFunction\n" for k in range(180))
for i, n in enumerate(names):
    put(cf / f"CommonModules/{n}.xml", f'<MetaDataObject {NS}><CommonModule uuid="{uuid.uuid4()}"><Properties><Name>{n}</Name></Properties></CommonModule></MetaDataObject>')
    put(cf / f"CommonModules/{n}/Ext/Module.bsl", filler + (f"\nProcedure RecalcStock() Export\nEndProcedure\n" if i % 800 == 0 else ""))
if in_git:
    for a in (["init", "-q"], ["config", "core.autocrlf", "false"], ["add", "-A"], ["-c", "user.name=p", "-c", "user.email=p@example.com", "commit", "-qm", "sample"]):
        subprocess.run(["git", *a], cwd=ws, check=True)
plugin = ROOT / "plugins/unica"
server = t.DeliveredAcceptanceServer(ws, state, "2025-11-25", isolated_environment(plugin, state))
def finish(args):
    start = time.monotonic(); tool = "unica.search"
    while time.monotonic() - start < 900:
        r = t.tool_result(server.call(tool, args, "probe", timeout=900)) or {}
        task = (r.get("data") or {}).get("task")
        if not task or not r.get("ok"): return r, time.monotonic() - start
        tool, args = "unica.task.result", {"taskId": task["taskId"], "waitMs": 7000}
    return {"summary": "gave up"}, time.monotonic() - start
try:
    finish({"query": "NothingLikeThis"})
    simple = [{"query": "RecalcStock"}, {"query": "RecalcStock", "ignoreCase": True}, {"query": "RecalcStock", "regex": True}, {"query": r"Recalc\w+\(", "regex": True}, {"query": r"recalc\w+\(", "regex": True, "ignoreCase": True}, {"query": r"^\s*Procedure\s+(Recalc|Absent)\w*", "regex": True}, {"query": r"Missing\w+|Recalc\w+", "regex": True}]
    broad = [{"query": r"\w+\(", "regex": True}, {"query": r"\w+\s*=\s*Item", "regex": True}, {"query": r"\d+;", "regex": True}, {"query": r"^\w+17\d", "regex": True}, {"query": r"\w\d\d$", "regex": True}]
    for args in simple * 3 + broad * 2:
            r, spent = finish(dict(args)); d = r.get("data") or {}
            print("PROBE", os.name, os.environ.get("SIDE"), sys.argv[3], json.dumps(args), f"{spent:.1f}s ok={r.get('ok')} matches={(d.get('totals') or {}).get('matches')} files={(d.get('totals') or {}).get('files')} {r.get('summary') if not r.get('ok') else ''}", flush=True)
finally:
    server.close()
