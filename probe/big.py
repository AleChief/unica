import json, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from tests.ci import test_acceptance_scenarios as t
from tests.ci.acceptance_profiles import stage_analyzer, isolated_environment, completed_delivery_call
t.BINARY = ROOT / "target/debug/unica"
work = Path(sys.argv[1]); ws = work / "ws"; state = work / "state"; state.mkdir(parents=True)
NS = 'xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:v8="http://v8.1c.ru/8.1/data/core" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" version="2.20"'
def put(p, s): p.parent.mkdir(parents=True, exist_ok=True); p.write_text(s, encoding="utf-8")
def obj(p, kind, props, children=""):
    put(p, f'<?xml version="1.0" encoding="UTF-8"?>\n<MetaDataObject {NS}>\n\t<{kind} uuid="{uuid.uuid5(uuid.NAMESPACE_URL, str(p))}">\n\t\t<Properties>\n{props}\n\t\t</Properties>\n{children}\t</{kind}>\n</MetaDataObject>\n')
def module(root, name, body):
    obj(root / f"CommonModules/{name}.xml", "CommonModule", f"<Name>{name}</Name><Global>false</Global><ClientManagedApplication>false</ClientManagedApplication><Server>true</Server><ExternalConnection>true</ExternalConnection><ClientOrdinaryApplication>false</ClientOrdinaryApplication><ServerCall>false</ServerCall><Privileged>false</Privileged><ReturnValuesReuse>DontUse</ReturnValuesReuse>")
    put(root / f"CommonModules/{name}/Ext/Module.bsl", body)

N = int(sys.argv[2]); FORMS = int(sys.argv[3]); KINDS = {"Catalog": "Catalogs", "Enum": "Enums", "Report": "Reports", "DataProcessor": "DataProcessors", "Constant": "Constants", "Document": "Documents"}
deps = False
put(ws / "v8project.yaml", "format: DESIGNER\nsource-set:\n  - name: main\n    type: CONFIGURATION\n    path: src/cf\n")
cf = ws / "src/cf"
fill = [(list(KINDS)[i % 6], f"FillerObjectWithQuiteLongTechnicalName{i:06d}") for i in range(N)]
reg = "".join(f"<{k}>{n}</{k}>" for k, n in fill)
obj(cf / "Configuration.xml", "Configuration", "<Name>Demo</Name><ScriptVariant>English</ScriptVariant><DefaultLanguage>Language.English</DefaultLanguage>",
    f"\t\t<ChildObjects><Language>English</Language><CommonModule>Prices</CommonModule><CommonModule>Orders</CommonModule><Catalog>Goods</Catalog>{reg}</ChildObjects>\n")
obj(cf / "Languages/English.xml", "Language", "<Name>English</Name><LanguageCode>en</LanguageCode>")
module(cf, "Prices", "Function PriceOf(Item) Export\n\tReturn 1;\nEndFunction\n\nFunction Discount(Item) Export\n\tReturn 1;\nEndFunction\n\nFunction Popular(Item) Export\n\tReturn 1;\nEndFunction\n")
module(cf, "Orders", "Procedure Fill() Export\n\tValue = Prices.PriceOf(Undefined);\n\tValue = Prices.Discount(Undefined);\nEndProcedure\n")
obj(cf / "Catalogs/Goods.xml", "Catalog", "<Name>Goods</Name>", "\t\t<ChildObjects><Form>ItemForm</Form></ChildObjects>\n")
obj(cf / "Catalogs/Goods/Forms/ItemForm.xml", "Form", "<Name>ItemForm</Name><FormType>Managed</FormType>")
put(cf / "Catalogs/Goods/Forms/ItemForm/Ext/Form.xml", '<?xml version="1.0" encoding="UTF-8"?>\n<Form xmlns="http://v8.1c.ru/8.3/xcf/logform" version="2.20"/>\n')
put(cf / "Catalogs/Goods/Forms/ItemForm/Ext/Form/Module.bsl", "&AtServer\nProcedure OnCreateAtServer(Cancel, StandardProcessing)\n\tValue = Prices.Discount(Undefined);\nEndProcedure\n")
forms = [n for k, n in fill if k == "Catalog"][:FORMS]
with_form = set(forms)
for n in forms:
    obj(cf / f"Catalogs/{n}/Forms/ItemForm.xml", "Form", "<Name>ItemForm</Name><FormType>Managed</FormType>")
    put(cf / f"Catalogs/{n}/Forms/ItemForm/Ext/Form.xml", '<?xml version="1.0" encoding="UTF-8"?>\n<Form xmlns="http://v8.1c.ru/8.3/xcf/logform" version="2.20"/>\n')
    put(cf / f"Catalogs/{n}/Forms/ItemForm/Ext/Form/Module.bsl", "&AtServer\nProcedure OnCreateAtServer(Cancel, StandardProcessing)\n\tValue = Prices.Popular(Undefined);\nEndProcedure\n")
for k, n in fill:
    obj(cf / f"{KINDS[k]}/{n}.xml", k, f"<Name>{n}</Name><Synonym><v8:item><v8:lang>en</v8:lang><v8:content>Synonym of the filler object number {n} with a readable title for people</v8:content></v8:item></Synonym>", "\t\t<ChildObjects><Form>ItemForm</Form></ChildObjects>\n" if n in with_form else "")
plugin = stage_analyzer(work / "plugin")
server = t.DeliveredAcceptanceServer(ws, state, "2025-11-25", {**isolated_environment(plugin, state), "BSL_MCP_IDLE_TTL_SECS": "900", "BSL_MCP_ORPHAN_GRACE_SECS": "900"})
def ask(tool, args):
    for _ in range(40):
        r = t.tool_result(completed_delivery_call(server, tool, args, "probe")) or {}
        if ((r.get("data") or {}).get("props") or {}).get("callGraph") != "indexing": break
        time.sleep(2)
    print("PROBE", "deps" if deps else "plain", json.dumps(args, ensure_ascii=False), "=>", json.dumps({k: r.get(k) for k in ("ok", "data", "page", "diagnostics", "warnings") if r.get(k) not in (None, [])}, ensure_ascii=False)[:1900], flush=True)

def finish(tool, args):
    end = time.monotonic() + 600
    while time.monotonic() < end:
        r = t.tool_result(server.call(tool, args, "probe", timeout=600)) or {}
        task = (r.get("data") or {}).get("task")
        if not task or not r.get("ok"): return r
        tool, args = "unica.task.result", {"taskId": task["taskId"], "waitMs": 7000}
    return {"summary": "probe gave up after 600 s"}
def ask(at):
    for _ in range(200):
        start = time.monotonic()
        r = finish("unica.view", {"at": at})
        spent = time.monotonic() - start
        if ((r.get("data") or {}).get("props") or {}).get("callGraph") != "indexing": break
        time.sleep(2)
    print("PROBE big", N, FORMS, at, f"{spent:.1f}s =>", json.dumps({k: r.get(k) for k in ("ok", "summary", "data", "diagnostics", "warnings") if r.get(k) not in (None, [])}, ensure_ascii=False)[:420], flush=True)
try:
    names = ["main:CommonModule.Prices.Method.PriceOf.Caller", "main:CommonModule.Prices.Method.Discount.Caller", "main:Catalog.Goods.Form.ItemForm.Module.Form.Method.OnCreateAtServer.Callee"]
    for at in names + ["main:CommonModule.Prices.Method.Popular.Caller"] * (3 if FORMS else 0):
        ask(at)
finally:
    server.close()
