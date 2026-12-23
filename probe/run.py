import json, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from tests.ci import test_acceptance_scenarios as t
from tests.ci.acceptance_profiles import stage_analyzer, isolated_environment, completed_delivery_call
from scripts.ci.prepared_binary import ensure_binary
t.BINARY = Path(ensure_binary(ROOT) or t.BINARY)
work = Path(sys.argv[1]); ws = work / "ws"; state = work / "state"; state.mkdir(parents=True)
NS = 'xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:v8="http://v8.1c.ru/8.1/data/core" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" version="2.20"'
def put(p, s): p.parent.mkdir(parents=True, exist_ok=True); p.write_text(s, encoding="utf-8")
def obj(p, kind, props, children=""):
    put(p, f'<?xml version="1.0" encoding="UTF-8"?>\n<MetaDataObject {NS}>\n\t<{kind} uuid="{uuid.uuid5(uuid.NAMESPACE_URL, str(p))}">\n\t\t<Properties>\n{props}\n\t\t</Properties>\n{children}\t</{kind}>\n</MetaDataObject>\n')
def module(root, name, body):
    obj(root / f"CommonModules/{name}.xml", "CommonModule", f"<Name>{name}</Name><Global>false</Global><ClientManagedApplication>false</ClientManagedApplication><Server>true</Server><ExternalConnection>true</ExternalConnection><ClientOrdinaryApplication>false</ClientOrdinaryApplication><ServerCall>false</ServerCall><Privileged>false</Privileged><ReturnValuesReuse>DontUse</ReturnValuesReuse>")
    put(root / f"CommonModules/{name}/Ext/Module.bsl", body)
deps = len(sys.argv) > 2
put(ws / "v8project.yaml", "format: DESIGNER\nsource-set:\n  - name: main\n    type: CONFIGURATION\n    path: src/cf\n  - name: demo\n    type: EXTENSION\n    path: src/cfe/Demo\n" + ("    dependsOn: [main]\n" if deps else ""))
cf = ws / "src/cf"; ext = ws / "src/cfe/Demo"
obj(cf / "Configuration.xml", "Configuration", "<Name>Demo</Name><ScriptVariant>English</ScriptVariant><DefaultLanguage>Language.English</DefaultLanguage>",
    "\t\t<ChildObjects><Language>English</Language><CommonModule>Prices</CommonModule><CommonModule>Orders</CommonModule><CommonModule>Handlers</CommonModule><Catalog>Goods</Catalog><EventSubscription>GoodsBeforeWrite</EventSubscription><EventSubscription>GoodsOnWrite</EventSubscription><ScheduledJob>Recalc</ScheduledJob></ChildObjects>\n")
obj(cf / "Languages/English.xml", "Language", "<Name>English</Name><LanguageCode>en</LanguageCode>")
module(cf, "Prices", "Function PriceOf(Item) Export\n\tReturn 1;\nEndFunction\n")
module(cf, "Orders", "Procedure Fill() Export\n\tValue = Prices.PriceOf(Undefined);\nEndProcedure\n")
module(cf, "Handlers", "Procedure BeforeWriteGoods(Source, Cancel) Export\nEndProcedure\n\nProcedure OnWriteGoods(Source, Cancel) Export\nEndProcedure\n\nProcedure Recalc() Export\nEndProcedure\n")
obj(cf / "Catalogs/Goods.xml", "Catalog", "<Name>Goods</Name>")
for n, e, h in (("GoodsBeforeWrite", "BeforeWrite", "BeforeWriteGoods"), ("GoodsOnWrite", "OnWrite", "OnWriteGoods")):
    obj(cf / f"EventSubscriptions/{n}.xml", "EventSubscription", f"<Name>{n}</Name><Source><v8:Type>cfg:CatalogObject.Goods</v8:Type></Source><Event>{e}</Event><Handler>CommonModule.Handlers.{h}</Handler>")
obj(cf / "ScheduledJobs/Recalc.xml", "ScheduledJob", "<Name>Recalc</Name><MethodName>CommonModule.Handlers.Recalc</MethodName><Use>true</Use><Predefined>true</Predefined>")
obj(ext / "Configuration.xml", "Configuration", "<ObjectBelonging>Adopted</ObjectBelonging><Name>DemoExt</Name><ConfigurationExtensionPurpose>Customization</ConfigurationExtensionPurpose><NamePrefix>dx_</NamePrefix><ScriptVariant>English</ScriptVariant>", "\t\t<ChildObjects><CommonModule>dx_Discounts</CommonModule></ChildObjects>\n")
module(ext, "dx_Discounts", "Procedure Apply() Export\n\tValue = Prices.PriceOf(Undefined);\n\tHelper();\nEndProcedure\n\nProcedure Helper()\nEndProcedure\n")
plugin = stage_analyzer(work / "plugin")
server = t.DeliveredAcceptanceServer(ws, state, "2025-11-25", isolated_environment(plugin, state))
def ask(tool, args):
    for _ in range(40):
        r = t.tool_result(completed_delivery_call(server, tool, args, "probe")) or {}
        if ((r.get("data") or {}).get("props") or {}).get("callGraph") != "indexing": break
        time.sleep(2)
    print("PROBE", "deps" if deps else "plain", json.dumps(args, ensure_ascii=False), "=>", json.dumps({k: r.get(k) for k in ("ok", "data", "page", "diagnostics", "warnings") if r.get(k) not in (None, [])}, ensure_ascii=False)[:1900], flush=True)
try:
    for at in ("main:CommonModule.Orders.Method.Fill.Callee", "demo:CommonModule.dx_Discounts.Method.Apply.Callee", "main:CommonModule.Prices.Method.PriceOf.Caller"):
        ask("unica.view", {"at": at})
    if not deps:
        for at in ("main:EventSubscription", "main:ScheduledJob", "main:CommonModule.Handlers.Relations", "main:CommonModule.Handlers.Method.BeforeWriteGoods.Relations", "main:CommonModule.Handlers.Method.Recalc.Relations"):
            ask("unica.view", {"at": at})
        for q in ({"query": "Handlers.Recalc"}, {"query": "Recalc", "corpus": "names"}, {"corpus": "references", "at": "main:CommonModule.Handlers"}):
            ask("unica.search", q)
finally:
    server.close()
