"""broken.py <подмена> [код]: тот же scan.py на выпуске 0.18.0, но один вид ответа нарочно испорчен. Подмена none снимает эталон для сравнения, sweep - эталон с записью свойств.

Код возврата - код сканера. Если он верный, а испорченного не заметила именно та проверка, которая должна, - 9."""
import json
import os
import re
import signal
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path("tests/release_scan").resolve()))
import scan  # noqa: E402
from unicamap import finds, server, sweep  # noqa: E402
from unicamap.truth import Dump  # noqa: E402

VERSION = "0.18.0"
# подмена → проверка, которая обязана её заметить
CATCH = {
    "diff_bytes": r"write\..+\.diff", "diff_twice": r"write\..+\.diff", "diff_page": r"write\..+\.diff", "told": r"write\..+\.told", "effects": r"apply\.counts", "operations": r"apply\.counts",
    "kind_lost": r"node\.Configuration", "conf_value": r"node\.Configuration", "set_lost": r"view\.workspace", "handler": r"module\..+Form/Module\.facts", "length": r"part\..+\.type", "standard": r"node\.branches", "lines": r"view\.heads", "can_twice": r"view\.heads",
    "part_lost": r"search\.names\.Attribute\.whole", "ref_twice": r"search\.alien\.refs", "caller_twice": r"graph\..+\.extra", "tool_twice": r"tool\.twins", "op_twice": r"run\.list", "diag_twice": r"valid\..+", "same_defect": r"check\.(limit|cursor)",
    "page_empty": r"view\.(cursor|heads)", "page_total": r"view\.heads", "page_shape": r"view\.(cursor|heads)", "token_always": r"write\..+\.exec", "late": "", "token_once": "",
    "token_alive": r"write\..+\.exec", "wrote_lost": r"write\..+\.exec", **dict.fromkeys(("exec_count", "exec_mode", "exec_plan", "exec_at", "exec_changed", "plan_invalid"), r"apply\.counts"), "told_empty": r"write\..+\.told", "told_part": r"write\..+\.told",
    "field_empty": "", "support": r"node\..+", "daemon_dies": r"server\.daemon", "none": "", "sweep": "",
    "bad_flag": r"view\.heads", "refused": r"view\.heads", "changed_new": "", "fixed": "", "replayed": "", "warned": "", "match_lost": r"search\.names\.q\.оговор"}
# места, где операции записи оставляют битые ссылки (#3806)
LEFT = "ФормаДокумента, ПоКонтрагенту, ЗадачаИсполнителя, ВсеТипы, НетТакого"
new = {"новое": "x"}    # лишнее поле: повтор строки от этого не перестаёт быть повтором
seen: dict = {}


def once(key: str) -> bool:
    seen[key] = seen.get(key, 0) + 1
    return seen[key] == 1


def blank(v: object) -> None:
    """Поле, которого ни одна проверка не читает, во всех ответах пусто."""
    for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
        blank(x)
    if isinstance(v, dict) and "mutationCapability" in v:
        v["mutationCapability"] = ""


def whole(v: object) -> None:
    """Верный ответ: признаков, что показано не всё, больше нет."""
    for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
        whole(x)
    for k in ("incomplete", "unparsed", "rest") if isinstance(v, dict) else ():
        seen["fixed"] = seen.get("fixed", 0) + (k in v)
        v.pop(k, None)


def found(paths: list, items: list) -> None:
    """#2548 исправлена: у каждого файла есть адрес владельца."""
    where = seen.setdefault("where", {f"{root}/{f}": at for root, d in (("src", "main"), ("ext", "ext")) for f, at in finds.placed(Dump(server.REFERENCE / d, d)).items()})
    for p, i in zip(paths, items):
        if "code" in i and p in where:
            parts = where[p].split(":")[1].split(".")
            i.clear()
            i.update(at=where[p], kind=parts[-1 if len(parts) % 2 else -2])


def hurt(name: str, tool: str, args: dict, r: dict) -> None:
    """Испортить удачный ответ r на месте."""
    d, at = r.get("data"), str(args.get("at"))
    if not r.get("ok") or not isinstance(d, dict):
        return
    items = d.get("items") if tool == "view" and isinstance(d.get("items"), list) else []
    if tool == "diff" and "executionToken" in args and d.get("chunks"):
        c = d["chunks"][-1]
        if name == "diff_bytes" and len(c["content"]) > 1:
            c["content"] = c["content"][1:] + c["content"][0]
        if name == "diff_twice":
            d["chunks"].append({**c, **new})
        if name == "diff_page" and "cursor" in args:
            d["chunks"] = {"x": c}
    if tool == "apply":
        if name == "told" and "executionToken" in args and len(r.get("changed") or []) > 1:
            r["changed"] = [x for x in r["changed"] if ".Module." not in x["at"]]
            d.update({"effects": len(r["changed"])} if "effects" in d else {})
        if name == "effects" and "effects" in d:
            d["effects"] += 1
        if name == "operations" and "operationCount" in d:
            d["operationCount"] += 1
        if name == "exec_count" and "executionToken" in args:
            d["operationCount"] += 1
        if name == "exec_mode" and "executionToken" in args:
            d["mode"] = "preview"
        if name == "exec_plan" and "executionToken" in args:
            d["planHash"] = "0" * len(d["planHash"])
        if name == "exec_at" and "executionToken" in args:
            r["at"] = "main:Catalog.Нет"
        if name == "exec_changed" and "executionToken" in args and r.get("changed"):
            r["changed"][-1]["at"] = "main:Configuration" if r["changed"][-1]["at"] != "main:Configuration" else "main:Catalog.Склады"
        if name == "plan_invalid" and "ops" in args:
            d["validated"] = False
        # changed плана и исполнения портится одинаково: сверка с планом этого не заметит
        if name == "told_empty" and ("executionToken" in args and args["executionToken"] in seen.get("quiet", ()) or any(x.get("op") in ("subsystemOrder.set", "panels.set", "homePage.set") for x in args.get("ops") or [])):
            seen.setdefault("quiet", set()).add(d.get("executionToken"))
            r["changed"] = []
            d.update({"effects": 0} if "effects" in d else {})
        if name == "told_part" and r.get("changed") and r["changed"][0]["at"].count(".") == 1:
            r["changed"][0]["at"] += ".Form.Нет"
        if name == "changed_new" and r.get("changed"):    # верный ответ: в строках новое поле, у плана и исполнения своё
            seen[name] = seen.get(name, 0) + 1
            for x in r["changed"]:
                x["новое"] = seen[name]
        if name == "replayed" and "executionToken" in args:    # верный ответ на повтор: сказано, что он повтор, и нового изменения нет
            if args["executionToken"] in seen.setdefault("spent", set()):
                d.update(mode="alreadyApplied", replayed=True, effects=0)
                r.pop("changed", None)
            seen["spent"].add(args["executionToken"])
        if name == "warned" and "ops" in args:    # верный ответ: план называет каждое место, где останется битая ссылка
            r["warnings"] = [*(r.get("warnings") or []), f"останутся ссылки: {LEFT}"]
    if name == "match_lost" and tool == "search" and "match" in args and d.get("matches"):    # отбор только по имени не сработал: есть строка, найденная по пути
        d["matches"][-1]["reason"] = "address"
    if name == "fixed":
        whole(d)
        if tool == "resolve" and "paths" in args:
            found(args["paths"], d["items"])
    if name == "bad_flag" and tool in ("view", "search", "resolve", "diff", "check"):
        r["_bad"] = True
    if name == "refused" and (tool == "resolve" and "paths" in args or tool == "search" and args.get("corpus") == "references"):
        r.update(ok=False, _bad=True)
    if name == "field_empty" and tool == "view":
        blank(d)
    if name == "support" and isinstance((d.get("props") or {}).get("support"), dict):
        d["props"]["support"]["editable"] = False
    if at == "main:Configuration" and tool == "view":
        if name == "kind_lost":
            d["branches"] = [b for b in d["branches"] if b["at"] != "main:Catalog"]
        if name == "conf_value":
            d["props"]["properties"]["windowsOpenVariant"] = "x"
    if name == "set_lost" and "sourceSets" in d:
        d["sourceSets"].pop()
    if name == "handler" and at.endswith(".Module.Form.Method"):
        for i in items:
            i["props"].pop("handles", None)
            i["branches"] = [b for b in i.get("branches") or [] if not b["at"].endswith(".Binding")]
    if name == "length" and tool == "view":
        for x in [d, *items]:
            t = (x.get("props") or {}).get("type")
            for v in t["variants"] if isinstance(t, dict) else []:
                v.update({k: v[k] + 1 for k in ("length", "digits") if k in v})
    if name == "standard" and tool == "view":
        d["branches"] = [b for b in d.get("branches") or [] if not str(b.get("at")).endswith(".StandardAttribute")]
    if name == "lines" and "lines" in (d.get("props") or {}):
        d["props"]["lines"]["to"] += 1
    if name == "can_twice" and tool == "view" and d.get("can"):
        d["can"].append({**d["can"][0], **new})
    if name == "part_lost" and tool == "search" and args.get("corpus") == "names":
        d["matches"] = [m for m in d["matches"] if m["at"] != "main:Document.ЗаказПокупателя.Attribute.Контрагент"]
    if name == "ref_twice" and tool == "search" and args.get("corpus") == "references" and d.get("matches"):
        d["matches"].append({**d["matches"][0], **new})
    if name == "caller_twice" and at.endswith(".Caller") and items:
        items.append({**items[0], **new})
        d["total"] = d.get("total", 0) + 1
    if name == "op_twice" and tool == "run" and d.get("operations"):
        d["operations"].append({**d["operations"][0], **new})
    if tool == "check" and len(d.get("diagnostics") or []) > 1 and name in ("diag_twice", "same_defect"):
        d["diagnostics"][-1] = {**d["diagnostics"][0], **new}
    if tool == "view" and "cursor" in args and items:
        if name == "page_empty":
            d["items"] = []
        if name == "page_total":
            d["total"] = d.get("total", 0) + 1
        if name == "page_shape":
            d["items"] = {"0": items[0]}


LOST = {"ok": False, "summary": "executionToken is unavailable in this workspace actor; request a fresh plan with apply(at, ops)", "diagnostics": [{"code": "bad_value"}], "_bad": True, "_text": "", "_both": True}


def main(name: str, want: int) -> int:
    base, out = Path("out") / ("sweep" if name in ("sweep", "late") else "none"), Path("out") / name
    if base.name == "none":    # запись свойств и параметров длится дольше всего остального, а нужна только двум подменам
        for f in ("props", "members"):
            def skipped(*_: object) -> None:
                pass
            skipped.__name__ = f
            setattr(sweep, f, skipped)
    S = server.Server
    call, ask, rpc = S.call, S.ask, S.rpc

    def spoiled(self, tool: str, args: dict, timeout: float = 90) -> dict:
        if name == "daemon_dies" and tool == "diff" and "executionToken" in args and once("daemon"):
            self.watch()
            call(self, "view", {}, timeout)    # упавшим считается демон, при котором уже приходили ответы
            self.watch()
            for pid in server.daemons(self.home):
                os.kill(pid, signal.SIGABRT)
        if "executionToken" in args and (name == "token_always" or name == "token_once" and tool == "diff" and once("token")):
            return dict(LOST)
        if name == "token_alive" and tool == "apply" and args.get("executionToken") in seen.get("read", ()):
            return dict(LOST)    # демон жив, а план после diff забыл
        r = call(self, tool, args, timeout)
        if name == "token_alive" and tool == "diff" and "executionToken" in args:
            seen.setdefault("read", set()).add(args["executionToken"])
        if name == "wrote_lost" and tool == "apply" and "executionToken" in args and r.get("ok"):
            return dict(LOST)    # файлы записаны, а ответ говорит, что плана нет
        hurt(name, tool, args, r)
        return r

    def slow(self, tool: str, args: dict, timeout: float = 90) -> dict:
        """Запись одного свойства уходит в фон и не кончается, пока её не отменят."""
        if tool == "apply" and "FoldersOnTop" in json.dumps(args) or args.get("taskId") == "late":
            seen["cancelled"] = seen.get("cancelled", False) or tool == "task.cancel"
            if seen["cancelled"] and tool == "task.result":
                seen["cancelled"] = False
                return {"ok": False, "summary": "Task was cancelled", "diagnostics": [{"code": "task_cancelled"}], "_bad": True, "_text": ""}
            return {"ok": True, "summary": "Task is still working", "data": {"task": {"taskId": "late", "status": "working"}}, "_bad": False, "_text": ""}
        return ask(self, tool, args, timeout)

    def listed(self, method: str, params: dict | None = None, timeout: float = 90) -> dict:
        r = rpc(self, method, params, timeout)
        if name == "tool_twice" and method == "tools/list":
            r["result"]["tools"].append({**r["result"]["tools"][0], **new})
        return r
    S.call, S.rpc = spoiled, listed
    if name == "late":
        S.ask = slow
    sys.argv = ["scan.py", "--release", VERSION, "--baseline", "no" if name == base.name else str(base / VERSION / "report.json"), "--out", str(out)]
    code = scan.main()
    if name == base.name or code != want:
        return code
    was, now = ({c["id"]: c for c in json.loads((p / VERSION / "report.json").read_text(encoding="utf-8"))["checks"]} for p in (base, out))
    fell = sorted(i for i, c in now.items() if c["status"] != "pass" and was.get(i, {}).get("status") == "pass")
    print(f"ПОДМЕНА {name}: заметили {len(fell)}: {', '.join(fell[:12])}", flush=True)
    said = (out / VERSION / "summary.txt").read_text(encoding="utf-8")
    if name == "token_once":    # токен забыл живой демон: план не строится заново, сбой был в одном прогоне из двух
        return code if re.search(r"Нестабильно.+write\.\S+\.diff", said) else 9
    if name == "field_empty":
        return code if re.search(r"mutationCapability.*пусто", said) else 9
    if name == "changed_new":
        return code if seen.get(name, 0) > 100 else 9
    if name in ("fixed", "replayed", "warned"):    # исправленная ошибка: проверка позеленела, остановок нет
        good = {"fixed": ("resolve.file.Roles/Менеджер/Ext/Rights.xml",), "replayed": ("outside.twice",), "warned": ("write.attribute.set.2.whole", "write.attribute.remove.2", "write.dimension.set.2.whole", "write.enumValue.remove.2")}[name]
        return code if not fell and seen.get(name, 1) and all(was[i]["status"] == "fail" and now[i]["status"] == "pass" for i in good) else 9
    if name == "late":
        return code if {now[i]["cause"] for i in fell} == {"no-answer"} and any(i.endswith(".only") for i in fell) and any(i.endswith(".seen") for i in fell) else 9
    return code if not CATCH[name] or any(re.fullmatch(CATCH[name], i) for i in fell) else 9


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 0))
