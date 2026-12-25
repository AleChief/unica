"""Учёт проверок: что спросили, что ожидали, что пришло."""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import re
import threading
import time
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .release import ENGINES, Plugin
from .server import Down, Server, crashed, panics, starved, unheard
from .units import table_of

AREAS = {"tool": "Инструмент", "param": "Параметр", "answer": "Формирование ответа", "write": "Запись", "index": "Индекс", "contract": "Протокол", "source": "Самопроверка"}
# Списки того, чего не хватило, предупреждения и подсказки: пустой - хороший знак, поэтому их состав не сравнивается.
SHORTAGE = re.compile(r"(?i)(warnings|hints?|limits|diagnostics|errors|next|missing\w*|unresolved\w*|skipped\w*)$")


def hide(text: str) -> str:
    """Без путей этой машины: ответы попадают в карту и в тексты issue."""
    text = re.sub(r'(?<=")(?:[A-Za-z]:|/)[^"\n]*?unica-map-\w+(?:[/\\]+[\w-]+)?', "~", text)    # в кавычках путь может быть с пробелами
    # дальше слово берётся только с начала: из середины длинного слова поиск начинался бы на каждом знаке
    text = re.sub(r"(?<![^\s\"'`(<>])[^\s\"'`(<>]*unica-map-\w+(?:[/\\]+[\w-]+)?", "~", text)
    return re.sub(r"(?<![^\s\"'`(<>])[^\s\"'`(<>]*[/\\]unica-\d+\.\d+\.\d+[/\\]", "…/", text)


def norm(text: str) -> str:
    """То, что меняется от запуска к запуску: токены, номера заданий, время."""
    text = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<uuid>", hide(text))
    text = re.sub(r"\b[a-z]{2,3}\d\.[0-9a-f]{16,}[\w.]*", "<cursor>", text)
    text = re.sub(r"\b[0-9a-f]{40,}\b", "<hash>", text)
    return re.sub(r'("(?:\w*EpochMs|graphRevision|durationMs|elapsedMs|generation)": )\d+', r"\g<1>0", text)


def show(r: dict[str, Any], limit: int = 1500) -> str:
    """Ответ для отчёта: у отказа - причина, у удачи - данные."""
    v = {k: x for k, x in r.items() if not k.startswith("_") and k != "next"}
    if r.get("ok") is False:
        v = {"ok": False, "summary": r.get("summary"), "diagnostics": [{k: d.get(k) for k in ("code", "outcome", "detailCode") if d.get(k)} for d in r.get("diagnostics") or []]}
    text = json.dumps(v, ensure_ascii=False)
    if r.get("ok") and "structuredContent" not in r and r.get("_text") and "\n" in r["_text"]:
        text = r["_text"]
    return norm(text)[:limit]


class Call:
    def __init__(self, tool: str, args: dict[str, Any], r: dict[str, Any]):
        self.tool, self.args, self.r = tool, args, r
        self.ok = bool(r.get("ok"))
        self.data: dict[str, Any] = r.get("data") if isinstance(r.get("data"), dict) else {}

    @property
    def code(self) -> str:
        return next((d.get("code", "") for d in self.r.get("diagnostics") or []), "")

    def says(self, what: str) -> bool:
        """Отказ по делу: назвал то, из-за чего отказал. «Внутренняя ошибка» - тоже отказ, но не тот, которого ждут."""
        return not self.ok and bool(re.search(what, f"{self.r.get('summary')}{self.r.get('diagnostics')}"))


def fields(o: Any, at: str = "") -> set[str]:
    """Пути полей ответа: matches[].line. Ключ, который сам данные (имя объекта или файла), записан как «*».

    Непустой список отмечен как matches[]: список, который опустел везде, - такая же пропажа, как пропавшее поле."""
    if isinstance(o, list):
        return {p for v in o for p in fields(v, at + "[]")} | ({at + "[]"} if o else set())
    out: set[str] = set()
    if isinstance(o, dict):
        for k, v in o.items():
            p = (at + "." if at else "") + (k if re.fullmatch(r"[A-Za-z_]\w*", k, re.A) else "*")
            out |= set() if SHORTAGE.search(p) else {p} | fields(v, p)
    return out


def shape(r: dict[str, Any]) -> set[str] | None:
    """Из чего состоит удачный ответ. None - ответа нет или это отказ."""
    if not r.get("ok"):
        return None
    return fields({k: v for k, v in r.items() if not k.startswith("_")}) | ({"текст"} if (r.get("_text") or "").strip() else set())


def passed(args: dict[str, Any]) -> list[tuple[str, Any]]:
    """Параметры операции и их значения: из items, values или прямо из args."""
    out = [(k, v) for k, v in args.items() if k not in ("items", "values", "at")]
    return out + [(k, v) for x in [args.get("values") or {}, *(args.get("items") or [])] if isinstance(x, dict) for k, v in x.items()]


def given(tool: str, args: dict[str, Any]) -> Iterator[tuple[str, str, str]]:
    """Строки, переданные в вызове: (инструмент или операция, параметр, значение). «нет» - заведомо неверное значение из проверок отказа."""
    rows = [(tool, passed(args))]
    if tool == "run":
        rows.append((f"run {args.get('op')}", passed(args.get("args") or {})))
    for o in args.get("ops") or [] if tool == "apply" else []:
        op, a = str(o.get("op")), o.get("args") or {}
        kind = str(a.get("at") or args.get("at")).split(":")[-1].split(".")[0]
        rows.append((f"{op} {kind}" if op == "props.set" else op, passed(a)))
        rows += [(f"{op} {x.get('type')}", list(x.items())) for x in a.get("items") or [] if op == "item.add"]
    for unit, pairs in rows:
        for p, v in pairs:
            deep = [v] if p not in ("cursor", "executionToken") else []
            for x in deep:    # значения бывают и в списке, и в списке списков
                if isinstance(x, list):
                    deep += x
                elif isinstance(x, str) and x != "нет":
                    yield unit, p, x


KINDS = {"CommonModule": "Module", "CommonForm": "Form"}    # эти объекты unica называет и видом содержимого


def misnamed(tool: str, args: dict[str, Any], d: dict[str, Any]) -> str:
    """Чем заголовок ответа расходится с вопросом: назван другой узел, другой вид узла или поиска."""
    if tool == "search":
        want = args["corpus"] if args.get("corpus", "text") != "text" else "regex" if args.get("regex") else "literal"
        return "" if "role" in args or d.get("mode") == want else f"поиск {json.dumps(args, ensure_ascii=False)[:120]}: mode {d.get('mode')}"
    at = args.get("at")
    if not isinstance(at, str) or ".Can." in at or not (m := re.match(r"\w+:([A-Za-z].*?)(#.*)?$", at)):
        return ""
    p = m[1].split(".")
    p = p[1:] if p[0] == "Configuration" and len(p) > 1 else p
    kind = p[-1] if len(p) % 2 else p[-2]
    if d.get("at") != at or d.get("kind") not in (kind, KINDS.get(kind, kind)):
        return f"{at}: в ответе {d.get('at')} ({d.get('kind')})"
    if ("total" in d or kind == "Body") and d.get("title") not in (kind, kind + "s"):
        return f"{at}: заголовок {d.get('title')!r}"
    return "" if d.get("offset", 0) == 0 or {"offset", "from", "cursor"} & args.keys() else f"{at}: первая страница с offset {d['offset']}"


def label(tool: str, args: dict[str, Any]) -> str:
    """Имя вызова, одинаковое в разных прогонах."""
    text = f"{tool} {norm(json.dumps(args, ensure_ascii=False))}"
    return text if len(text) <= 100 else f"{text[:80]}… {hashlib.sha256(text.encode()).hexdigest()[:8]}"


class Lab:
    def __init__(self, known: list[dict[str, Any]]):
        self.s: Server = None    # основной сервер, его выгрузку никто не меняет
        self.known, self.checks, self.count, self.snap, self.lock = known, [], 0, {}, threading.Lock()
        self.schema: dict[str, dict[str, Any]] = {}
        self.hints: list[tuple[str, dict, str]] = []
        self.heads: dict[str, str] = {}    # спрошенный адрес → чем заголовок ответа с ним расходится
        self.next_keys: dict[str, str] = {}
        self.shapes: dict[str, tuple[str, set[str] | None]] = {}    # вызов → инструмент и состав ответа
        self.took: dict[str, dict[str, set[str]]] = {}    # инструмент или операция → параметр → строки, принятые в удачных вызовах
        self.effects: set[tuple[str, str]] = set()    # параметры, действие которых видно в файлах
        self.done: set[str] = set()    # проверки, которые дошли до конца
        self.servers: list[tuple[str, Server]] = []
        self.fallen: list[str] = []    # процессы, которые упали или зависли
        self.lost: list[str] = []    # демоны, которые пропали сами
        self.exits: list[str] = []    # серверы, которые не вышли сами или вышли с ошибкой
        self.crash = False    # среди них есть упавшие при выходе
        self.panics: list[str] = []
        self.junk: list[str] = []
        self.repeated = 0
        self.left = 0    # демоны, которые остановились сами по правилам unica
        self.lacks: tuple[str, ...] = ()    # движки, которых рядом с ядром нет

    def absent(self, r: dict[str, Any]) -> bool:
        """Не хватило движка, которого и правда нет. Если файл на месте, а unica его не нашла или не запустила, это сбой."""
        text = json.dumps(r, ensure_ascii=False)
        return "bundled_tool_missing" in text and any(x in self.lacks for x in [x for x in ENGINES if x in text] or self.lacks)

    # ── серверы ──
    def start(self, plugin: Plugin, home: Path, workspace: Path, argv: list[str] | None = None) -> Server:
        s = Server(plugin, home, workspace, argv)
        self.servers.append((home.name, s))
        s.watch()
        return s

    def steady(self, plugin: Plugin, home: Path, workspace: Path, argv: list[str] | None = None) -> Server:
        """Сервер на весь прогон. Если на занятой машине демон не поднялся в срок, сервер завершается: запустить ещё раз."""
        tries = 0
        while True:
            s = self.start(plugin, home, workspace, argv)
            if s.info.get("serverInfo"):
                s.ask("view", {"at": "main:Catalog.Склады"})    # демон поднимается с первым вызовом
                if s.alive():
                    return s
            tries += 1
            if tries == 3 or not starved(s.tail()):
                raise Down(f"{home.name}: {'сервер завершился' if s.info else 'нет ответа на initialize'}. Журнал: {s.tail()}")
            self.servers.pop()
            self.repeated += s.repeated + 1
            s.close()

    @contextlib.contextmanager
    def server(self, plugin: Plugin, home: Path, workspace: Path, argv: list[str] | None = None) -> Iterator[Server]:
        """Сервер на время одной проверки. Если он упадёт или не ответит на последний вызов, это увидит server.alive."""
        s = self.start(plugin, home, workspace, argv)
        try:
            yield s
        finally:
            self.finish(home.name, s)

    def well(self) -> bool:
        """Все серверы живы, время прогона не вышло. Иначе дальше проверять нечего."""
        for _, s in self.servers:
            s.watch()
        return not self.fallen and all(s.alive() for _, s in self.servers) and time_left() > 0

    def finish(self, name: str, s: Server) -> None:
        self.servers = [x for x in self.servers if x[1] is not s]
        down = s.silent or not s.alive()
        if down:
            self.fallen.append(f"{name}: {'нет ответа на последний вызов. ' if s.silent else ''}{s.tail()}")
        code = s.close()
        if code != 0 and not down:
            self.exits.append(f"{name}: {'не вышел за 15 с' if code is None else f'код {code}'}. {s.tail(300)}")
            self.crash = self.crash or crashed(code)
        self.lost += [f"{name}: {x}" for x in s.lost]
        self.repeated += s.repeated
        self.left += s.left
        self.junk += [f"{name}: {x}" for x in s.junk[:3]]
        for log in [s.home / "stderr.log", *sorted((s.home / "state").rglob("*.log"))]:
            with contextlib.suppress(OSError):
                self.panics += [f"{name}, {log.name}: {x}" for x in panics(log.read_text(encoding="utf-8", errors="replace"))]

    def close(self) -> None:
        while self.servers:
            self.finish(*self.servers[-1])

    # ── вызовы ──
    def call(self, tool: str, args: dict[str, Any] | None = None, server: Server | None = None, keep: str = "", timeout: float = 90) -> Call:
        args = args or {}
        r = (server or self.s).call(tool, args, timeout)
        key, got = label(tool, args), None if ".Can." in str(args.get("at")) else shape(r)    # схема операций сравнивается отдельно
        with self.lock:
            self.count += 1
            was = self.shapes.get(key, (tool, None))[1]
            self.shapes[key] = tool, got if was is None else was | (got or set())
            for h in r.get("next") or []:
                if isinstance(h, dict) and "tool" in h and server in (None, self.s):
                    self.hints.append((str(h["tool"]).removeprefix("unica."), h.get("args") or h.get("arguments") or {}, f"{tool} {json.dumps(args, ensure_ascii=False)[:120]}"))
                if isinstance(h, dict) and h.get("tool"):
                    self.next_keys[next((k for k in ("args", "arguments") if k in h), "-")] = h["tool"]
            if r.get("ok") and (tool == "search" or tool in ("view", "resolve", "check") and "at" in args) and server in (None, self.s):
                self.heads[key] = self.heads.get(key) or misnamed(tool, args, r.get("data") or {})
            for unit, p, v in given(tool, args) if r.get("ok") else ():
                self.took.setdefault(unit, {}).setdefault(p, set()).add(hide(v)[:200])
            if keep:
                self.snap[keep] = {"tool": tool, "args": args, "answer": show(r, 6000)}
        return Call(tool, args, r)

    def view(self, at: str, server: Server | None = None, **more: Any) -> Call:
        return self.call("view", {"at": at, **more}, server)

    def pages(self, tool: str, args: dict[str, Any], key: str = "items", server: Server | None = None, limit: int = 400) -> tuple[Call, list[Any]]:
        """Первая страница и элементы всех страниц подряд."""
        first = c = self.call(tool, args, server)
        out = list(c.data.get(key) or [])
        n = 0
        while c.ok and c.r.get("cursor") and n < limit:
            n += 1
            was = len(out)
            c = self.call(tool, {**args, "cursor": c.r["cursor"]}, server)
            if not c.ok:
                return c, out
            out += c.data.get(key) or []
            if c.data.get("offset", was) != was:
                self.heads[f"offset {args.get('at')}"] = f"{args.get('at')}: после {was} строк offset {c.data['offset']}"
        for k in ("total", "diagnosticCount"):
            if first.ok and first.data.get(k, len(out)) != len(out) and "offset" not in args and "from" not in args and n < limit:
                self.heads[f"{k} {args.get('at')}"] = f"{args.get('at')}: {k} {first.data[k]}, а строк {len(out)}"
        return first, out

    def add(self, cid: str, title: str, ok: bool | None, *, tool: str, param: str | None = None, area: str = "answer", sev: str = "major", cause: str = "", call: Call | dict | None = None, expected: Any = "",
            actual: Any = "", note: str = "", table: str | None = None, at: str | None = None, crash: bool = False) -> bool | None:
        if ok is False and isinstance(call, Call) and self.absent(call.r):    # в своей сборке движков нет: это не поломка
            ok, cause, actual, note = None, "no-engine", "движок не поставлен: " + str(call.r.get("summary"))[:200], "Проверяется только на выпуске или на упакованном плагине."
        if ok and isinstance(call, Call) and unheard(call.r):    # это не отказ и не пустой список: проверка, которая их ждёт, не пройдена
            ok, actual, note = False, "", "Ответа на вызов не было, проверять нечего."
        rec: dict[str, Any] = {"id": cid, "title": title, "status": "skip" if ok is None else "pass" if ok else "fail", "tool": tool, "param": param, "area": area, "sev": sev, "cause": cause or cid}
        for k, v in (("table", table or table_of(tool)), ("at", at), ("note", note), ("crash", crash and ok is False)):    # упал процесс самой проверки: удачный повтор этого не отменяет
            if v:
                rec[k] = v
        if isinstance(call, Call):
            rec["call"] = {"tool": f"unica.{call.tool}", "args": json.loads(hide(json.dumps(call.args, ensure_ascii=False)))}
            actual = actual if actual != "" else show(call.r)
        elif call:
            rec["call"] = call
        text = lambda v: v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)  # noqa: E731
        if ok is not True:
            rec["expected"], rec["actual"] = text(expected), norm(text(actual))[:1800]
            for k in self.known:
                if any(fnmatch.fnmatchcase(cid, p) for p in k["checks"]) and re.search(k.get("actual", ""), rec["actual"], re.S):
                    rec["known"] = {"url": k["url"], "title": k["title"]}
                    break
        elif expected != "":
            rec["expected"] = text(expected)[:600]
        with self.lock:
            self.checks.append(rec)
        return ok

    def safe(self, title: str, f: Any, *a: Any) -> None:
        """Сбой в самой проверке не останавливает сканер, а становится записью в отчёте. Место в коде в id не входит: оно бывает разным."""
        try:
            f(*a)
            with self.lock:
                self.done.add(title)
        except Down as e:
            with self.lock:
                self.fallen.append(str(e))
        except Exception as e:  # noqa: BLE001 - проверка сломалась на ответе, остальные должны выполниться
            self.add(f"scanner.crash.{title}", f"Проверка «{title}» не выполнена", False, tool="view", area="contract", cause="scanner-crash", expected="проверка дошла до конца", actual=hide(traceback.format_exc()[-1200:]), note=f"{type(e).__name__}: {e}")


def time_left() -> float:
    return Server.until - time.monotonic()
