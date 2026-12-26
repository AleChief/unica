"""Стенд для записи: план → исполнение → что изменилось на диске → вернуть как было."""

from __future__ import annotations

import queue
import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .lab import Call, Lab
from .release import Plugin
from .server import lay, restore, snapshot
from .truth import methods


def lost(c: Call) -> bool:
    """Сервер не узнал токен: планы живут в памяти демона, а новый демон прежних не знает и просит построить план заново."""
    return not c.ok and "executionToken is unavailable" in str(c.r.get("summary"))


class Bench:
    def __init__(self, lab: Lab, plugin: Plugin, box: Path, n: int):
        self.ws = lay(box / f"b{n}")
        self.server = lab.steady(plugin, box / f"bh{n}", self.ws)
        self.was = snapshot(self.ws)

    def plan(self, lab: Lab, at: str, ops: dict | list, keep: str = "") -> tuple[Call, str]:
        self.asked = at, ops
        c = lab.call("apply", {"at": at, "ops": [ops] if isinstance(ops, dict) else ops}, self.server, keep)
        self.token = c.data.get("executionToken") or ""
        return c, self.token

    def spend(self, lab: Lab, token: str, use: Callable[[str], tuple[Call, list[Any]]]) -> tuple[Call, list[Any]]:
        """Вызов по токену. Пропавший план строится заново один раз: токен, которого сервер не узнаёт и сразу после плана, - уже ошибка программы."""
        out = use(token)
        if not lost(out[0]):
            return out
        self.server.watch()    # чем кончил прежний демон, видно только пока за ним следят
        with lab.lock:
            lab.replanned += 1
        p, token = self.plan(lab, *self.asked)
        if not token:    # тот же план был принят: прежний демон мог успеть записать файлы
            p.r["_halted"] = lab.here.halted = True
            return p, []
        return use(token)

    def run(self, lab: Lab, token: str, again: bool = True) -> Call:
        """Исполнить план. again=False - токен уже исполнен, новый план был бы другим вопросом."""
        use = lambda t: (lab.call("apply", {"executionToken": t}, self.server), [])  # noqa: E731
        return (self.spend(lab, token, use) if again else use(token))[0]

    def diff(self, lab: Lab, token: str) -> tuple[Call, list[Any]]:
        """Diff плана до исполнения, все страницы."""
        return self.spend(lab, token, lambda t: lab.pages("diff", {"executionToken": t}, "chunks", self.server))

    def back(self) -> dict[str, bytes | None]:
        return restore(self.ws, self.was)

    def read(self, path: str) -> bytes:
        f = self.ws / path
        return f.read_bytes() if f.is_file() else b""


class Pool:
    """Несколько одинаковых стендов: записи идут параллельно, каждая на своём."""

    def __init__(self, lab: Lab, plugin: Plugin, box: Path, size: int = 4):
        self.all = [Bench(lab, plugin, box, n) for n in range(size)]
        self.free: queue.Queue[Bench] = queue.Queue()
        for b in self.all:
            self.free.put(b)

    def take(self) -> "Lease":
        return Lease(self)


class Lease:
    def __init__(self, pool: Pool):
        self.pool = pool

    def __enter__(self) -> Bench:
        self.b = self.pool.free.get()
        return self.b

    def __exit__(self, *_: Any) -> None:
        self.b.back()
        self.pool.free.put(self.b)


def tree(data: bytes | None) -> ET.Element | None:
    try:
        return ET.fromstring(data.decode("utf-8-sig")) if data else None
    except ET.ParseError:
        return None


def flat(e: ET.Element | None, at: str = "") -> dict[str, str]:
    """XML одним словарём: путь элемента → текст и атрибуты. Одинаковые соседи различаются именем или номером."""
    out: dict[str, str] = {}
    if e is None:
        return out
    seen: dict[str, int] = {}
    for k in e:
        t = k.tag.rsplit("}", 1)[-1]
        name = next((x.text for p in k if p.tag.endswith("}Properties") for x in p if x.tag.endswith("}Name")), None) or k.get("name")
        key = f"{t}[{name}]" if name else t
        seen[key] = seen.get(key, 0) + 1
        here = f"{at}/{key}" + (f"#{seen[key]}" if seen[key] > 1 else "")
        attrs = " ".join(f"{a.rsplit('}', 1)[-1]}={v}" for a, v in sorted(k.attrib.items()) if not a.endswith("name"))
        out[here] = f"{(k.text or '').strip()}|{attrs}"
        out |= flat(k, here)
    return out


def delta(a: bytes | None, b: bytes | None) -> dict[str, tuple[str | None, str | None]]:
    x, y = flat(tree(a)), flat(tree(b))
    return {k: (x.get(k), y.get(k)) for k in sorted(x.keys() | y.keys()) if x.get(k) != y.get(k)}


def facts(path: str, data: bytes | None) -> Counter[str]:
    """Всё, что сказано в файле, строками «файл:/путь = значение». Порядок и номера не важны: соседи различаются именем и значением.
    У каждой части с именем есть своя строка «файл:/путь/Тег[Имя] = …»: по ней видно, сколько раз часть записана."""
    out: Counter[str] = Counter()

    def go(e: ET.Element, at: str) -> None:
        for k in e:
            inside = [x for p in (k.find("{*}Properties"), k) if p is not None for x in p]
            name = k.get("name") or next((x.text for x in inside if x.tag.rsplit("}", 1)[-1] in ("Name", "name", "dataPath")), "") if not k.tag.endswith("}Properties") else ""
            here, own = f"{at}/{k.tag.rsplit('}', 1)[-1]}" + (f"[{name}]" if name else ""), " ".join(f"{a.rsplit('}', 1)[-1]}={v}" for a, v in sorted(k.attrib.items()))
            if own or name or not len(k):
                out[f"{path}:{here} = {(k.text or '').strip()}|{own}"] += 1
            go(k, here)
    if (root := tree(data)) is not None:
        go(root, "")
    elif data and path.endswith(".bsl"):    # строка принадлежит своему методу, как и комментарий с директивой над ним
        text = data.decode("utf-8-sig", "replace").replace("\r", "")
        rows, whose = text.split("\n"), {}
        for m in methods(text):
            top = m["line"]
            while top and re.match(r"\s*(//|&)", rows[top - 1]):
                top -= 1
            whose |= dict.fromkeys(range(top, m["last"] + 1), m["name"])
            out[f"{path}:/[{m['name']}] = |"] += 1
        out.update(f"{path}:/[{whose.get(n, '')}] = {x}|" for n, x in enumerate(rows) if x.strip())
    elif data:
        out[f"{path}: = {hash(data)}|"] += 1
    return out
