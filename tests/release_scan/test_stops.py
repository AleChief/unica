"""Что останавливает выпуск, а что нет. Unica и сеть не нужны."""

from __future__ import annotations

import argparse
import contextlib
import copy
import fnmatch
import functools
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import scan  # noqa: E402
from unicamap import bench, cli, extras, finds, integrity, params, reads, release, report, selftest, server, static_rs, units, writes  # noqa: E402
from unicamap.lab import Call, Lab, fields, hide, label, norm, shape  # noqa: E402
from unicamap.server import REFERENCE, Down, Server, clean_env, command, working  # noqa: E402
from unicamap.truth import Dump  # noqa: E402

CRASH: dict[str, Any] = {"status": "fail", "cause": "scanner-crash", "actual": "AttributeError"}
SELF = ("scanner.damage.x", "scanner.integrity.1")    # самопроверка сканера: не прошла - отчёту верить нельзя, чей бы он ни был


def check(cid: str, status: str = "pass", **kw: Any) -> dict:
    return {"id": cid, "title": cid, "status": status, "tool": "t", "param": None, "area": "answer", "sev": "major", "cause": cid, "actual": "", **kw}


def blind(cid: str, status: str = "fail") -> dict:
    return check(cid, status, cause="scanner", area="source")


def rep(version: str, *found: dict) -> dict:
    params = {p: {"type": "string", "description": "", "enum": []} for p in ("q", "tz")}
    return {"version": version, "version_line": "", "platform": "", "date": "2026-01-01T00:00", "calls": 1, "seconds": 1, "static": {"tools": {}}, "answers": {}, "done": ["x"], "apart": [], "quick": False, "scanner": scan.edition(),
            "schema": {"t": {"description": "", "group": "Инструменты", "required": ["q"], "params": params}}, "shapes": {"t {}": ["t", ["rows", "rows[].line", "rows[].path"]]}, "checks": [check("server.alive"), *found]}


def verdict(new: dict, old: dict | None, *accept: dict) -> tuple[list[str], dict[str, str]]:
    return scan.stops(new, old, report.compare(new, old) if old else None, list(accept))


def twice(first: dict, second: dict, old: dict) -> tuple[set[str], set[str]]:
    """Два прогона одной сборки: (что останавливает выпуск, что названо нестабильным)."""
    one = copy.deepcopy(first)
    diff = report.confirm(one, copy.deepcopy(second), old)
    down, why = scan.stops(one, old, diff, [])
    odd = {c["id"] for c in one["checks"] if c.get("flaky")} | {s["id"] for s in diff["schema"] if s.get("once")} | set(diff["fields_once"])
    return {*down, *why}, odd


class Stops(unittest.TestCase):
    def setUp(self) -> None:
        self.old = rep("1.0.0", check("a"), check("b"), check("t.tz", param="tz"))
        self.new = copy.deepcopy(self.old)
        self.new["version"] = "1.1.0-local"

    def why(self, *accept: dict) -> dict[str, str]:
        return verdict(self.new, self.old, *accept)[1]

    def drop(self, cid: str) -> None:
        self.new["checks"] = [c for c in self.new["checks"] if c["id"] != cid]

    def test_same(self) -> None:
        self.assertEqual(self.why(), {})

    def test_regressed(self) -> None:
        self.new["checks"][1]["status"] = "fail"
        self.assertEqual(self.why(), {"a": "работало и перестало"})

    def test_old_failure_does_not_stop(self) -> None:
        for r in (self.old, self.new):
            r["checks"][1]["status"] = "fail"
        self.assertEqual(self.why(), {})

    def test_vanished_and_skipped(self) -> None:
        self.drop("b")
        self.new["checks"][1]["status"] = "skip"
        self.new["checks"].append(check("новая", "skip"))
        self.assertEqual(self.why(), {"a": "раньше проходила, а теперь пропущена", "b": "раньше проходила, а теперь не выполнилась"})

    def test_missing_engine_is_a_gap_not_a_stop(self) -> None:
        for cause in ("no-engine", "no-boot", "no-task", "refused"):
            self.new["checks"][1].update(status="skip", cause=cause)
            self.assertEqual(self.why(), {}, cause)
        self.new["checks"][1]["cause"] = "no-engine"
        self.assertEqual(report.idle(self.new), 1)

    def test_operations_without_engine_are_not_compared(self) -> None:
        self.old["schema"]["run push"] = copy.deepcopy(self.old["schema"]["t"])
        self.old["checks"].append(check("run.push", tool="run push"))
        self.assertEqual(set(self.why()), {"schema.run push"})
        self.new["apart"] = ["run "]
        self.assertEqual(self.why(), {})

    def test_schema_break_is_named_once(self) -> None:
        del self.new["schema"]["t"]["params"]["tz"]
        self.drop("t.tz")
        self.assertEqual(set(self.why()), {"schema.t.tz"})
        self.new["schema"] = {}
        for cid in ("a", "b"):
            self.drop(cid)
        self.assertEqual(set(self.why()), {"schema.t"})

    def test_wider_type(self) -> None:
        """Параметр стал принимать больше: прежние вызовы это не ломает."""
        was, now = (r["schema"]["t"]["params"]["tz"] for r in (self.old, self.new))
        many = {"type": "array", "items": {"type": "string"}}
        for a, b, stop in (({"type": "integer"}, {"type": ["string", "integer"]}, False), ({"type": "string"}, {"anyOf": [many, {"type": "string"}, {"type": "null"}]}, False), ({"type": "integer"}, {"type": "number"}, False), ({"type": "string"}, {}, False),
                           ({"type": ["string", "integer"]}, {"type": "integer"}, True), ({"type": "string"}, many, True), ({}, {"type": "string"}, True)):
            with self.subTest(b):
                was["type"], now["type"] = report.kind(a), report.kind(b)
                self.assertEqual(bool(self.why()), stop)

    def test_type_and_required(self) -> None:
        self.new["schema"]["t"]["params"]["tz"]["type"] = "integer"
        self.new["schema"]["t"]["required"].append("tz")
        self.assertEqual(set(self.why()), {"schema.t.tz"})
        self.assertIn("стал обязательным", self.why()["schema.t.tz"])

    def test_new_param(self) -> None:
        self.new["schema"]["t"]["params"]["extra"] = {"type": "string", "description": "", "enum": []}
        self.new["checks"].append(check("param.t.extra", "skip", param="extra"))
        self.assertEqual(self.why(), {}, "необязательный никому не мешает, проверки на него ещё не было")
        self.new["schema"]["t"]["required"].append("extra")
        self.assertEqual(set(self.why()), {"schema.t.extra"})

    def test_enum(self) -> None:
        was, now = (r["schema"]["t"]["params"]["tz"] for r in (self.old, self.new))
        was["enum"], now["enum"] = ["a", "b"], ["a", "b", "c"]
        self.assertEqual(self.why(), {}, "новое значение никому не мешает")
        now["enum"] = ["a"]
        self.assertEqual(self.why(), {"schema.t.tz": "больше не принимает: b"})
        was["enum"], now["enum"] = [], ["a", "b"]
        self.assertEqual(self.why(), {}, "чужое значение могли отклонять и раньше")
        self.assertIn("t.tz: появился список значений: a, b", report.summary(self.new, report.compare(self.new, self.old)))
        self.old["took"] = {"t": {"tz": ["a", "в"]}}
        self.assertEqual(self.why(), {"schema.t.tz": "больше не принимает: в"}, "прошлая версия это значение приняла")
        now["enum"].append(report.LIKE + "^[а-я]$")
        self.assertEqual(self.why(), {})
        was["enum"], now["enum"] = ["a"], []
        self.assertEqual(self.why(), {}, "теперь подходит любая строка")

    def test_enum_inside(self) -> None:
        """Список значений виден и в ветвях anyOf, и по ссылке. Если хоть одна ветвь берёт любую строку, списка нет."""
        some, text = {"type": "string", "enum": ["a", "b"]}, {"type": "string"}
        for s, want in (({"anyOf": [some, {"type": "null"}]}, ["a", "b"]), ({"oneOf": [{"const": "a"}, {"const": "b"}, {"const": None}]}, ["a", "b"]), ({"anyOf": [some, {"not": text}]}, ["a", "b"]),
                        ({"type": "array", "items": {"anyOf": [some, {"type": "array", "items": some}]}}, ["a", "b"]), ({"anyOf": [{"type": "string", "pattern": "^#"}, some]}, [report.LIKE + "^#", "a", "b"]),
                        ({"anyOf": [some, {"$ref": "#/$defs/more"}]}, ["a", "b", "c"]), ({"type": "string", "enum": ["a", None]}, ["a"]), ({"anyOf": [some, text]}, []), ({"anyOf": [{"type": "number"}, text]}, []),
                        ({"type": ["string", "null"]}, []), ({"type": "array", "items": text}, []), ({"type": "string", "pattern": "^#"}, []), ({"type": "integer"}, []), ({}, [])):
            with self.subTest(s):
                self.assertEqual(report.enum(units.params_of({"properties": {"p": s}, "$defs": {"more": {"enum": ["c"]}}})["p"]), want)

    def test_accepted_values(self) -> None:
        """В отчёт идут строки из удачных вызовов: у инструмента, у операции записи и у операции запуска."""
        lab = Lab([])
        lab.s = mock.Mock(call=lambda tool, args, timeout: {"ok": args.get("kind") != "Чужой"})
        for tool, args in (("search", {"query": "x", "kind": "Catalog"}), ("search", {"query": "x", "kind": "Чужой"}), ("search", {"query": "x", "role": "нет"}), ("run", {"op": "make", "args": {"output": "a.cf"}}),
                           ("apply", {"ops": [{"op": "panels.set", "args": {"at": "main:Configuration", "values": {"top": ["open", ["sections"]]}}}, {"op": "props.set", "args": {"at": "main:Catalog.Склады", "values": {"Hierarchical": True, "CodeType": "Number"}}},
                                              {"op": "item.add", "args": {"at": "main:CommonForm.Ф", "items": [{"type": "Button", "name": "К"}]}}]})):
            lab.call(tool, args)
        took = report.build(lab, {"tools": {}}, "1.0.0", 1)["took"]
        self.assertEqual({u: took[u] for u in took if u != "apply"}, {"search": {"kind": ["Catalog"], "query": ["x"]}, "run": {"op": ["make"]}, "run make": {"output": ["a.cf"]}, "panels.set": {"top": ["open", "sections"]},
                                                                      "props.set Catalog": {"CodeType": ["Number"]}, "item.add": {"name": ["К"], "type": ["Button"]}, "item.add Button": {"name": ["К"], "type": ["Button"]}})

    def test_field_gone(self) -> None:
        for left, want in ((["rows", "rows[].path"], {"field.t.rows[].line"}), (["items"], {"field.t.rows"}), ([], {"field.t.rows"}), (None, set())):    # отказ - дело отдельной проверки
            self.new["shapes"]["t {}"] = ["t", left]
            with self.subTest(left):
                self.assertEqual(set(self.why()), want)

    def test_field_of_a_missing_engine_is_not_lost(self) -> None:
        """Без v8-runner короче словарь операций, без любого движка - сведения о нём. Остальные поля сравниваются."""
        ours = {"run {}": ["run", ["data.operations[].argsSchema", "data.rows"]], "view {}": ["view", ["data.dependencies[].can", "data.title"]]}
        self.old["shapes"] = ours
        self.new["shapes"] = {"run {}": ["run", []], "view {}": ["view", []]}
        rest, run, view = {"field.run.data.rows", "field.view.data.title"}, "field.run.data.operations[].argsSchema", "field.view.data.dependencies[].can"
        for lacks, want in (((), rest | {run, view}), (("bsl-analyzer",), rest | {run}), (("bsl-analyzer", "v8-runner"), rest)):
            with self.subTest(lacks=lacks):
                self.new["lacks"] = lacks
                self.assertEqual(set(self.why()), want)
        self.old["lacks"], self.new["lacks"] = ("bsl-analyzer", "v8-runner"), ()
        self.assertEqual(set(self.why()), rest | {run, view}, "движка не было у прошлой версии, а у новой он есть")

    def test_field_moved_to_another_answer(self) -> None:
        for before, after, want in (((["a"], []), ([], ["a"]), set()), (([], ["a"]), (["a"], []), set()), ((["a"], None), (None, ["a"]), set()), ((["a"], []), ([], []), {"field.t.a"})):
            for r, values in ((self.old, before), (self.new, after)):
                r["shapes"] = {f"t {n}": ["t", f] for n, f in enumerate(values)}
            with self.subTest(before=before, after=after):
                self.assertEqual(set(self.why()), want)

    def test_check_broken_by_answer(self) -> None:
        self.new["checks"].append(check("scanner.crash.x", **CRASH))
        self.assertEqual(set(self.why()), {"scanner.crash.x"})
        self.assertEqual(verdict(self.new, None), ([], {}), "сравнить не с чем: сломаться она могла и раньше")
        self.old["checks"].append(check("scanner.crash.x", **CRASH))
        self.assertEqual(self.why(), {}, "сломана и на прошлой версии: дело в сканере")

    def test_source_does_not_stop(self) -> None:
        self.old["checks"] += [check("doc", area="source"), check("gone", area="source")]
        self.new["checks"] += [check("doc", "fail", area="source"), check("scanner.crash.x", **CRASH, area="source")]
        self.assertEqual(self.why(), {})

    def test_accepted(self) -> None:
        del self.new["schema"]["t"]["params"]["tz"]
        self.drop("t.tz")
        entry = {"id": "schema.t.tz", "baseline": "1.0.0", "reason": "не нужен"}
        self.assertEqual(self.why(entry), {})
        self.assertEqual(self.new["verdict"]["accepted"], {"schema.t.tz": "не нужен"})
        self.assertEqual(set(self.why({**entry, "baseline": "0.9.0"})), {"schema.t.tz"}, "запись для другой версии")

    def test_server_did_not_start_is_named_alone(self) -> None:
        self.old["checks"].append(check("server.start"))
        self.new.update(schema={}, shapes={}, checks=[check("server.start", "fail")])
        self.assertEqual(verdict(self.new, self.old), (["server.start"], {}))

    def test_both_versions_crashed(self) -> None:
        """Прошлая версия упала так же: сборка всё равно не проверена, публиковать её нельзя."""
        for cid in report.SERVER:
            with self.subTest(cid):
                self.assertIn(cid, verdict(rep("1.1.0", check(cid, "fail")), rep("1.0.0", check(cid, "fail")))[0])


class TwoRuns(unittest.TestCase):
    def test_only_what_failed_twice_stops(self) -> None:
        old, fine = rep("1.0.0", check("a")), rep("1.1.0", check("a"))
        fail, skip, gone = rep("1.1.0", check("a", "fail")), rep("1.1.0", check("a", "skip")), rep("1.1.0")
        for bad in (fail, skip, gone):
            for other in (fail, skip, gone):
                with self.subTest(first=bad["checks"], second=other["checks"]):
                    self.assertEqual(twice(bad, other, old), ({"a"}, set()))
            self.assertEqual(twice(bad, fine, old), (set(), {"a"}))
            self.assertEqual(twice(fine, bad, old), (set(), {"a"}))

    def test_schema_is_confirmed_by_second_run(self) -> None:
        old = rep("1.0.0")
        old["schema"]["t"]["params"]["tz"]["enum"] = ["a", "b"]
        tz = lambda s: s["t"]["params"]["tz"]  # noqa: E731
        for name, spoil, cid in (("параметр убран", lambda s: s["t"]["params"].pop("tz"), "schema.t.tz"), ("другой тип", lambda s: tz(s).update(type="integer"), "schema.t.tz"),
                                 ("стал обязательным", lambda s: s["t"]["required"].append("tz"), "schema.t.tz"), ("меньше значений", lambda s: tz(s).update(enum=["a"]), "schema.t.tz"),
                                 ("новый обязательный", lambda s: (s["t"]["params"].update(extra=dict(tz(s))), s["t"]["required"].append("extra")), "schema.t.extra"), ("инструмент убран", dict.clear, "schema.t")):
            fine, bad = copy.deepcopy(old), copy.deepcopy(old)
            spoil(bad["schema"])
            with self.subTest(name):
                self.assertEqual(twice(bad, bad, old), ({cid}, set()))
                self.assertEqual(twice(bad, fine, old), (set(), {cid}))
                self.assertEqual(twice(fine, bad, old), (set(), {cid}))

    def test_two_runs_must_agree_on_the_change(self) -> None:
        """Параметр менялся оба раза, но по-разному: ни одно изменение не подтвердилось."""
        old = rep("1.0.0")
        old["schema"]["t"]["params"]["tz"]["enum"] = ["a", "b", "c"]
        changes = {"тип": {"type": "integer"}, "нет a": {"enum": ["b", "c"]}, "нет b": {"enum": ["a", "c"]}, "обязателен": {}, "нет a и b": {"enum": ["c"]}}
        for one, two, want in (("тип", "нет a", set()), ("нет a", "тип", set()), ("нет a", "нет b", set()), ("обязателен", "тип", set()), ("нет a", "нет a и b", {"schema.t.tz"})):
            runs = []
            for name in (one, two):
                runs.append(copy.deepcopy(old))
                runs[-1]["schema"]["t"]["params"]["tz"].update(changes[name])
                runs[-1]["schema"]["t"]["required"] += ["tz"] if name == "обязателен" else []
            with self.subTest(one, two=two):
                self.assertEqual(twice(*runs, old), (want, {"schema.t.tz"}))

    def test_field_lost_once_is_named(self) -> None:
        old, fine, bad = rep("1.0.0"), rep("1.1.0"), rep("1.1.0")
        bad["shapes"]["t {}"][1] = ["rows", "rows[].path"]
        self.assertEqual(twice(bad, bad, old), ({"field.t.rows[].line"}, set()))
        self.assertEqual(twice(bad, fine, old), (set(), {"field.t.rows[].line"}))
        self.assertEqual(twice(fine, bad, old), (set(), {"field.t.rows[].line"}))

    def test_crash_of_separate_process_stays(self) -> None:
        old, fine, bad = rep("1.0.0", check("server.daemon")), rep("1.1.0", check("server.daemon")), rep("1.1.0", check("server.daemon", "fail", crash=True))
        for first, second in ((bad, fine), (fine, bad)):
            self.assertEqual(twice(first, second, old), ({"server.daemon"}, set()))
        self.assertEqual(twice(bad, bad, rep("1.0.0", check("server.daemon", "fail"))), (set(), set()), "было и раньше")

    def test_check_broken_once(self) -> None:
        old, full = rep("1.0.0", check("a"), check("b")), rep("1.1.0", check("a"), check("b"))
        broken = {**rep("1.1.0", check("a"), check("scanner.crash.x", **CRASH)), "done": []}
        self.assertEqual(twice(broken, full, old), (set(), {"scanner.crash.x", "b"}))
        self.assertEqual(twice(broken, broken, old), ({"scanner.crash.x", "b"}, set()))
        other = {**rep("1.1.0", check("a"), check("b"), check("scanner.crash.y", **CRASH)), "done": []}    # до x повтор не дошёл
        for first, second in ((broken, other), (other, broken)):
            self.assertEqual(twice(first, second, old)[0], {"scanner.crash.x", "scanner.crash.y"})

    def test_flaky_is_not_fixed(self) -> None:
        one = rep("1.1.0", check("a", "fail"))
        self.assertEqual(report.confirm(one, rep("1.1.0", check("a")), rep("1.0.0", check("a", "fail")))["fixed"], [])

    def test_server_crash_stays(self) -> None:
        old, full, cut = rep("1.0.0", check("a")), rep("1.1.0", check("a")), rep("1.1.0")
        cut["checks"][0]["status"] = "fail"
        report.crashed(full, cut)
        self.assertEqual(verdict(full, old), (["server.alive"], {}))

    def test_cut_report_is_noticed(self) -> None:
        self.assertEqual(report.cut(rep("1.0.0", check("a", "fail"), check("scanner.crash.x", **CRASH, area="source"))), [])
        for c in (check("server.start", "fail"), check("scanner.crash.x", **CRASH), *map(blind, SELF)):
            self.assertEqual(report.cut(rep("1.0.0", c)), [c["title"]])

    def test_summary_names_every_reason(self) -> None:
        old, new = rep("1.0.0", check("a"), check("b"), check("c")), rep("1.1.0", check("a", "fail"), check("c"))
        again = copy.deepcopy(new)
        again["checks"][2]["status"] = "fail"
        again["schema"]["t"]["params"].pop("tz")
        diff = report.confirm(new, again, old)
        scan.stops(new, old, diff, [{"id": "b", "baseline": "1.0.0", "reason": "убрана"}])
        text = report.summary(new, diff)
        new["gaps"] = ["нет движка"]
        text += report.summary(new, diff)
        for part in ("Проверено не всё: нет движка", "отвалилось  t: 1", "  a: работало и перестало", "Принято намеренно  b: убрана", "только в одном прогоне из двух: 2. c, schema.t.tz"):
            self.assertIn(part, text)


class Codes(unittest.TestCase):
    """Код возврата целиком: прогоны подменены готовыми отчётами."""

    def code(self, runs: list[dict], base: Any, *argv: str) -> tuple[int, str]:
        out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
        with contextlib.ExitStack() as s:
            plugin = mock.Mock(runner="--bare" not in argv, lacks=())
            for m in (mock.patch.object(sys, "argv", ["scan.py", "--release", "1.1.0", *[a for a in argv if a != "--bare"]]), mock.patch.object(scan.signal, "signal"), mock.patch.object(release, "get", return_value=plugin),
                      mock.patch.object(release, "source", return_value=None), mock.patch.object(scan, "scan", side_effect=copy.deepcopy(runs)), mock.patch.object(scan, "previous", side_effect=[copy.deepcopy(base)]),
                      mock.patch.object(Path, "mkdir"), mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", out)):
                s.enter_context(m)
            save = s.enter_context(mock.patch.object(scan, "save", return_value=[]))
            code = scan.main()
            out.flush()
            self.saved = save.call_args.args[:2]
        return code, out.buffer.getvalue().decode()

    def test_every_code(self) -> None:
        fine, bad, skipped = rep("1.1.0", check("a")), rep("1.1.0", check("a", "fail")), rep("1.1.0", check("a", "skip"))
        fallen, lost = rep("1.1.0", check("server.start", "fail")), release.Unavailable("нет сети")
        old, engine = rep("1.0.0", check("a")), rep("1.1.0", check("a", "skip", cause="no-engine"))
        for name, runs, base, want in (("всё в порядке", [fine], old, 0), ("отвалилось дважды", [bad, bad], old, 1), ("отвалилось один раз", [bad, fine], old, 0), ("не выполнилась ни разу", [skipped, skipped], old, 1),
                                       ("не выполнилась один раз", [skipped, fine], old, 0), ("упал один раз", [fallen, fine], old, 2), ("упал в повторном прогоне", [bad, fallen], old, 2), ("упал без прошлой версии", [fallen, fallen], lost, 2),
                                       ("прошлой версии нет", [bad], lost, 3), ("прошлый отчёт оборван", [fine], rep("1.0.0", check("a"), check("server.start", "fail")), 3), ("нет движка", [engine], old, 3),
                                       *((f"{c}: {name}", [rep("1.1.0", check("a", a), blind(c, s)) for a, s in runs], rep("1.0.0", check("a"), blind(c, was)), want) for c in SELF for name, runs, was, want in (
                                           ("прошла везде", [("pass", "pass")], "pass", 0), ("не прошла у новой версии", [("pass", "fail")] * 2, "pass", 3), ("не прошла у прошлой", [("pass", "pass")], "fail", 3), ("не проходит нигде", [("pass", "fail")] * 2, "fail", 3),
                                           ("прошла со второго раза", [("pass", "fail"), ("pass", "pass")], "pass", 0), ("повтор полный и без сбоев", [("fail", "fail"), ("pass", "pass")], "pass", 0),
                                           ("сбой виден только в полном прогоне, первом", [("fail", "pass"), ("pass", "fail")], "pass", 3), ("или повторном", [("pass", "fail"), ("fail", "pass")], "pass", 3))),
                                       ("раздел открылся со второго раза", [rep("1.1.0", check("graph.ready", "fail")), rep("1.1.0", check("graph.ready"))], rep("1.0.0", check("graph.ready")), 0),
                                       ("раздел открылся, а в нём сбой", [rep("1.1.0", check("graph.ready", "fail"), check("a")), rep("1.1.0", check("graph.ready"), check("a", "fail"))], rep("1.0.0", check("graph.ready"), check("a")), 3)):
            with self.subTest(name):
                self.assertEqual(self.code(runs, base)[0], want)
        self.assertEqual(self.code([fine], old, "--bare")[0], 3, "рядом с ядром нет v8-runner")

    def test_self_check_is_not_a_regression(self) -> None:
        """Не прошла только у новой версии: проверено не всё, но в unica ничего не отвалилось."""
        for cid in SELF:
            for area in ("source", "answer"):
                old, bad = (rep(v, check("a"), {**blind(cid, s), "area": area}) for v, s in (("1.0.0", "pass"), ("1.1.0", "fail")))
                with self.subTest(cid, area=area):
                    self.assertEqual(self.code([bad, bad], old)[0], 3)
                    kept, diff = self.saved
                    self.assertEqual((diff["regressed"], report.compare(kept, rep("1.0.0", check("a")))["appeared"], report.compare(old, kept)["fixed"]), ([], [], []), "заголовок карты строится по этим спискам")
                    self.assertEqual([g[:33] for g in kept["gaps"]], ["Не прошла самопроверка сканера: " + cid[0]])

    def test_self_check_without_a_previous_release(self) -> None:
        """Сравнивать не с чем, а самопроверка не прошла: отчёт обязан быть, удачный повтор сбой снимает."""
        fine = rep("1.1.0", check("a"), blind(SELF[0], "pass"))
        for bad in (rep("1.1.0", check("a"), blind(SELF[0])), rep("1.1.0", check("a"), blind(SELF[0], "pass"), check("scanner.crash.x", **CRASH))):
            for base, argv, left in ((None, ("--baseline", "no"), 0), (release.Unavailable("нет сети"), (), 1)):
                for runs, code, gaps in (([bad, bad], 3, left + 1), ([bad, fine], 3 if left else 0, left)):
                    with self.subTest(bad["checks"][-1]["id"], argv=argv, code=code):
                        self.assertEqual(self.code(runs, base, *argv)[0], code)
                        self.assertEqual((len(self.saved[0]["gaps"]), self.saved[1]), (gaps, None))

    def test_gate_failed_in_both_versions(self) -> None:
        for cid in report.GATES:
            code, text = self.code([rep("1.1.0", check(cid, "fail"))], rep("1.0.0", check(cid, "fail")))
            self.assertEqual(code, 3, cid)
            self.assertIn("Проверено не всё", text)

    def test_report_keeps_the_reason_of_code_3(self) -> None:
        with mock.patch.object(report, "summary", side_effect=lambda r, d: str(r["gaps"])):
            self.assertIn("нет сети", self.code([rep("1.1.0", check("a"))], release.Unavailable("нет сети"))[1])

    def test_reason_of_code_3_is_on_the_map(self) -> None:
        fine, bad, old = rep("1.1.0", check("a")), rep("1.1.0", check("a", "fail")), rep("1.0.0", check("a"))
        for name, runs, base, want in (("прошлый выпуск не скачался", [fine], release.Unavailable("нет сети"), "нет сети"), ("прошлый отчёт оборван", [fine], rep("1.0.0", check("a"), check("server.alive", "fail")), "сравнению с ним верить нельзя"),
                                       ("самопроверка прошлой версии", [fine], rep("1.0.0", check("a"), blind(SELF[0])), SELF[0]), ("повтор прошёл", [bad, fine], old, "")):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                self.code(runs, base)
                report.html(*self.saved, Path(tmp) / "map.html")
                data = (Path(tmp) / "map.html").read_text(encoding="utf-8")
                self.assertRegex(data, f'"gaps":\\["[^\\]]*{want}' if want else r'"gaps":\[\]')

    def test_wrong_key_is_not_a_crash(self) -> None:
        for argv in (["--source", str(HERE)], ["--нет-такого"], ["--release", "1.0.0", "--plugin", "x"], ["--baseline", "нет.json"]):
            self.assertEqual(subprocess.run([sys.executable, scan.__file__, *argv], capture_output=True, timeout=60).returncode, 4, argv)


class Shape(unittest.TestCase):
    def test_paths(self) -> None:
        value = {"forms": ["a"], "rows": [{"a": 1}, {"b": {"c": None}}], "Имя склада": 1, "warnings": ["w"], "next": [{"tool": "t"}]}
        self.assertEqual(fields(value), {"forms", "forms[]", "rows", "rows[]", "rows[].a", "rows[].b", "rows[].b.c", "*"})
        self.assertIsNone(shape({"ok": False, "summary": "нет"}))
        self.assertEqual(shape({"ok": True, "_text": "строка"}), {"ok", "текст"})

    def test_emptied_list_is_lost(self) -> None:
        old, new = rep("1.0.0"), rep("1.1.0")
        old["shapes"]["t {}"][1], new["shapes"]["t {}"][1] = (sorted(shape({"ok": True, "kinds": x})) for x in (["a"], []))
        self.assertEqual([f["field"] for f in report.compare(new, old)["fields"]], ["kinds[]"])

    def test_same_answers_of_two_runs_are_equal(self) -> None:
        def run(name: str, uid: str) -> str:
            root = rf"C:\Users\Имя Фамилия\Temp\unica-map-{name}\b0"
            return norm(json.dumps({"path": root + r"\src\a.xml", "taskId": f"{uid}-1111-4111-8111-111111111111", "updatedAtEpochMs": int(uid, 16)}, ensure_ascii=False))
        self.assertEqual(run("ab12cd", "0a1b2c3d"), run("zz_9", "aabbccdd"))
        self.assertNotIn("Имя", run("ab12cd", "0a1b2c3d"))
        self.assertEqual(label("task.get", {"taskId": "0a1b2c3d-1111-4111-8111-111111111111"}), label("task.get", {"taskId": "aabbccdd-1111-4111-8111-111111111111"}))

    def test_long_word_is_read_once(self) -> None:
        """Ответ чистится до обрезки, и слово в нём бывает длинным: время растёт вместе с длиной, а не с её квадратом."""
        self.assertEqual(hide("(/tmp/unica-map-ab1/b0/src/a.xml) /opt/unica-0.18.0/bin/x"), "(~/src/a.xml) …/bin/x")
        for word in ("x" * 30000, "a/" * 15000):
            begin = time.perf_counter()
            self.assertEqual(norm(word), word)
            self.assertLess(time.perf_counter() - begin, 3)


class Processes(unittest.TestCase):
    INIT = ("say = lambda m, r: print(json.dumps({'id': m['id'], 'result': r}), flush=True)\n"
            "for line in sys.stdin:\n    m = json.loads(line)\n    if m.get('method') == 'initialize': say(m, {'serverInfo': {'name': 'x'}})\n")

    def setUp(self) -> None:
        self.box, self.lab = Path(tempfile.mkdtemp()), Lab([])
        self.addCleanup(server.remove, self.box)    # Windows отпускает файлы завершённого процесса не сразу
        self.plugin = release.Plugin(Path(sys.executable), self.box / "runtime", "1.0.0")

    def program(self, body: str) -> list[str]:
        path = self.box / "program.py"
        path.write_text(f"import json, os, sys, time\n{body}", encoding="utf-8")
        return [sys.executable, str(path)]

    def server(self, body: str) -> contextlib.AbstractContextManager[Server]:
        return self.lab.server(self.plugin, self.box / "home", self.box, self.program(body))

    def statuses(self) -> dict[str, str]:
        extras.processes(self.lab)
        return {c["id"]: c["status"] for c in self.lab.checks}

    def test_hung_server_is_stopped(self) -> None:
        with self.server(self.INIT) as s:
            self.assertIn("silent", s.rpc("x", timeout=0.2))
            self.assertTrue(s.alive(), "один долгий ответ ещё не зависание")
            s.rpc("x", timeout=0.2)
            s.p.wait(5)
            self.assertIn("dead", s.rpc("x", timeout=30))
        self.assertEqual(self.statuses()["server.alive"], "fail")

    def test_no_answer_to_last_call(self) -> None:
        with self.server(self.INIT) as s:
            s.rpc("x", timeout=0.2)
        self.assertIn("нет ответа на последний вызов", self.lab.fallen[0])

    def test_incomplete_message_is_not_an_answer(self) -> None:
        with self.server(self.INIT + "    elif 'id' in m:\n        while True: print(json.dumps({'id': m['id']}), '{}', json.dumps({'method': 'x'}), sep='\\n', flush=True)\n") as s:
            self.assertIn("silent", s.rpc("x", timeout=0.5))
            self.assertIn("silent", s.rpc("x", timeout=0.5))    # второй вызов подряд без ответа: сервер завис
            s.p.wait(5)
        self.assertIn("дважды подряд", self.lab.fallen[0])

    def test_closed_output_is_a_crash(self) -> None:
        with self.server(self.INIT + "    elif 'id' in m: os.close(1); time.sleep(60)\n") as s:
            self.assertIn("dead", s.rpc("x", timeout=30))
        self.assertEqual(len(self.lab.fallen), 1)

    def test_crash_is_remembered(self) -> None:
        with self.server(self.INIT):
            pass
        self.assertEqual(self.lab.fallen, [])
        with self.server(self.INIT + "    elif 'id' in m: sys.exit('boom')\n") as s:
            self.assertIn("dead", s.rpc("x"))
        self.assertIn("boom", self.lab.fallen[0])

    def test_crash_at_exit(self) -> None:
        """Упал, когда закрыли ввод: прогон выполнен, но повтором такое не снимается."""
        for ending, crash in (("os.abort()", True), ("sys.exit(1)", None)):
            self.lab = Lab([])
            with self.server(self.INIT + ending + "\n"):
                pass
            self.assertEqual((self.lab.fallen, self.statuses()["server.exit"]), ([], "fail"))
            self.assertEqual([c.get("crash") for c in self.lab.checks if c["id"] == "server.exit"], [crash])

    def test_time_is_over(self) -> None:
        with self.server(self.INIT) as s, mock.patch.object(Server, "until", 0):
            self.assertIn("silent", s.rpc("x"))
            self.assertFalse(self.lab.well())
            self.assertEqual(self.statuses()["server.alive"], "fail")

    def test_junk_and_panic_are_noticed(self) -> None:
        body = "print('[1]', flush=True)\nprint('text', flush=True)\nsys.stderr.write(\"thread 'main' panicked at src/a.rs:1:2:\\nboom\\n\")\n"
        with self.server(body + self.INIT):
            pass
        got = self.statuses()
        self.assertEqual([got[f"server.{x}"] for x in ("alive", "exit", "stdout", "panic", "daemon")], ["pass", "pass", "fail", "fail", "pass"])
        self.assertIn("boom", self.lab.panics[0])

    def test_background_task_is_awaited(self) -> None:
        body = self.INIT + ("    elif 'id' in m:\n        t = m['params']['name'] != 'unica.task.result'\n"
                            "        say(m, {'structuredContent': {'ok': True, 'data': {'task': {'taskId': 'n1', 'status': 'queued'}} if t else {'done': m['params']['arguments']['taskId']}}})\n")
        with self.server(body) as s:
            self.assertEqual(s.call("view", {})["data"], {"done": "n1"})
            self.assertEqual(working(s.call("task.get", {"taskId": "n1"})), "n1", "о самом задании спрашивают без ожидания")

    def test_transport_failure_is_repeated(self) -> None:
        for n, refusal in enumerate(({"diagnostics": [{"code": "task_transport_failed", "outcome": "retry"}]}, {"diagnostics": [{"code": "task_backend_failed", "outcome": "retry", "detailCode": "backend_busy"}]},
                                     {"summary": "daemon invocation submission rejected: overloaded"}, {"summary": "failed to spawn protocol-v5 daemon: startup deadline expired before process creation"}), 1):
            body = "n = 0\n" + self.INIT + f"    elif 'id' in m:\n        n += 1\n        say(m, {{'structuredContent': {{'ok': True}} if n > 2 else {{'ok': False, **{refusal!r}}}}})\n"
            with mock.patch.object(server, "PAUSE", 0), self.server(body) as s:
                self.assertTrue(s.call("view", {})["ok"], refusal)
            self.assertEqual(self.lab.repeated, 2 * n)
        for code, again in (("submit_not_delivered", True), ("outcome_uncertain", False), ("receipt_pending", False)):
            self.assertEqual(server.busy({"ok": False, "_rpc": {"code": -32000, "message": "", "data": {"code": code}}}), again, "повторять можно, только если вызов не выполнялся")

    def test_late_daemon_is_not_a_crash(self) -> None:
        """Сервер вышел, не дождавшись своего демона: запускается ещё раз, а упавший по другой причине - нет."""
        for why, starts in (("daemon 7 exited before readiness with exit code: 0", 2), ("boom", 1)):
            self.lab, tries = Lab([]), self.box / f"tries{starts}"
            body = self.INIT + f"    elif 'id' in m:\n        f = open({str(tries)!r}, 'a+'); f.write('x'); f.seek(0)\n        if len(f.read()) == 1: f.close(); sys.exit({why!r})\n        say(m, {{'structuredContent': {{'ok': True}}}})\n"
            with self.assertRaisesRegex(Down, "late1.*boom") if starts == 1 else contextlib.nullcontext():
                self.assertTrue(self.lab.steady(self.plugin, self.box / f"late{starts}", self.box, self.program(body)).alive())
            self.lab.close()
            self.assertEqual((len(tries.read_text()), bool(self.lab.fallen)), (starts, starts == 1))

    def test_stand_that_did_not_start_is_named(self) -> None:
        """Основной сервер работает, а один из стендов нет: причина стоит над картой и в сводке."""
        with mock.patch.object(Lab, "steady", side_effect=[mock.Mock(), Down("bh0: сервер завершился. Журнал: boom")]), contextlib.redirect_stdout(io.StringIO()):
            got = scan.scan(self.plugin, None, "1.1.0", False, True)
        self.assertEqual(verdict(got, rep("1.0.0", check("a"))), (["server.start"], {}))
        self.assertIn("bh0: сервер завершился", report.summary(got, None))
        report.html(got, None, self.box / "map.html")
        page = (self.box / "map.html").read_text(encoding="utf-8")
        self.assertIn("bh0: сервер завершился", page)
        self.assertLess(page.index('id="why"'), page.index("<main"))

    def test_lost_daemon(self) -> None:
        """Считается только демон, при котором уже приходили ответы: не успевшего подготовиться сервер снимает сам."""
        with self.server(self.INIT + "    elif 'id' in m: say(m, {'structuredContent': {'ok': True}})\n") as s, mock.patch.object(server, "daemons", side_effect=lambda home: dict(seen)):
            for seen in ({1: "unica"}, {2: "unica"}):
                s.watch()
            self.assertEqual(s.lost, [])
            s.call("view", {})
            s.watch()
            seen = {3: "unica"}
            s.watch()
            self.assertEqual(s.lost, ["демон 2 завершился сам, код неизвестен"])
            s.call("view", {})
            s.watch()
            with mock.patch.object(server, "busy", side_effect=[True, False]), mock.patch.object(server, "starved", return_value=True), mock.patch.object(server, "PAUSE", 0):
                s.ask("view", {})
            s.watch()
            seen = {4: "unica"}    # не успел записать состояние и остановился сам, хотя и не сразу
            s.watch()
            self.assertEqual(len(s.lost), 1)
            s.call("view", {})
            s.watch()
            seen = {5: "unica"}    # а новый демон упал
            s.watch()
            self.assertEqual(s.lost[1:], ["демон 4 завершился сам, код неизвестен"])
            s.call("view", {})
            s.watch()
            seen = {}    # упал, и только потом новый не успел подняться: жалоба его не оправдывает
            with mock.patch.object(server, "busy", side_effect=[True, False]), mock.patch.object(server, "starved", return_value=True), mock.patch.object(server, "PAUSE", 0):
                s.ask("view", {})
            s.watch()
            self.assertEqual(s.lost[2:], ["демон 5 завершился сам, код неизвестен"])
        self.assertEqual(self.statuses()["server.daemon"], "fail")
        self.assertTrue(next(c for c in self.lab.checks if c["id"] == "server.daemon")["crash"])

    def test_daemon_that_left_by_the_rules(self) -> None:
        """Код 0 - демон остановился сам, не подтвердив запись квитанции. Любой другой код - падение."""
        for code, lost in ((0, []), (1, ["код 1"]), (101, ["код 101"])):
            with self.subTest(code), self.server(self.INIT + "    elif 'id' in m: say(m, {'structuredContent': {'ok': True}})\n") as s:
                p = subprocess.Popen([sys.executable, "-c", f"input(); raise SystemExit({code})"], stdin=subprocess.PIPE)
                with mock.patch.object(server, "daemons", side_effect=lambda home: {p.pid: "unica"} if s.exits.get(p.pid) is None or s.exits[p.pid].code() is None else {}):
                    s.watch()
                    s.call("view", {})
                    s.watch()
                    p.stdin.write(b"\n")
                    p.stdin.close()    # не wait(): в Linux он забрал бы код вместо проверки
                    end = time.monotonic() + 20
                    while s.exits[p.pid].code() is None and time.monotonic() < end:
                        time.sleep(0.05)
                    s.watch()
                self.assertEqual(([x.split(", ")[1] for x in s.lost], s.left), (lost, int(not code)))
                p.wait(10)

    def test_only_own_daemon_is_stopped(self) -> None:
        """Номер из забытого файла мог достаться чужому процессу: чужую программу не трогаем."""
        alien = subprocess.Popen(self.program("time.sleep(60)"))
        self.addCleanup(alien.wait)
        self.addCleanup(alien.kill)
        where = self.box / "home/state/daemon-1"
        where.mkdir(parents=True)
        (where / "endpoint.json").write_text(json.dumps({"pid": alien.pid}), encoding="utf-8")
        server.kill_daemon(self.box / "home")
        self.assertIsNone(alien.poll())
        self.assertTrue(server.image(alien.pid), "процесс виден, но это не unica")

    def test_cancelled(self) -> None:
        with mock.patch.object(Server, "until", 0), mock.patch.object(Server, "cancelled", False), self.server(self.INIT) as s:
            Server.cancel()
            s.p.wait(5)
            self.assertRaises(Down, Server, self.plugin, self.box / "next", self.box, self.program(self.INIT))

    def run_command(self, body: str) -> subprocess.CompletedProcess:
        return command(self.program(body), clean_env(self.box / "home", self.plugin, self.box), self.box)

    def test_command_line(self) -> None:
        self.assertEqual(self.run_command("print(1)").stdout, "1\n")
        self.assertEqual(self.run_command("sys.exit(1)").returncode, 1, "отказ - ещё не падение")
        for until, body, word in ((0, "", "не запускалась"), (time.monotonic() + 1, "time.sleep(60)", "не завершилась"), (float("inf"), "os.abort()", "упала")):
            self.lab = Lab([])
            with self.subTest(word), mock.patch.object(Server, "until", until):
                self.lab.safe("команда", lambda body=body: self.run_command(body))
            self.assertIn(word, self.lab.fallen[0])
            self.assertEqual(self.lab.checks, [])

    def test_command_does_not_wait_for_a_daemon(self) -> None:
        """Команда поднимает демона и выходит, а он наследует её вывод: ждать его выхода нельзя."""
        begin = time.monotonic()
        got = self.run_command("import subprocess\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)'], close_fds=False, cwd=sys.prefix)\nprint('готово'.encode() and 1)")
        self.assertEqual(got.stdout, "1\n")
        self.assertLess(time.monotonic() - begin, 7)

    def test_own_settings_are_dropped(self) -> None:
        foreign = {"GIT_DIR": "x", "GIT_WORK_TREE": "x", "GIT_INDEX_FILE": "x", "XDG_CONFIG_HOME": "x", "UNICA_DAEMON_IDLE_GRACE_MS": "1", "CODEX_HOME": "x", "https_proxy": "http://localhost", "UNICA_PROVIDER_STATE_DIR": "x", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "color.ui"}
        with mock.patch.dict(os.environ, foreign):
            env = clean_env(self.box / "home", self.plugin, self.box)
        self.assertFalse(foreign.items() & env.items())
        self.assertFalse({"CODEX_HOME", "GIT_DIR", "XDG_CONFIG_HOME", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0"} & env.keys())
        self.assertEqual(env["UNICA_ERROR_REPORTING"], "0")
        for key in ("HOME", "USERPROFILE", "LOCALAPPDATA", "UNICA_PROVIDER_STATE_DIR"):
            self.assertTrue(env[key].startswith(str(self.box)), key)


class Releases(unittest.TestCase):
    TAGS = "".join(f"x\trefs/tags/{t}\n" for t in ("v1.9.0", "v1.10.0", "v1.10.0^{}", "v1.11.0-rc.1", "alpha"))

    def test_failure_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch("time.sleep"), mock.patch("builtins.print"):
            for how in ({"side_effect": OSError("нет git")}, {"side_effect": subprocess.TimeoutExpired("git", 1)}, {"return_value": mock.Mock(returncode=128, stderr=b"no network")}):
                with self.subTest(how), mock.patch.object(release.subprocess, "run", **how):
                    self.assertRaises(release.Unavailable, release.published)
                    self.assertRaises(release.Unavailable, release.get, "1.0.0", Path(tmp))
                    self.assertIsNone(release.source("1.0.0", Path(tmp)), "без исходников прогон продолжается")

    def test_git_of_the_caller(self) -> None:
        """Запуск из хука или rebase -x: выпуск скачан байт в байт, репозиторий пользователя не тронут."""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            box = Path(tmp)
            clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

            def git(where: str, *args: str) -> str:
                return subprocess.run(["git", "-C", str(box / where), "-c", "user.name=x", "-c", "user.email=x@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args], env=clean, check=True, capture_output=True, text=True, timeout=60).stdout
            for name in ("market", "mine"):
                (box / name).mkdir()
                (box / name / "a.txt").write_bytes(b"1\n2\n")
                git(name, "init", "-q")
                git(name, "add", ".")
                git(name, "commit", "-qm", name)
            git("market", "tag", "v1.0.0")
            (box / "xdg/git").mkdir(parents=True)
            (box / "xdg/git/attributes").write_text("* text eol=crlf\n", encoding="utf-8")
            state = lambda: (git("mine", "rev-parse", "HEAD"), git("mine", "status", "--porcelain"), (box / "mine/.git/config").read_bytes())  # noqa: E731
            was = state()
            with mock.patch.dict(os.environ, {"GIT_DIR": str(box / "mine/.git"), "GIT_WORK_TREE": str(box / "mine"), "GIT_INDEX_FILE": str(box / "mine/.git/index"), "XDG_CONFIG_HOME": str(box / "xdg")}):
                release._git("clone", "-q", "--branch", "v1.0.0", str(box / "market"), str(box / "got"))
            self.assertEqual((box / "got/a.txt").read_bytes(), b"1\n2\n")
            self.assertEqual(state(), was)

    def test_engine_beside_the_core(self) -> None:
        """Движка нет рядом - проверка пропущена. Файл на месте, а unica его не запустила - это сбой, пропуском его не объяснить."""
        with tempfile.TemporaryDirectory() as tmp:
            core = Path(tmp) / f"unica{release.EXE}"
            core.write_bytes(b"")
            (Path(tmp) / f"bsl-analyzer{release.EXE}").write_bytes(b"")
            lab = Lab([])
            lab.lacks = release.Plugin(core, Path(tmp), "").lacks
            self.assertEqual((lab.lacks, release.Plugin(Path(tmp), Path(tmp), "").lacks), (("v8-runner",), ()))
            inside = Path(tmp) / "v8-runner-linux-x86_64-musl"    # так его раскладывает сборка
            inside.mkdir()
            (inside / f"v8-runner{release.EXE}").write_bytes(b"")
            self.assertEqual(release.Plugin(core, Path(tmp), "").lacks, ())
        for name, want in (("bsl-analyzer", "fail"), ("v8-runner", "skip")):
            r = {"ok": False, "summary": f"{name} is not available", "diagnostics": [{"code": "bundled_tool_missing"}]}
            lab.add(name, name, False, tool="view", call=Call("view", {}, r))
            self.assertEqual(lab.checks[-1]["status"], want, name)
        old = rep("1.0.0", check("bsl-analyzer"))
        self.assertEqual(set(verdict(rep("1.1.0", lab.checks[0]), old)[1]), {"bsl-analyzer"})

    def test_run_without_an_engine_is_skipped(self) -> None:
        """v8-runner нет: пробный запуск и выбор базы названы пропущенными, а не исчезли из отчёта."""
        lab = Lab([])
        lab.s = mock.Mock(plugin=mock.Mock(runner=False))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(lab, "call", lambda tool, args, *_, **__: Call(tool, args, {"ok": False})):
            params.service(lab, mock.Mock(ws=server.lay(Path(tmp) / "w")))
        self.assertEqual({c["id"]: c["cause"] for c in lab.checks if c["status"] == "skip"}, {"run.dryRun": "no-engine", "run.infobase": "no-engine"})

    def test_refused_task_is_not_skipped(self) -> None:
        """Номера задания нет, потому что вызов отказан: это не «ответ пришёл сразу»."""
        for ok, want in ((True, "skip"), (False, "fail")):
            lab = Lab([])
            lab.s = mock.Mock(ask=lambda *_, ok=ok: {"ok": ok, "summary": "x"}, plugin=mock.Mock(runner=False))
            with mock.patch.object(lab, "call", lambda tool, args, *a, **kw: Call(tool, args, {"ok": False})), contextlib.suppress(AttributeError, TypeError, OSError):
                extras.service(lab, mock.Mock(ws=Path("нет/такой")))
            self.assertEqual({c["status"] for c in lab.checks if c["id"].startswith("task.")}, {want})

    def test_baseline(self) -> None:
        with mock.patch.object(release, "_git", return_value=self.TAGS):
            self.assertEqual(release.published(), "1.10.0", "предварительный выпуск не годится")
            self.assertEqual(release.published("1.10.0"), "1.9.0")
            self.assertEqual(release.published("1.10.0", same=True), "1.10.0", "своя сборка между выпусками")
            for publish, want in ((False, "1.10.0"), (True, release.published("1.10.0"))):
                args = argparse.Namespace(baseline=None, plugin=Path("x"), publish=publish, quick=False)
                with self.subTest(publish=publish), mock.patch.object(scan, "by_version", side_effect=lambda v, _: v):
                    self.assertEqual(scan.previous(args, "1.10.0"), want, "повтор задачи после публикации не сравнивает выпуск с самим собой")
            self.assertNotEqual(release.published("1.10.0"), "1.10.0")
            self.assertRaises(release.Unavailable, release.published, "1.9.0")

    def by_version(self, runs: list[dict], ready: str = "", seconds: float = 1) -> dict:
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as s:
            if ready:
                (Path(tmp) / "1.0.0").mkdir()
                (Path(tmp) / "1.0.0/report.json").write_text(ready, encoding="utf-8")
            for m in (mock.patch.object(scan, "scan", side_effect=runs), mock.patch.object(scan, "save"), mock.patch.object(release, "get"), mock.patch.object(release, "source"), mock.patch("time.monotonic", side_effect=[0, seconds]), mock.patch("builtins.print")):
                s.enter_context(m)
            return scan.by_version("1.0.0", mock.Mock(out=Path(tmp), fresh=False, quick=False))

    def test_previous_release_is_repeated_once(self) -> None:
        cut, full = rep("1.0.0", check("server.start", "fail")), rep("1.0.0", check("a"))
        for c in SELF:
            unsure = rep("1.0.0", check("a"), blind(c))
            self.assertIs(self.by_version([unsure, full]), full)
            self.assertIs(self.by_version([full], json.dumps(unsure)), full)
        self.assertIs(self.by_version([cut, full]), full)
        self.assertIs(self.by_version([cut], seconds=scan.LIMIT), cut, "зависшую версию второй раз не ждём")
        for ready in ('{"checks": [', "{}", json.dumps(cut), json.dumps({**full, "quick": True}), json.dumps({**full, "scanner": "другой"})):
            self.assertIs(self.by_version([full], ready), full)
        self.assertEqual(self.by_version([], json.dumps(full)), full)


class Truth(unittest.TestCase):
    """Чего нет в выгрузке, то валит проверку, а не исчезает из сравнения. Ответы сервера подменены."""

    def ask(self, f: Any, *args: Any, data: Any = lambda tool, args: {}, ok: bool = True, say: str = "отказ") -> dict[str, str]:
        lab = Lab([])
        with mock.patch.object(lab, "call", lambda tool, args, *a, **kw: Call(tool, args, {"ok": ok, "summary": say, "data": data(tool, args)})), mock.patch("time.sleep"):
            f(lab, *args)
        return {c["id"]: c["status"] for c in lab.checks}

    def setUp(self) -> None:
        self.main, self.ext = Dump(REFERENCE / "main", "main"), Dump(REFERENCE / "ext", "ext")

    def test_lists(self) -> None:
        def items(prefix: str) -> Any:
            return lambda tool, args: {"items": [{"at": f"{prefix}:{k}.{n}"} for k, n in self.ext.order if args["at"] == f"ext:{k}"]}
        for prefix, want in (("ext", {"pass"}), ("main", {"fail"})):
            got = self.ask(reads.objects, self.ext, data=items(prefix))
            self.assertEqual({s for i, s in got.items() if i.startswith("ext.list.")}, want)

    def test_name_shown_twice(self) -> None:
        self.main.objects = [self.main.by["main:Catalog.Склады"]]
        syn = self.main.objects[0].scalars()["Synonym"]
        for props, want in (({"codeLength": 9}, "pass"), ({"codeLength": 8, "properties": {"codeLength": 9}}, "fail"), ({"codeLength": 9, "properties": {"codeLength": 8}}, "fail"),
                            # раздел о чём-то другом: автор, история, владелец. Его слова не свойства справочника
                            ({"codeLength": 9, "owner": {"kind": "Configuration", "synonym": "ru = 'Иное'", "comment": "x", "type": "x", "codeLength": 8, "forms": {"codeLength": 8}}}, "pass")):
            with self.subTest(props):
                self.assertEqual(self.ask(reads.objects, self.main, data=lambda *_, p=props: {"props": {"synonym": syn, **p}})["node.Catalog.Склады.props"], want)

    def test_empty_answer_is_not_the_truth(self) -> None:
        alien = {"matches": [{"at": "ext:CommonModule.НетТакого.Method.А.Body#L1", "line": 1, "column": 1}]}
        self.assertEqual(self.ask(finds.text, [self.ext], data=lambda *_: alien)["search.text.7"], "fail", "текста нет нигде, а вхождение показано")
        for f, args in ((finds.resolve, ([(self.ext, "ext/")],)), (finds.names, (self.main, self.ext)), (finds.references, (self.main, self.ext)), (reads.addresses, (self.main,))):
            got = self.ask(f, *args)
            self.assertFalse({i for i, s in got.items() if s == "pass"} - {"view.relations.open"}, f.__name__)

    def test_diagnostic_without_a_message(self) -> None:
        """Дефект подсажен, а в ответе строка без текста: замеченным он не считается."""
        for rows, want in (([{"message": "нет объекта"}], "pass"), ([{}], "fail"), ([{"message": "нет объекта"}, {"message": ""}], "fail"), ([], "fail")):
            with self.subTest(rows), tempfile.TemporaryDirectory() as tmp:
                pool, answers = mock.MagicMock(all=[1]), iter([[], rows])
                pool.take.return_value.__enter__.return_value.ws = server.lay(Path(tmp) / "w")
                with mock.patch.object(extras, "DEFECTS", [d for d in extras.DEFECTS if d.id == "borrowed"]):
                    self.assertEqual(self.ask(extras.defects, pool, data=lambda *_, a=answers: {"diagnostics": next(a)}), {"defect.borrowed": want})
        # check отказал: засчитан только отказ, который назвал дефект. Про одинаковые uuid отказ сам по себе не говорит ничего
        for name, say, want in (("xml", "internal error", "fail"), ("xml", "failed to parse Catalogs/Договоры.xml: expected 'Catalog' tag, not 'Каталог' at 135:2", "pass"), ("bsl", "internal error", "fail"),
                                ("bsl", "BSL structure is unavailable: Неожиданный токен 'Процедура' at line 20, column 1", "pass"), ("bsl", "Expected EndFunction at line 18", "pass"), ("bsl", "Expected EndFunction at line 3", "fail"), ("uuid", "internal error", "fail")):
            with self.subTest(name, say=say), tempfile.TemporaryDirectory() as tmp:
                pool = mock.MagicMock(all=[1])
                pool.take.return_value.__enter__.return_value.ws = server.lay(Path(tmp) / "w")
                with mock.patch.object(extras, "DEFECTS", [d for d in extras.DEFECTS if d.id == name]):
                    self.assertEqual(self.ask(extras.defects, pool, ok=False, say=say), {f"defect.{name}": want})

    def test_plan_diff_row_without_a_file(self) -> None:
        for seen, want in ((["а", "а", "б"], True), (["а"], False), (["а", "б", None], False), (["а", "б", ""], False), (["а", "б", "в"], False)):
            self.assertEqual(writes.covered(seen, {"а", "б"}, {"а", "б"}), want, seen)

    def test_files_known_to_be_lost_do_not_hide_others(self) -> None:
        """#2548: сейчас части объекта не находятся. Исправление - адрес владельца или части. Чужой адрес и новая пропажа видны отдельно."""
        role = {path: at for at, path, _ in self.main.modules()}
        want, issue = {x: role.get(x, at) for x, at in finds.placed(self.main).items()}, next(k["checks"] for k in scan.known() if k["url"].endswith("/2548"))
        lost = {x for x in want if any(fnmatch.fnmatchcase(f"resolve.file.{x}", p) for p in issue)}
        self.assertEqual((len(want), len(lost)), (159, 17))

        def ask(part: Any = None, more: str = "", right: str = "") -> tuple[set[str], str]:
            def items(tool: str, args: dict) -> dict:
                out = []
                for x in (p[4:] for p in args.get("paths", ()) if p[4:] in want):
                    at = right if right and x == more else want[x] + (part(x) if part and x in lost else "")
                    p = at.split(":")[1].split(".")
                    out.append({"code": "not_found"} if x in lost and not part or x == more and not right else {"at": at, "kind": p[-1 if len(p) % 2 else -2]})
                return {"items": out}
            got = self.ask(finds.resolve, [(self.main, "src/")], data=items)
            return {i[13:] for i, s in got.items() if i.startswith("resolve.file.") and s == "fail"}, got["resolve.right"]
        some, module = "Catalogs/Склады.xml", "Catalogs/Контрагенты/Ext/ObjectModule.bsl"
        self.assertEqual(ask(), (lost, "pass"))
        self.assertEqual(ask(more=some), (lost | {some}, "pass"))
        for x, right, verdict_ in ((some, "main:Catalog.Договоры", "fail"), (some, "main:Catalog.Склады.Чепуха", "fail"), (some, "main:Catalog.Склады.Metadata", "pass"), (module, "main:Catalog.Контрагенты.Module.Object", "pass"),
                                   (module, "main:Catalog.Контрагенты.Module.Manager", "fail"), (module, "main:Catalog.Контрагенты.Module", "fail"), (module, "main:Catalog.Контрагенты", "fail")):
            with self.subTest(right):
                self.assertEqual(ask(more=x, right=right), (lost, verdict_))
        for part in (lambda x: "", lambda x: ".PredefinedItem" if "Predefined" in x else ".Right" if "Rights" in x else ""):
            self.assertEqual(ask(part), (set(), "pass"))
        self.assertEqual(ask(lambda x: ".Attribute.ИНН")[1], "fail")
        with mock.patch.object(self.main, "objects", []):    # отказ на всю пачку - не «всё верно»
            self.assertEqual({s for i, s in self.ask(finds.resolve, [(self.main, "src/")], ok=False).items() if i.startswith("resolve.file.")}, {"fail"})

    def test_fixed_reading_is_right(self) -> None:
        """Ответы после исправления описанных ошибок: #3736, #3738, #3805."""
        whole = finds.mentions(self.main)["Catalog"]    # подписка на все справочники и реквизит с типом «любой справочник»
        self.assertLessEqual({("main:EventSubscription.ПриЗаписиЛюбогоСправочника", "Source"), ("main:Catalog.ВсеТипы.Attribute.ЛюбойСправочник", "Type")}, whole)
        self.assertIn(("main:Catalog.Контрагенты.PredefinedItem.РозничныйПокупатель", "PredefinedItem", "РозничныйПокупатель"), finds.walk(self.main))
        self.assertEqual(reads.shown({"variants": [{"kind": "referenceFamily", "typeName": "CatalogRef"}]}), reads.variants(["cfg:CatalogRef"]))

    def test_operation_may_refuse(self) -> None:
        """#3806 и #3804: переименование с оставшимися ссылками вправе отказать, если назовёт место. Молчаливый отказ - по-прежнему поломка."""
        s = next(x for x in writes.SCEN if x.op == "attribute.set" and x.may)
        old = rep("1.0.0", *(check(f"w{x}") for x in ("", ".plan", ".exec", ".xml", ".undo")))
        for say, want in (("is referenced by `main:Document.ЗаказПокупателя.Form.ФормаДокумента`", set()), ("not supported", {"w", "w.plan", "w.exec", "w.xml", "w.undo"})):
            lab, stand = Lab([]), mock.Mock(was={}, plan=lambda *_, keep, r={"ok": False, "summary": say}: (Call("apply", {}, r), ""))
            writes.scenario(lab, stand, "w", "main", "src/", s)
            self.assertEqual(set(verdict({**rep("1.1.0"), "checks": [check("server.alive"), *lab.checks]}, old)[1]), want)

    def test_neighbour_lost_in_writing(self) -> None:
        """После записи сверяется всё, что было в файле: пропажа и чужая правка видны, названное в операции - нет."""
        def job(op: str, title: str) -> Any:
            return next(x for x in writes.SCEN if x.op == op and x.title.startswith(title))
        path = "src/Catalogs/Контрагенты.xml"
        was = (REFERENCE / "main/Catalogs/Контрагенты.xml").read_text(encoding="utf-8-sig")
        command = re.search(r"\s*<Command uuid.*?</Command>", was, re.S)[0]
        attribute = next(x[0] for x in re.finditer(r"\s*<Attribute uuid.*?</Attribute>", was, re.S) if "<Name>ИНН</Name>" in x[0])
        title = attribute.replace("<v8:content>ИНН<", "<v8:content>Проверка<")
        for s, now, want in ((job("attribute.set", "Синоним"), was.replace(attribute, title), 0), (job("attribute.set", "Синоним"), was.replace(attribute, title).replace(command, ""), 1), (job("attribute.set", "Синоним"), was.replace(attribute, title).replace("<Comment/>", "<Comment>x</Comment>", 1), 1),
                             (job("attribute.set", "Смена типа"), was.replace(attribute, title), 1), (job("command.remove", "Команда"), was.replace(command, ""), 0), (job("command.remove", "Команда"), was.replace(command, "").replace(attribute, ""), 1), (job("attribute.add", "Реквизит справочника"), was.replace(command, ""), 1)):
            with self.subTest(s.title, want=want):
                self.assertNotEqual(now, was)
                self.assertEqual(bool(writes.stray(s, {path: was.encode()}, {path: now.encode()})), bool(want))
        # лишнее, чего в операции нет: реквизит дописан к верной правке, к удалению, к добавлению, в новый объект и в копию
        more, address = (attribute.replace("ИНН", x) for x in ("Лишний", "Адрес"))
        fresh = re.sub(r"<ChildObjects>.*</ChildObjects>", "<ChildObjects></ChildObjects>", was.replace("Контрагенты", "НовыйОбъект"), flags=re.S)
        for s, old, now, origin in ((job("attribute.set", "Синоним"), was, was.replace(attribute, title), ""), (job("command.set", "Переименование"), was, was.replace("ОткрытьДосье", "Досье"), ""), (job("command.remove", "Команда"), was, was.replace(command, ""), ""),
                                    (job("attribute.add", "Реквизит справочника"), was, was.replace(attribute, attribute + address), ""), (job("object.create", "Новый объект: Catalog"), "", fresh, ""), (job("object.copy", "Копия справочника"), "", was.replace("Контрагенты", "Партнеры"), was)):
            with self.subTest(s.title):
                self.assertEqual(writes.stray(s, {path: old.encode()}, {path: now.encode()}, origin), [])
                self.assertIn("Attribute[Лишний]", "".join(writes.stray(s, {path: old.encode()}, {path: now.replace("<ChildObjects>", "<ChildObjects>" + more, 1).encode()}, origin)))
        # то, что названо, но записано дважды: метод, элемент новой группы и команда, которая осталась и под прежним именем
        module, form, method = "src/CommonModules/Цены/Ext/Module.bsl", "src/CommonForms/Ф/Ext/Form.xml", "Процедура Новая()\nКонецПроцедуры\n"
        pages = '<Pages name="Закладки" id="2"/>'
        for s, file, old, one, two in ((job("code.insert", "Метод в конец"), module, "", method, method * 2), (job("command.set", "Переименование"), path, was, was.replace("ОткрытьДосье", "Досье"), was.replace(command, command + command.replace("ОткрытьДосье", "Досье"))),
                                       (job("item.add", "Группа, страницы"), form, "<Form><ChildItems/></Form>", *(f'<Form><ChildItems><UsualGroup name="Подвал"><ChildItems>{x}</ChildItems></UsualGroup></ChildItems></Form>' for x in (pages, pages * 2)))):
            with self.subTest(s.title, twice=True):
                self.assertEqual(writes.stray(s, {file: old.encode()}, {file: one.encode()}), [])
                self.assertIn("записано не один раз", "".join(writes.stray(s, {file: old.encode()}, {file: two.encode()})))
        code = "Процедура А()\n\tБ = 1;\nКонецПроцедуры\n\nПроцедура В()\n\tГ = 1;\nКонецПроцедуры\n"
        self.assertEqual(bench.facts("a.bsl", code.encode()) - bench.facts("a.bsl", code.replace("\tГ = 1;\n", "").encode()), {"a.bsl:/[В] = \tГ = 1;|": 1})

    def test_hint_names_a_real_tool(self) -> None:
        for tool, want in (("unica.view", "pass"), ("", "fail"), (None, "fail"), ("unica.нет", "fail")):
            lab = Lab([])
            lab.schema, lab.s = {"view": {}}, mock.Mock(call=lambda *_, t=tool: {"ok": True, "next": [{"tool": "unica.view", "args": {}}, {"tool": t, "args": {}}]})
            lab.call("view", {})
            extras.advice(lab, lab.hints)
            self.assertEqual({c["id"]: c["status"] for c in lab.checks}["next.works"], want, tool)

    def test_odd_row_in_the_written_file(self) -> None:
        path = "src/Configuration.xml"
        files = {path: (REFERENCE / "main/Configuration.xml").read_bytes()}
        was = integrity.problems(files)
        for row in ("<Catalog/>", "<Catalog></Catalog>", "<Catalog>Скл ады</Catalog>", "<Справочник>Склады</Справочник>"):
            text = files[path].replace(b"</ChildObjects>", row.encode() + b"</ChildObjects>")
            self.assertEqual(len(integrity.problems({path: text}) - was), 1, row)

    def test_changed(self) -> None:
        a, b = "Catalogs/А.xml", "Catalogs/Б.xml"
        for told, want in ((["main:Catalog.А"], ([], [])), (["main:Catalog.А.Form.Б", "main:Configuration"], ([], [])), (["ext:Catalog.А"], ([a], ["ext:Catalog.А"])), (["main:Catalog.А", "main:Catalog.В"], ([], ["main:Catalog.В"])), (["main:Catalog.А", "", "main:Catalog.А.", "main:Catalog.А.Form."], ([], ["", "main:Catalog.А.", "main:Catalog.А.Form."])), ([], ([a], []))):
            with self.subTest(told):
                self.assertEqual(writes.named(told, "main", {a}, {a, b})[1:], want)

    def test_refusal_passes_nothing(self) -> None:
        """Сервер отказывает на каждый вызов: ни одна проверка чтения и поиска не считается пройденной."""
        d = [self.main, self.ext]
        for f, *args in ((reads.objects, self.main), (reads.modules, self.main), (finds.text, d), (finds.names, *d), (finds.references, *d), (finds.graph, self.main), (finds.resolve, [(self.main, "src/")])):
            with self.subTest(f.__name__):
                self.assertEqual([i for i, s in self.ask(f, *args, ok=False).items() if s == "pass"], [])

    def test_refusal_must_name_the_reason(self) -> None:
        """«Внутренняя ошибка» - тоже отказ, но не тот, которого ждёт проверка: ни одна из них зелёной не остаётся."""
        crash = Call("apply", {}, {"ok": False, "summary": "internal error", "diagnostics": [{"code": "internal", "message": "internal error"}]})

        def write(s: Any, c: Call) -> str:
            lab = Lab([])
            writes.scenario(lab, mock.Mock(was={}, plan=lambda *_, **__: (c, "")), "w", "main", "src/", s)
            return lab.checks[0]["status"]
        refused = [s for s in writes.SCEN if s.refuse]
        self.assertEqual([f"{s.op}: {s.title}" for s in refused if write(s, crash) == "pass"], [])
        for op, title, say in (("object.remove", "Справочник", "`main:Catalog.Склады` is referenced by other metadata: `main:AccumulationRegister.ТоварыНаСкладах.Dimension.Склад` → Type; remove these references first"),
                               ("object.remove", "Общий модуль", "`main:CommonModule.Цены` is referenced by other metadata: `main:ScheduledJob.ОчисткаВерсий` → MethodName; remove these references first"),
                               ("supportRule.set", "Правило", "the configuration is not on vendor support (no Ext/ParentConfigurations.bin); there is no support state to switch"),
                               ("code.replace", "Незакрытая", "text makes the BSL module unparsable: Неожиданный токен 'Процедура' at line 18, column 1"), ("dataSource.remove", "Источник", "dataSource is still referenced by a dataset")):
            with self.subTest(op, title=title):
                self.assertEqual(write(next(s for s in refused if s.op == op and s.title.startswith(title)), Call("apply", {}, {"ok": False, "summary": say})), "pass")
        for say, want in (("make failed: internal error", "fail"), ("make output must be non-empty text", "pass"), ("no infobase is selected", "pass")):
            answers = iter([Call("run", {}, {"ok": True, "data": {"operations": [{"op": "make", "execution": "previewApply", "argsSchema": {"properties": {"output": {}}}}]}}), Call("run", {}, {"ok": False, "summary": say, "diagnostics": [{"code": "bad_value"}]})])
            lab = Lab([])
            lab.s = mock.Mock(ask=lambda *_: {}, plugin=mock.Mock(runner=True))
            with self.subTest(say), mock.patch.object(lab, "call", lambda tool, args, *_, **__: next(answers, crash) if tool == "run" else crash):
                lab.safe("service", extras.service, lab, mock.MagicMock())
                self.assertEqual({c["status"] for c in lab.checks if c["id"] == "run.make"}, {want})
        lab = Lab([])
        lab.s = mock.Mock(ask=lambda *_: crash.r, plugin=mock.Mock(runner=False))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(lab, "call", lambda *_, **__: crash):
            ws = server.lay(Path(tmp) / "w")
            was = server.snapshot(ws)
            stand = mock.Mock(ws=ws, back=lambda: server.restore(ws, was), plan=lambda *_: (crash, ""), run=lambda *_: crash)
            extras.outside(lab, stand)
            extras.service(lab, stand)
            extras.advice(lab, [])
        self.assertLessEqual({"outside.name", "outside.plan", "outside.twice", "docs.unknown", "run.extension.check.bad", "next.works"}, {c["id"] for c in lab.checks if c["status"] == "fail"})
        self.assertEqual([c["id"] for c in lab.checks if c["status"] == "pass"], [])

    def test_no_answer_is_not_a_refusal(self) -> None:
        """Проверка ждёт отказа или пустого списка, а сервер просто не ответил: повтор с таким итогом ничего не снимает."""
        for r, want in (({"summary": "not_found"}, "pass"), ({"_rpc": {"code": -32602}}, "pass"), ({"_rpc": {"code": 0}}, "fail"), ({"summary": "daemon did not answer in time"}, "fail")):
            lab = Lab([])
            lab.add("x", "x", True, tool="view", call=Call("view", {}, {"ok": False, **r}))
            self.assertEqual(lab.checks[0]["status"], want, r)


class Answers(unittest.TestCase):
    """Настоящие ответы unica 0.18.0 на часть эталона (answers.json). Каждый портится в одном месте: порчу обязана заметить хотя бы одна проверка."""

    ROWS = {"search": "matches", "view": "items", "diff": "changes", "check": "diagnostics"}
    # Правильного значения в эталоне нет: порядок там, где он не обещан, служебные признаки, подсказанные операции, слова диагностик, похожие имена.
    FREE = re.compile(r"порядок$|(dataFreshness|pageConsistency|detailsTruncated|scanComplete|uncoveredIsLowerBound|omitted)$|sourceCoverage|can\[\]|props\.(role|overrides|overridesComplete)$|"
                      r"diagnostics\[\](\.(code|field|message|count|scope)| пропала)|checks\[\](\.(id|reason|scope|sourceSet)| пропала)|нулевая ветвь пропала|похожее имя|remediation|необязательная пропала")

    def setUp(self) -> None:
        self.answers = json.loads((Path(__file__).parent / "answers.json").read_text(encoding="utf-8"))
        self.main, self.ext = Dump(REFERENCE / "main", "main"), Dump(REFERENCE / "ext", "ext")

    def part(self, *names: str) -> Dump:
        d = Dump(REFERENCE / "main", "main")
        d.objects = [d.by[f"main:{n}"] for n in names]
        d.order = [x for x in d.order if x[0] in {o.kind for o in d.objects}]
        d.of = self.main.of
        return d

    def ask(self, *steps: tuple) -> tuple[dict[str, str], set[str]]:
        """Результаты проверок и вызовы, на которые был ответ. Сервер отдаёт записанное страницами."""
        lab, used = Lab([]), set()

        def call(tool: str, args: dict, timeout: float) -> dict:
            key = f"{tool} {json.dumps({k: v for k, v in args.items() if k not in ('cursor', 'limit')}, ensure_ascii=False, sort_keys=True)}"
            if key not in self.answers:
                return {"ok": False, "summary": "не записано"}
            used.add(key)
            r, rows, at = dict(self.answers[key]), self.ROWS.get(tool, ""), int(args.get("cursor", 0))
            size = args.get("limit", 1000)
            if rows in r["data"]:
                r["data"] = {**r["data"], rows: r["data"][rows][at:at + size]}
                if at + size < len(self.answers[key]["data"][rows]):
                    r["cursor"] = str(at + size)
                    r["data"] |= {"fileCoverage": {**r["data"]["fileCoverage"], "complete": False}} if "fileCoverage" in r["data"] else {"truncated": True} if tool == "diff" else {}
            return r
        lab.s = mock.Mock(call=call)
        for f, *args in steps:
            lab.safe(f.__name__, f, lab, *args)
        reads.heads(lab)
        return {c["id"]: c["status"] for c in lab.checks}, used

    def spots(self, answer: dict) -> Iterator[tuple[str, dict]]:
        """Все порчи ответа по одной: каждое поле, лишняя строка, повтор, пропажа, чужой набор, порядок."""
        def turn(v: Any) -> Any:
            if isinstance(v, str) and re.match("(main|ext):", v):
                return ("ext:" if v[0] == "m" else "main:") + v.split(":", 1)[1]
            return not v if isinstance(v, bool) else v + 1 if isinstance(v, (int, float)) else v + "Х" if isinstance(v, str) else None

        def go(v: Any, path: str) -> Iterator[tuple[str, Callable[[Any], None], list]]:
            for k, x in v.items():
                at = f"{path}.{k}"
                if turn(x) is not None:
                    yield at, lambda o, k=k, x=x: o.update({k: turn(x)}), []
                elif isinstance(x, dict) and k not in ("limits", "type", "fillValue", "support", "docFields"):
                    yield from ((n, f, [k, *w]) for n, f, w in go(x, at))
                elif isinstance(x, list) and x and isinstance(x[0], dict):
                    yield from ((n, f, [k, len(x) // 2, *w]) for n, f, w in go(x[len(x) // 2], f"{at}[]"))
                    zero = " нулевая ветвь" if k == "branches" and not x[-1].get("count", 1) else ""
                    zero = " необязательная" if str(x[-1].get("at")).endswith(".Binding") else zero
                    near = " похожее имя" if x[-1].get("reason", "name") not in ("name", "synonym") else ""
                    yield f"{at}[]{zero}{near} пропала", lambda o, k=k: o[k].pop(), []
                    yield f"{at}[] повтор", lambda o, k=k: o[k].append(o[k][0]), []
                    yield f"{at}[] пустая строка", lambda o, k=k: o[k].append({}), []
                    if "at" in x[0]:
                        yield f"{at}[] без адреса", lambda o, k=k: o[k].append({**o[k][0], "at": ""}), []
                        yield f"{at}[] адрес оборван", lambda o, k=k: o[k].append({**o[k][0], "at": o[k][0]["at"] + "."}), []
                        yield f"{at}[] лишняя", lambda o, k=k: o[k].append({**o[k][0], "at": "main:SessionParameter.ТекущийПользователь"}), []
                    if "at" in x[0] and sorted(str(turn(y["at"])) for y in x if y.get("at")) != sorted(y["at"] for y in x if y.get("at")):
                        yield f"{at}[] чужой набор", lambda o, k=k: [y.update(at=turn(y["at"])) for y in o[k] if y.get("at")], []
                    if x != x[::-1]:
                        yield f"{at}[] порядок", lambda o, k=k: o[k].reverse(), []
        for name, spoil, where in go(answer["data"], "data"):
            bad = copy.deepcopy(answer)
            o = bad["data"]
            for k in where:
                o = o[k]
            spoil(o)
            yield name, bad

    def test_familiar_name_in_a_new_place(self) -> None:
        """Новое сведение может называться привычно: kind в строке модуля, at в строке вида, ветвь только в карточке. Лишняя, чужая и пропавшая строка - по-прежнему ошибка."""
        search, item = 'search {"query": "Возврат"}', "main:Catalog.Контрагенты.TabularSection.КонтактнаяИнформация"
        card = f'view {{"at": "{item}"}}'
        cases: tuple[tuple[str, str, Callable[[dict], Any], bool], ...] = (
            ("вид и число файлов у модуля", search, lambda d: [x.update(kind="CommonModule", files=1) for x in d["totals"]["modules"]], True),
            ("адрес у вида", search, lambda d: [x.update(at="main:Configuration") for x in d["totals"]["kinds"].values()], True),
            ("лишний модуль", search, lambda d: d["totals"]["modules"].append({"at": "main:CommonModule.НетТакого", "matches": 1}), False),
            ("чужой модуль", search, lambda d: d["totals"]["modules"][0].update(at="main:CommonModule.НетТакого"), False),
            ("пропавший модуль", search, lambda d: d["totals"]["modules"].pop(), False),
            ("лишний вид", search, lambda d: d["totals"]["kinds"].update(Bot={"matches": 1, "files": 1}), False),
            ("пропавший вид", search, lambda d: d["totals"]["kinds"].popitem(), False),
            ("новая ветвь только в карточке", card, lambda d: d["branches"].append({"at": f"{item}.Relation", "count": 1}), True),
            ("известная ветвь только в карточке", card, lambda d: d["branches"].append({"at": f"{item}.Module", "count": 1}), False),
            ("чужая ветвь", card, lambda d: d["branches"].append({"at": "main:Catalog.Склады.Relation", "count": 1}), False),
            ("пропавшая ветвь", card, lambda d: d["branches"].pop(), False))
        steps = {search: (finds.text, [self.main, self.ext]), card: (reads.objects, self.part("Catalog.Контрагенты"))}
        with mock.patch.object(finds, "TEXTS", [("Возврат", {})]):
            good = {key: self.ask(step)[0] for key, step in steps.items()}
            for name, key, change, fine in cases:
                whole, self.answers[key] = self.answers[key], copy.deepcopy(self.answers[key])
                change(self.answers[key]["data"])
                got = self.ask(steps[key])[0]
                self.answers[key] = whole
                with self.subTest(name):
                    self.assertEqual([i for i, s in good[key].items() if s == "pass" and got.get(i) != "pass"] == [], fine)
        # одно и то же правило для списка и карточки, с какой бы стороны ни была новая ветвь
        own, new = {"at": f"{item}.Attribute", "count": 2}, {"at": f"{item}.Relation", "count": 1}
        for a, b, want in (([own, new], [own], True), ([own], [own, new], True), ([own], [{"at": own["at"]}], True), ([own], [], False), ([], [own], False), ([own], [{**own, "count": 3}], False), ([new], [{**new, "count": 2}], False), ([own], [own, own], False), ([own], [own, {}], False)):
            with self.subTest(a=a, b=b):
                self.assertEqual(reads.twigs(item, a, b), want)

    def test_new_information_is_not_damage(self) -> None:
        self.test_any_damage_is_noticed(news=True)

    def places(self, answer: dict) -> Iterator[tuple[str, dict]]:
        """Верный ответ с новым сведением: по полю сразу во все строки одного вида, как и бывает в новой версии."""
        found: dict[str, list[tuple]] = {}

        def go(v: Any, path: tuple) -> None:
            if isinstance(v, dict):
                found.setdefault(".".join("[]" if isinstance(x, int) else x for x in path), []).append(path)
            for k, x in v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ():
                go(x, (*path, k))
        go(answer, ())
        for name, paths in found.items():
            new = copy.deepcopy(answer)
            for p in paths:
                functools.reduce(lambda o, k: o[k], p, new)["новое"] = "x"
            yield name, new

    def test_any_damage_is_noticed(self, news: bool = False) -> None:
        prices, half = self.part("CommonModule.Цены"), self.part("Catalog.Контрагенты", "CommonModule.Цены")
        mods = list(self.main.modules())
        self.main.modules = half.modules = lambda: iter(mods)    # эталон в этом тесте не меняется: читать его на каждую порчу незачем
        prices.modules = lambda: iter([x for x in mods if x[0] == "main:CommonModule.Цены"])
        once = {f: functools.cache(getattr(finds, f)) for f in ("mentions", "placed", "walk", "lines")}
        steps = [(finds.text, [self.main, self.ext]), (finds.names, self.part("Catalog.Склады"), self.main, self.ext), (finds.references, self.main, self.ext), (reads.objects, half), (reads.objects, self.ext), (reads.modules, prices),
                 (reads.addresses, self.main), (finds.resolve, [(self.ext, "ext/")]), (finds.diffs, self.part("Catalog.Контрагенты")), (params.paging,), (extras.valid, [self.part("Catalog.ВсеТипы", "Catalog.Склады")])]
        with mock.patch.object(finds, "TEXTS", [("Возврат", {}), (r"Окр\w+\(", {"regex": True})]), mock.patch.multiple(finds, **once), mock.patch("unicamap.lab.shape"), mock.patch("unicamap.lab.label", lambda tool, args: f"{tool} {args}"):
            good = [self.ask(step) for step in steps]
            for (f, *_), (got, _) in zip(steps, good):
                self.assertIn("pass", got.values(), f.__name__)
                self.assertEqual(got["view.heads"], "pass", f.__name__)
            self.assertEqual(set().union(*(used for _, used in good)), set(self.answers), "записан лишний ответ")
            missed = []
            for key, whole in self.answers.items():
                for name, bad in self.places(whole) if news else self.spots(whole):
                    self.answers[key] = bad
                    if (news or not self.FREE.search(name)) and news == any(s == "pass" and got.get(i) != "pass" for step, (was, used) in zip(steps, good) if key in used for got in [self.ask(step)[0]] for i, s in was.items()):
                        missed.append(f"{key[:100]} {name}")
                self.answers[key] = whole
        self.assertEqual(missed, [])


class Files(unittest.TestCase):
    def test_lists_are_readable(self) -> None:
        scan.accepted()
        for e in scan.known():
            self.assertTrue(e["url"].startswith("https://github.com/") and e["title"] and e["checks"])

    def test_known_issue_is_found_by_check_name(self) -> None:
        lab = Lab(scan.known())
        for cid, issue in (("write.object.create.7.told", 3804), ("search.names.AccountingFlag", 3805), ("part.Catalog.ВсеТипы.Attribute.ЛюбойСправочник.type", 3805), ("defect.type", 3806), ("cli.version", 3807), ("search.names.EnumValue.вложенный", 3738)):
            lab.add(cid, cid, False, tool="view")
            self.assertTrue(lab.checks[-1].get("known", {}).get("url", "").endswith(f"/{issue}"), cid)

    def page(self, new: dict, old: dict | None) -> str:
        diff = report.compare(new, old) if old else None
        scan.stops(new, old, diff, [])
        with tempfile.TemporaryDirectory() as tmp:
            report.html(new, diff, Path(tmp) / "map.html")
            return (Path(tmp) / "map.html").read_text(encoding="utf-8")

    def test_page_is_built(self) -> None:
        page = self.page(rep("1.1.0", check("a", "fail")), rep("1.0.0", check("a")))
        self.assertNotIn("/*DATA*/null", page)
        self.assertIn('"stops":{"a"', page)
        fallen = rep("1.1.0", check("server.start", "fail", actual="не запустился: нет библиотеки"))
        fallen.update(schema={}, shapes={})
        self.assertIn("нет библиотеки", self.page(fallen, None))

    def test_source_key_adds_no_checks(self) -> None:
        """Одна и та же программа с исходниками и без них обязана получить один код возврата."""
        lab = Lab([])
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "crates").mkdir()
            static_rs.run(Path(tmp), {"view": {"group": "tools", "fields": {}, "at": ""}})
        self.assertEqual(lab.checks, [])

    def test_parameter_seen_in_files(self) -> None:
        self.assertEqual(writes.passed({"at": "x", "items": [{"name": "А"}], "values": {"b": 1}, "text": "т"}), [("text", "т"), ("b", 1), ("name", "А")])
        for name, value, want in (("name", "Новый", True), ("name", "Иной", False), ("autoRecord", True, True), ("autoRecord", False, False), ("code", "77", False)):
            self.assertEqual(writes.visible(name, value, "<Name>Новый</Name>\n<AutoRecord>true</AutoRecord>\n77"), want, (name, value))

    def test_self_check_notices_blind_checks(self) -> None:
        """Параметр без проверки отмечен, а тот, что виден в файлах, проверен."""
        lab = Lab([])
        lab.schema["op"] = {"group": "ops", "fields": {"name": {}, "color": {}}, "at": ""}
        lab.effects.add(("op", "name"))
        selftest.uncovered(lab)
        self.assertEqual({c["id"]: (c["status"], c["cause"]) for c in lab.checks}, {"param.op.name": ("pass", "param-no-effect"), "param.op.color": ("skip", "no-check")})

    def test_self_check_reads_the_damaged_dump(self) -> None:
        """Проверки чтения и правда выполняются на испорченной выгрузке, и каждая названная доходит до своего объекта."""
        ids = [i for *_, group in selftest.DAMAGE for i in group]
        nodes = {i for i in ids if i.startswith("node.")}
        for gone in ("", "list.Catalog"):    # проверки, которой больше нет, самопроверка не прощает
            lab, given = Lab([]), []
            lab.checks = [check(i) for i in ids if i != gone]

            def objects(other: Lab, d: Dump) -> None:
                given.extend(f"node.{o.kind}.{o.name}" for o in d.objects)
                for i in ids:
                    if i != gone:
                        other.add(i, i, False, tool="view")

            with self.subTest(gone), tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as s:
                s.enter_context(mock.patch.object(reads, "objects", objects))
                for where, name in ((reads, "modules"), (finds, "references")):
                    s.enter_context(mock.patch.object(where, name, autospec=True))
                s.enter_context(mock.patch.object(selftest, "sabotage"))
                selftest.damage(lab, mock.Mock(ws=server.lay(Path(tmp) / "w")), Dump(REFERENCE / "main", "main"))
                self.assertEqual({c["id"]: c["status"] for c in lab.checks if c["id"].startswith("scanner.")}, {f"scanner.damage.{i}": "fail" if i == gone else "pass" for i in ids})
                self.assertLessEqual({n.removesuffix(".props") for n in nodes}, set(given))

    def test_command_line_checks(self) -> None:
        """--version молчит: названа именно эта проверка."""
        lab, plugin = Lab([]), mock.Mock(core=Path("unica"), root=HERE / "scan.py")
        lab.s = mock.Mock(workspace=HERE)
        answers = {"--help": (0, "unica 1.2.3\nunica [mcp] unica lsp unica dap", ""), "--version": (0, "", ""), "нет-такой": (2, "", "unknown command нет-такой"), "--print-core-identity": (0, "a" * 64 + "\n", "")}
        run = lambda argv, *_: subprocess.CompletedProcess(argv, *answers[argv[1]])  # noqa: E731
        with mock.patch.object(cli, "command", run), mock.patch.object(cli, "clean_env", return_value={}), mock.patch.object(cli, "kill_daemon"):
            cli.run(lab, plugin, HERE)
        self.assertEqual([c["id"] for c in lab.checks if c["status"] == "fail"], ["cli.version"])
        # у одного ядра загрузчика нет: его проверки пропущены, а не пропали
        self.assertEqual({c["id"]: c["cause"] for c in lab.checks if c["status"] == "skip"}, dict.fromkeys(("cli.bootstrap.version", "cli.bootstrap.verify"), "no-boot"))


if __name__ == "__main__":
    unittest.main()
