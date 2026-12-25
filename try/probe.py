"""Who refers to objects of the kinds whose UUID the search tracks: released 0.18.0, the reference dump of the scanner."""
import json, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, "tests/release_scan")
from unicamap import release, server
plugin = release.get("0.18.0", Path("cache").resolve())
box = Path(tempfile.mkdtemp()); work, home = box / "work", box / "home"; home.mkdir()
work.mkdir(); shutil.copytree(server.REFERENCE / "main", work / "src")
(work / "v8project.yaml").write_text(server.PROJECT.split("- name: ext")[0], encoding="utf-8")
s = server.Server(plugin, home, work)
print(s.info.get("serverInfo"))
for at in ("Bot.Помощник", "FilterCriterion.ПоКонтрагенту", "Sequence.Партии", "IntegrationService.Шина", "Catalog.Контрагенты", "Role.Администратор"):
    r = s.call("search", {"corpus": "references", "at": f"main:{at}", "limit": 50}, 120)
    print("===", at, json.dumps(r, ensure_ascii=False)[:2500])
s.close()
