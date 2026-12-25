"""Что показывать на карте: группы операций и данные, которые они читают и пишут."""

from __future__ import annotations

FAMILIES = [   # группа, начала имён операций, данные
    ("Запись: объекты и подсистемы", ("object.", "subsystem", "childSubsystem", "content.", "relation.", "help.", "support", "panels.", "homePage.", "extension."), "Описатели объектов"),
    ("Запись: реквизиты и состав", ("attribute.", "tabularSection.", "dimension.", "resource.", "enumValue.", "column.", "command.", "predefinedItem."), "Описатели объектов"),
    ("Запись: роли", ("role.", "right."), "Права"),
    ("Запись: формы", ("form.", "item.", "event."), "Формы"),
    ("Запись: код", ("code.",), "Модули BSL"),
    ("Запись: макеты и СКД", ("template.", "data", "query.", "field", "parameter.", "calculatedField", "total.", "variant."), "Макеты и СКД"),
    ("Запись: XDTO", ("objectType", "valueType", "property.", "type."), "XDTO"),
    ("Запись: внешние источники", ("table.", "cube.", "function."), "Описатели объектов"),
]
TOOLS = {"view": "Описатели объектов", "search": "Модули BSL", "check": "Валидаторы", "diff": "Описатели объектов", "resolve": "Раскладка файлов", "apply": "Описатели объектов", "docs": "Справка", "run": "Запуск 1С",
         "dependencies.install": "Движки", "task.get": "Задания", "task.result": "Задания", "task.cancel": "Задания"}
SOURCES = {"Описатели объектов": "XML объектов конфигурации", "Формы": "Form.xml и описатели форм", "Макеты и СКД": "Template.xml: схемы компоновки и табличные документы", "Права": "Rights.xml ролей", "XDTO": "Package.bin пакетов", "Модули BSL": "Файлы .bsl",
           "Имена и синонимы": "Поиск corpus=names", "Ссылки": "Поиск corpus=references", "Граф вызовов": "bsl-analyzer: Caller, Callee, символы", "Раскладка файлов": "Путь ↔ логический адрес", "Валидаторы": "unica.check", "Справка": "unica.docs",
           "Движки": "bsl-analyzer и v8-runner", "Задания": "unica.task.*", "Запуск 1С": "unica.run и v8-runner"}


def group_of(unit: str) -> str:
    if unit in TOOLS:
        return "Инструменты"
    if unit.startswith("run "):
        return "Запуск: операции run"
    if unit.startswith("props.set "):
        return "Запись: свойства (props.set)"
    if unit.startswith("item.add "):
        return "Запись: элементы форм (item.add)"
    return next((g for g, p, _ in FAMILIES if unit.startswith(p)), "Прочее")


def table_of(unit: str) -> str:
    if unit in TOOLS:
        return TOOLS[unit]
    if unit.startswith("run "):
        return "Запуск 1С"
    if unit.startswith("props.set "):
        return "Описатели объектов"
    return next((t for _, p, t in FAMILIES if unit.startswith(p)), "Описатели объектов")
