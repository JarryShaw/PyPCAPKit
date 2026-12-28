# -*- coding: utf-8 -*-
"""GitHub issue #4320: every Mimic Mode site a reader names is one its table holds.

A reader names a site through its :class:`~pcapkit.utilities.conformance.RuleSet`
table, as ``table.site`` or ``self._mimic.site``, and a misspelt one raises only
when it is read. A nested layer's error falls back to ``Raw``, and mypy and pylint,
which cannot see sites, are advisory in ``lint.yml``, so nothing else fails on it.
These checks read every :mod:`pcapkit` module with :mod:`ast` and resolve each site
against the tables as imported:

* :class:`TestCalls` -- no ``engine_verdict`` call passes a :class:`str` or a bare
  table as its site, nor a site after its table;
* :class:`TestSites` -- every ``T.site`` and literal ``T['site']`` on a module-level
  table is held, and every ``self._mimic.site`` and ``cls._mimic.site`` by each
  class whose method lookup reaches its function and whose ``_mimic`` is a table;
* :class:`TestReleasedMappings` -- every key of a released mapping is a site of the
  table read from it;
* :class:`TestFixture` -- a misspelt site in each form is reported, and the modules
  read are this tree's.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import ast
import importlib
import pathlib
import textwrap
import unittest
from typing import TYPE_CHECKING

import pcapkit
from pcapkit.utilities.conformance import RuleSet

if TYPE_CHECKING:
    from typing import Any, Iterable, Iterator

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The released ``{site: ...}`` mappings, by module, and the table each is read as.
RELEASED = (
    ('pcapkit.protocols.application.dhcpv6.const', ('DHCPV6_MIMIC_ACCEPT', 'DHCPV6_MIMIC_FLAG'), '_DHCPV6_MIMIC'),
    ('pcapkit.protocols.application.mqttv5.const', ('MQTTV5_MIMIC_ACCEPT',), '_MQTTV5_MIMIC'),
    ('pcapkit.protocols.application.mqttv311.const', ('MQTTV311_MIMIC_ACCEPT',), '_MQTTV311_MIMIC'),
    ('pcapkit.protocols.application.ntp.const', ('NTP_MIMIC_ACCEPT',), '_NTP_MIMIC'),
    ('pcapkit.protocols.application.snmpv1.const', ('SNMPV1_MIMIC',), 'pcapkit.protocols.application.snmpv1.protocol:SNMPv1'),
    ('pcapkit.protocols.application.snmpv3.const', ('_SNMPV3_MIMIC',), 'pcapkit.protocols.application.snmpv3.protocol:SNMPv3'),
)


def modules() -> 'Iterator[tuple[str, pathlib.Path, ast.Module]]':
    """Each module of :mod:`pcapkit` that names a table, with its path and tree."""
    for path in sorted((ROOT / 'pcapkit').rglob('*.py')):
        text = path.read_text(encoding='utf-8')
        if 'RuleSet' not in text and '_mimic' not in text and 'engine_verdict' not in text:
            continue
        parts = path.relative_to(ROOT).with_suffix('').parts
        yield '.'.join(parts[:-1] if parts[-1] == '__init__' else parts), path, ast.parse(text)


def owner(cls: 'type', name: 'str') -> 'type | None':
    """The class of ``cls``'s method resolution order whose body binds ``name``."""
    return next((base for base in cls.__mro__ if name in vars(base)), None)


def problems(tree: 'ast.Module', namespace: 'dict[str, Any]', candidates: 'Iterable[type]') -> 'list[str]':
    """What ``tree`` names as a site that its table does not hold.

    Args:
        tree: The module's tree.
        namespace: The module's globals, as imported.
        candidates: The classes that may inherit a method of the module's classes.

    Returns:
        Each problem, as ``'<line>: <what>'``.

    """
    found = []  # type: list[str]
    candidates = tuple(candidates)

    def tables(node: 'ast.AST', scope: 'tuple[str, str] | None') -> 'list[tuple[str, RuleSet]]':
        if isinstance(node, ast.Name) and isinstance(namespace.get(node.id), RuleSet):
            return [(node.id, namespace[node.id])]
        if isinstance(node, ast.Attribute) and node.attr == '_mimic' and isinstance(node.value, ast.Name) \
                and node.value.id in ('self', 'cls') and scope is not None:
            base = namespace.get(scope[0])
            held = []
            for cls in candidates:
                if isinstance(base, type) and issubclass(cls, base) and owner(cls, scope[1]) is base:
                    table = getattr(cls, '_mimic', None)
                    if isinstance(table, RuleSet):
                        held.append((f'{cls.__name__}._mimic', table))
            return held
        return []

    def visit(node: 'ast.AST', scope: 'tuple[str, str] | None', klass: 'str | None') -> 'None':
        if isinstance(node, ast.ClassDef) and klass is None and scope is None:
            for child in node.body:
                visit(child, None, node.name)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and klass is not None and scope is None:
            scope = (klass, node.name)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'engine_verdict':
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.append(f'{node.lineno}: engine_verdict takes a str site')
            elif first is not None and tables(first, scope):
                found.append(f'{node.lineno}: engine_verdict takes a bare table')
            if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                found.append(f'{node.lineno}: engine_verdict takes a site after its table')
        key = None  # type: Any
        if isinstance(node, ast.Attribute) and not node.attr.startswith('_') and node.attr != 'get':
            key = node.attr
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            key = node.slice.value
        if key is not None:
            for name, table in tables(node.value, scope):
                if key not in table:
                    found.append(f'{node.lineno}: {name} has no site {key!r}')
        for child in ast.iter_child_nodes(node):
            visit(child, scope, klass)

    for stmt in tree.body:
        visit(stmt, None, None)
    return found


def classes() -> 'list[type]':
    """Every class the modules of :mod:`pcapkit.protocols` define."""
    held = {}  # type: dict[int, type]
    for path in sorted((ROOT / 'pcapkit' / 'protocols').rglob('protocol.py')):
        parts = path.relative_to(ROOT).with_suffix('').parts
        module = importlib.import_module('.'.join(parts))
        for value in vars(module).values():
            if isinstance(value, type) and value.__module__.startswith('pcapkit.'):
                held[id(value)] = value
    return list(held.values())


class TestFixture(unittest.TestCase):
    """The checks report a misspelt site, and read this tree."""

    SOURCE = textwrap.dedent('''
        from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict
        T = RuleSet(Rule('tlv_type', 'wireshark', 'flag'), empty=('fid',))
        class Base:
            def read(self):
                return engine_verdict(self._mimic.tlv_tpye), engine_verdict(self._mimic.tlv_type)
        class Member(Base):
            _mimic = T
        def read():
            return (engine_verdict(T.tlv_tpye), engine_verdict(T['fdi']), engine_verdict(T.fid),
                    engine_verdict(T, 'tlv_type'), engine_verdict('tlv_type'), engine_verdict(T))
    ''')

    def test_misspelt_sites_are_reported(self) -> 'None':
        namespace = {}  # type: dict[str, Any]
        exec(compile(self.SOURCE, '<fixture>', 'exec'), namespace)  # pylint: disable=exec-used
        found = problems(ast.parse(self.SOURCE), namespace, [namespace['Base'], namespace['Member']])
        self.assertEqual(found, [
            "6: Member._mimic has no site 'tlv_tpye'",
            "10: T has no site 'tlv_tpye'",
            "10: T has no site 'fdi'",
            '11: engine_verdict takes a bare table',
            '11: engine_verdict takes a site after its table',
            '11: engine_verdict takes a str site',
            '11: engine_verdict takes a bare table',
        ])

    def test_reads_this_tree(self) -> 'None':
        self.assertEqual(pathlib.Path(pcapkit.__file__).resolve().parent, ROOT / 'pcapkit')
        self.assertTrue(any(True for _ in modules()))


class TestCalls(unittest.TestCase):
    """No ``engine_verdict`` call passes a :class:`str` or a bare table."""

    def test_calls(self) -> 'None':
        candidates = classes()
        found = []
        for name, path, tree in modules():
            namespace = vars(importlib.import_module(name))
            found.extend(f'{path.relative_to(ROOT)}:{problem}' for problem in problems(tree, namespace, candidates)
                         if 'engine_verdict' in problem)
        self.maxDiff = None
        self.assertEqual(found, [])


class TestSites(unittest.TestCase):
    """Every site a reader names through its table is held."""

    def test_sites(self) -> 'None':
        candidates = classes()
        found = []
        count = 0
        for name, path, tree in modules():
            namespace = vars(importlib.import_module(name))
            count += 1
            found.extend(f'{path.relative_to(ROOT)}:{problem}' for problem in problems(tree, namespace, candidates)
                         if 'engine_verdict' not in problem)
        self.assertGreater(count, 0)
        self.maxDiff = None
        self.assertEqual(found, [])


class TestReleasedMappings(unittest.TestCase):
    """Every key of a released mapping is a site of its table."""

    def test_keys_are_sites(self) -> 'None':
        for module, mappings, table in RELEASED:
            const = importlib.import_module(module)
            if ':' in table:
                where, klass = table.split(':')
                rules = getattr(importlib.import_module(where), klass)._mimic  # pylint: disable=protected-access
            else:
                rules = getattr(const, table)
            for mapping in mappings:
                with self.subTest(mapping=mapping):
                    self.assertTrue(getattr(const, mapping))
                    self.assertEqual([key for key in getattr(const, mapping) if key not in rules], [])


if __name__ == '__main__':
    unittest.main()
