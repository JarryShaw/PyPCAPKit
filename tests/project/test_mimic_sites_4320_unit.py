# -*- coding: utf-8 -*-
"""GitHub issue #4320: every Mimic Mode site a reader names is one its table holds.

A reader names a site through its :class:`~pcapkit.utilities.conformance.RuleSet`
table, as ``table.site`` or ``self._mimic.site``, and a misspelt one raises only
when it is read. A nested layer's error falls back to ``Raw``, and mypy and pylint,
which cannot see sites, are advisory in ``lint.yml``, so nothing else fails on it.
These checks read every :mod:`pcapkit` module with :mod:`ast` and resolve each site
against the tables as imported:

* :class:`TestCalls` -- no call passes a :class:`str` or a bare table where its
  function takes a parameter annotated ``Site``, as ``engine_verdict`` and the
  helpers that hand one on do (#4326), nor ``engine_verdict`` a site after its table;
* :class:`TestSites` -- every ``T.site`` and literal ``T['site']`` on a module-level
  table is held, and every ``self._mimic.site`` and ``cls._mimic.site`` by each
  class whose method lookup reaches its function and whose ``_mimic`` is a table,
  read directly or through a local bound to the table (#4326);
* :class:`TestReleasedMappings` -- every key of a released mapping is a site of the
  table read from it;
* :class:`TestFixture` -- a misspelt site in each form is reported, and the modules
  read are this tree's.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import ast
import importlib
import inspect
import pathlib
import textwrap
import unittest
from typing import TYPE_CHECKING

import pcapkit
from pcapkit.utilities.conformance import RuleSet

if TYPE_CHECKING:
    from typing import Any, Iterable, Iterator

    #: Each local bound to a table, by name, as the tables it may be.
    Aliases = dict[str, list[tuple[str, RuleSet]]]

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The released ``{site: ...}`` mappings, by module, and the table each is read as.
RELEASED = (
    ('pcapkit.protocols.application.dhcpv6.mimic', ('DHCPV6_MIMIC_ACCEPT', 'DHCPV6_MIMIC_FLAG'),
     'pcapkit.protocols.application.dhcpv6.mimic:MIMIC_RULES'),
    ('pcapkit.protocols.application.mqttv5.mimic', ('MQTTV5_MIMIC_ACCEPT',),
     'pcapkit.protocols.application.mqttv5.mimic:MIMIC_RULES'),
    ('pcapkit.protocols.application.mqttv311.mimic', ('MQTTV311_MIMIC_ACCEPT',),
     'pcapkit.protocols.application.mqttv311.mimic:MIMIC_RULES'),
    ('pcapkit.protocols.application.ntp.mimic', ('NTP_MIMIC_ACCEPT',),
     'pcapkit.protocols.application.ntp.mimic:MIMIC_RULES'),
    ('pcapkit.protocols.application.snmpv1.mimic', ('SNMPV1_MIMIC',),
     'pcapkit.protocols.application.snmpv1.protocol:SNMPv1'),
    ('pcapkit.protocols.application.snmpv3.mimic', ('_SNMPV3_MIMIC',),
     'pcapkit.protocols.application.snmpv3.protocol:SNMPv3'),
)


def modules() -> 'Iterator[tuple[str, pathlib.Path, ast.Module]]':
    """Each module of :mod:`pcapkit` that names a table or may call a ``Site``
    helper, as every protocol module may, with its path and tree."""
    for path in sorted((ROOT / 'pcapkit').rglob('*.py')):
        text = path.read_text(encoding='utf-8')
        if 'RuleSet' not in text and '_mimic' not in text and 'engine_verdict' not in text \
                and ROOT / 'pcapkit' / 'protocols' not in path.parents:
            continue
        parts = path.relative_to(ROOT).with_suffix('').parts
        yield '.'.join(parts[:-1] if parts[-1] == '__init__' else parts), path, ast.parse(text)


def owner(cls: 'type', name: 'str') -> 'type | None':
    """The class of ``cls``'s method resolution order whose body binds ``name``."""
    return next((base for base in cls.__mro__ if name in vars(base)), None)


def names_site(annotation: 'Any') -> 'bool':
    """Whether the string ``annotation`` names ``Site``, as ``'Site | None'`` does, or a
    string it holds does, as under ``from __future__ import annotations``."""
    if not isinstance(annotation, str):
        return False
    try:
        tree = ast.parse(annotation, mode='eval')
    except SyntaxError:
        return False
    return any(isinstance(node, ast.Name) and node.id == 'Site'
               or isinstance(node, ast.Constant) and names_site(node.value) for node in ast.walk(tree))


def site_parameters(function: 'Any', *, bound: 'bool') -> 'dict[int | str, str]':
    """The parameters of ``function`` annotated with ``Site``, by position and by keyword.

    Args:
        function: A function, or a :class:`staticmethod` or :class:`classmethod` of one.
        bound: Whether the call binds the first parameter, as ``self.f(...)`` does.

    Returns:
        Each such parameter's name, keyed by its position in the call and by its name.

    """
    if isinstance(function, (staticmethod, classmethod)):
        bound = bound and isinstance(function, classmethod)
        function = function.__func__
    code = getattr(function, '__code__', None)
    if code is None:
        return {}
    annotations = inspect.get_annotations(function)
    names = code.co_varnames[:code.co_argcount + code.co_kwonlyargcount]
    held = {}  # type: dict[int | str, str]
    for index, name in enumerate(names):
        if not names_site(annotations.get(name)):
            continue
        held[name] = name
        if int(bound) <= index < code.co_argcount:
            held[index - int(bound)] = name
    return held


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
    candidates = set(candidates)

    trees = {}  # type: dict[type, list[type]]
    reached = {}  # type: dict[tuple[str, str], list[type]]

    def reaching(scope: 'tuple[str, str] | None') -> 'list[type]':
        """The candidates whose lookup of the scope's method reaches its class's."""
        if scope is None:
            return []
        if scope not in reached:
            base = namespace.get(scope[0])
            if isinstance(base, type) and base not in trees:
                below, seen = [base], {base}
                for cls in below:  # NOTE: Grows as it runs, to walk each subclass once.
                    for sub in type.__subclasses__(cls):
                        if sub not in seen:
                            seen.add(sub)
                            below.append(sub)
                trees[base] = below
            reached[scope] = [cls for cls in (trees[base] if isinstance(base, type) else [])
                              if (cls is base or cls in candidates) and owner(cls, scope[1]) is base]
        return reached[scope]

    def tables(node: 'ast.AST', scope: 'tuple[str, str] | None', aliases: 'Aliases') -> 'list[tuple[str, RuleSet]]':
        if isinstance(node, ast.Name) and node.id in aliases:
            return aliases[node.id]
        if isinstance(node, ast.Name) and isinstance(namespace.get(node.id), RuleSet):
            return [(node.id, namespace[node.id])]
        if isinstance(node, ast.Attribute) and node.attr == '_mimic' and isinstance(node.value, ast.Name) \
                and node.value.id in ('self', 'cls'):
            return [(f'{cls.__name__}._mimic', cls._mimic) for cls in reaching(scope)
                    if isinstance(getattr(cls, '_mimic', None), RuleSet)]
        if isinstance(node, ast.IfExp):
            body, orelse = tables(node.body, scope, aliases), tables(node.orelse, scope, aliases)
            return body + orelse if body and orelse else []
        return []

    def callees(node: 'ast.Call', scope: 'tuple[str, str] | None') -> 'list[tuple[Any, bool]]':
        func = node.func
        if isinstance(func, ast.Name):
            return [(namespace.get(func.id), False)]
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id in ('self', 'cls'):
                return [(inspect.getattr_static(cls, func.attr, None), True) for cls in reaching(scope)]
            module = namespace.get(func.value.id)
            if inspect.ismodule(module):
                return [(getattr(module, func.attr, None), False)]
        return []

    def check_call(node: 'ast.Call', scope: 'tuple[str, str] | None', aliases: 'Aliases') -> 'None':
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', None)
        given = {}  # type: dict[int | str, ast.expr]
        for index, arg in enumerate(node.args):
            if isinstance(arg, ast.Starred):
                break
            given[index] = arg
        given.update((keyword.arg, keyword.value) for keyword in node.keywords if keyword.arg is not None)
        sites = {}  # type: dict[int | str, str]
        for function, bound in callees(node, scope):
            sites.update(site_parameters(function, bound=bound))
        for where in sorted({where for where in sites if where in given}, key=str):
            arg = given[where]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found.append(f'{node.lineno}: {name} takes a str site')
            elif tables(arg, scope, aliases):
                found.append(f'{node.lineno}: {name} takes a bare table')
        if name == 'engine_verdict' and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) \
                and isinstance(node.args[1].value, str):
            found.append(f'{node.lineno}: engine_verdict takes a site after its table')

    def bind(function: 'ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda', scope: 'tuple[str, str] | None',
             aliases: 'Aliases') -> 'Aliases':
        """The aliases in ``function``: those of its enclosing scopes, and each local it
        binds only to tables, less the names it binds otherwise."""
        held = {name: value for name, value in aliases.items()
                if name not in {arg.arg for arg in ast.walk(function.args) if isinstance(arg, ast.arg)}}
        if isinstance(function, ast.Lambda):
            return held
        values = {}  # type: dict[int, ast.expr]
        for node in ast.walk(function):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                values[id(node.targets[0])] = node.value
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and isinstance(node.target, ast.Name) \
                    and node.value is not None:
                values[id(node.target)] = node.value
        bound = {}  # type: dict[str, list[tuple[str, RuleSet]] | None]
        for node in ast.walk(function):
            names = []  # type: list[tuple[str, ast.expr | None]]
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                names = [(node.id, values.get(id(node)))]
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not function:
                names = [(node.name, None)]
            elif isinstance(node, ast.alias):
                names = [((node.asname or node.name).partition('.')[0], None)]
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                names = [(name, None) for name in node.names]
            elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
                names = [(node.name, None)]
            elif isinstance(node, ast.MatchMapping) and node.rest:
                names = [(node.rest, None)]
            for name, value in names:
                resolved = [] if value is None else tables(value, scope, held)
                previous = bound.get(name, [])
                bound[name] = previous + resolved if resolved and previous is not None else None
        for name, value in bound.items():
            held.pop(name, None)
            if value:
                held[name] = value
        return held

    def visit(node: 'ast.AST', scope: 'tuple[str, str] | None', klass: 'str | None', aliases: 'Aliases') -> 'None':
        if isinstance(node, ast.ClassDef) and klass is None and scope is None:
            for child in node.body:
                visit(child, None, node.name, aliases)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and klass is not None and scope is None:
            scope = (klass, node.name)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            aliases = bind(node, scope, aliases)
        if isinstance(node, ast.Call):
            check_call(node, scope, aliases)
        key = None  # type: Any
        if isinstance(node, ast.Attribute) and not node.attr.startswith('_') and node.attr != 'get':
            key = node.attr
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            key = node.slice.value
        if key is not None:
            for name, table in tables(node.value, scope, aliases):
                if key not in table:
                    found.append(f'{node.lineno}: {name} has no site {key!r}')
        for child in ast.iter_child_nodes(node):
            visit(child, scope, klass, aliases)

    for stmt in tree.body:
        visit(stmt, None, None, {})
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
    """The checks report a misspelt site and a site passed as a :class:`str` or a bare
    table, through a local alias too, and read this tree."""

    SOURCE = textwrap.dedent('''
        from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict
        T = RuleSet(Rule('tlv_type', 'wireshark', 'flag'), empty=('fid',))
        class Base:
            def read(self):
                return engine_verdict(self._mimic.tlv_tpye), engine_verdict(self._mimic.tlv_type)
            @classmethod
            def conform(cls, rule: 'Site', message: 'str'): ...
            def plain(self, message: 'str'): ...
            def alias(self):
                m = self._mimic
                return m.tlv_tpye, self.conform('tlv_type', 'x'), self.conform(m, 'x'), self.plain('x')
        class Member(Base):
            _mimic = T
        def read():
            return (engine_verdict(T.tlv_tpye), engine_verdict(T['fdi']), engine_verdict(T.fid),
                    engine_verdict(T, 'tlv_type'), engine_verdict('tlv_type'), engine_verdict(T))
        def helper(code, site: 'Site | None', *, other: 'Site' = None): ...
        def call(code):
            m = T
            k = T
            n = T if code else None
            k = None
            return helper(1, 'fid', other=m), helper(1, T.fid, other='fid'), m.fdi, n.fdi, k.fdi
    ''')

    def test_misspelt_sites_are_reported(self) -> 'None':
        namespace = {}  # type: dict[str, Any]
        exec(compile(self.SOURCE, '<fixture>', 'exec'), namespace)  # pylint: disable=exec-used
        found = problems(ast.parse(self.SOURCE), namespace, [namespace['Base'], namespace['Member']])
        self.assertEqual(found, [
            "6: Member._mimic has no site 'tlv_tpye'",
            "12: Member._mimic has no site 'tlv_tpye'",
            '12: conform takes a str site',
            '12: conform takes a bare table',
            "16: T has no site 'tlv_tpye'",
            "16: T has no site 'fdi'",
            '17: engine_verdict takes a bare table',
            '17: engine_verdict takes a site after its table',
            '17: engine_verdict takes a str site',
            '17: engine_verdict takes a bare table',
            '24: helper takes a str site',
            '24: helper takes a bare table',
            '24: helper takes a str site',
            "24: T has no site 'fdi'",
        ])

    def test_reads_this_tree(self) -> 'None':
        self.assertEqual(pathlib.Path(pcapkit.__file__).resolve().parent, ROOT / 'pcapkit')
        self.assertTrue(any(True for _ in modules()))


class TestCalls(unittest.TestCase):
    """No call passes a :class:`str` or a bare table as a ``Site``."""

    def test_calls(self) -> 'None':
        candidates = classes()
        found = []
        for name, path, tree in modules():
            namespace = vars(importlib.import_module(name))
            found.extend(f'{path.relative_to(ROOT)}:{problem}' for problem in problems(tree, namespace, candidates)
                         if ' takes ' in problem)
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
                         if ' takes ' not in problem)
        self.assertGreater(count, 0)
        self.maxDiff = None
        self.assertEqual(found, [])


class TestReleasedMappings(unittest.TestCase):
    """Every key of a released mapping is a site of its table."""

    def test_keys_are_sites(self) -> 'None':
        for module, mappings, table in RELEASED:
            const = importlib.import_module(module)
            if ':' in table:
                where, name = table.split(':')
                rules = getattr(importlib.import_module(where), name)
                rules = rules if isinstance(rules, RuleSet) else rules._mimic  # pylint: disable=protected-access
            else:
                rules = getattr(const, table)
            for mapping in mappings:
                with self.subTest(mapping=mapping):
                    self.assertTrue(getattr(const, mapping))
                    self.assertEqual([key for key in getattr(const, mapping) if key not in rules], [])


if __name__ == '__main__':
    unittest.main()
