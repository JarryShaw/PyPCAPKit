# -*- coding: utf-8 -*-
"""No assertion reads a fill-at-exit collector's list inside the collector's own block (#3649).

:func:`tests._support.collect_protocol_warnings`, :func:`~tests._support.collect_warnings`,
:func:`~tests._support.collect_logs_and_warnings` and :func:`tests.protocols._rebuild.reported`
fill their list once the block ends, though ``reported`` adds each log record as it
arrives, so an assertion on the list inside the block reads it before it fills. Every
module under :file:`tests/` is parsed, and an ``assert`` statement or a ``self.assert*``
call in such a block fails the sweep when it reads the collector's ``as`` target, unless
a function or lambda the block defines holds it. A collector is recognised through the
module's absolute imports, under any alias or through its module.

This module is unit-tier: it parses source and never imports the package.

"""
from __future__ import annotations

import ast
import os
import pathlib
import textwrap
import unittest
from typing import TYPE_CHECKING

from tests import _sources
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Iterable, Iterator, Optional

#: Directory scanned for test modules.
TESTS = ROOT / 'tests'

#: The collectors whose list fills once the block ends, by dotted name.
#: ``collect_logged_and_caught`` is not one: both of its lists fill as the block runs.
COLLECTORS = frozenset({
    'tests._support.collect_logs_and_warnings',
    'tests._support.collect_protocol_warnings',
    'tests._support.collect_warnings',
    'tests.protocols._rebuild.reported',
})

#: Modules the sweep reads but does not hold to it, relative to the repository root.
EXEMPT = frozenset({
    # The collectors' contract test, which asserts inside a block that the list has not filled yet.
    'tests/test_warning_collectors_3649_unit.py',
})

#: The nodes whose body runs when called rather than where it is written.
_DEFERRED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _dotted(node: 'ast.AST') -> 'Optional[str]':
    """``a.b`` for the expression ``a.b``, or ``None`` if ``node`` is not a dotted name."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = _dotted(node.value)
        return None if head is None else f'{head}.{node.attr}'
    return None


def _bindings(tree: 'ast.Module') -> 'dict[str, str]':
    """Each name the module's absolute imports bind, and the dotted name it stands for."""
    bound = {}  # type: dict[str, str]
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and not node.level:
            for alias in node.names:
                bound[alias.asname or alias.name] = f'{node.module}.{alias.name}'
        elif isinstance(node, ast.Import):
            for alias in node.names:
                # ``import a.b as m`` binds ``m``; ``import a.b`` binds ``a``.
                head = alias.name.partition('.')[0]
                bound[alias.asname or head] = alias.name if alias.asname else head
    return bound


def _collector(item: 'ast.withitem', bound: 'dict[str, str]') -> 'Optional[str]':
    """The collector ``item`` enters, by dotted name, if it enters one."""
    call = item.context_expr
    name = _dotted(call.func) if isinstance(call, ast.Call) else None
    if name is None:
        return None
    head, dot, rest = name.partition('.')
    name = bound.get(head, head) + dot + rest
    return name if name in COLLECTORS else None


def _target(node: 'ast.AST') -> 'Optional[str]':
    """The dotted name an ``as`` target stores into: ``m`` for ``as m`` and for ``as m[key]``."""
    while isinstance(node, ast.Subscript):
        node = node.value
    return _dotted(node)


def _running(nodes: 'Iterable[ast.AST]') -> 'Iterator[ast.AST]':
    """Each of ``nodes`` and each node they hold, leaving out any function or lambda and what it holds."""
    todo = [node for node in nodes if not isinstance(node, _DEFERRED)]
    while todo:
        node = todo.pop()
        yield node
        todo.extend(child for child in ast.iter_child_nodes(node) if not isinstance(child, _DEFERRED))


def _is_assertion(node: 'ast.AST') -> bool:
    """Whether ``node`` is an ``assert`` statement or a ``self.assert*`` call."""
    if isinstance(node, ast.Assert):
        return True
    func = node.func if isinstance(node, ast.Call) else None
    return (isinstance(func, ast.Attribute) and func.attr.startswith('assert')
            and isinstance(func.value, ast.Name) and func.value.id == 'self')


def _hits(tree: 'ast.Module', _source: 'str') -> 'tuple[tuple[int, str], ...]':
    """:func:`scan` of a module parsed as ``tree``, for :func:`tests._sources.parsed`."""
    bound, hits = _bindings(tree), set()  # type: dict[str, str], set[tuple[int, str]]
    for node in ast.walk(tree):
        if not isinstance(node, (ast.With, ast.AsyncWith)):
            continue
        targets = {}  # type: dict[str, str]
        for item in node.items:
            collector = _collector(item, bound)
            target = None if item.optional_vars is None else _target(item.optional_vars)
            if collector is not None and target is not None:
                targets[target] = collector
        if not targets:
            continue
        for inner in _running(node.body):
            if _is_assertion(inner):
                read = {_dotted(child) for child in ast.walk(inner)}
                hits.update((inner.lineno, collector) for target, collector in targets.items() if target in read)
    return tuple(sorted(hits))


def scan(source: 'str') -> 'list[tuple[int, str]]':
    """Each assertion in ``source`` that reads a fill-at-exit collector's list inside its block.

    Args:
        source: Module source text.

    Returns:
        ``(line, collector)`` for each, the collector by dotted name, in line order.

    """
    return list(_hits(ast.parse(source), source))


def scan_tree() -> 'tuple[list[pathlib.Path], list[tuple[str, int, str]]]':
    """:func:`scan` over every module under :data:`TESTS`.

    Returns:
        The modules read, and ``(path, line, collector)`` for each assertion found,
        the path relative to :data:`ROOT`.

    """
    read, found = [], []  # type: list[pathlib.Path], list[tuple[str, int, str]]
    for path in sorted(TESTS.rglob('*.py')):
        relative = path.relative_to(ROOT).as_posix()
        read.append(path)
        found.extend((relative, line, collector) for line, collector in _sources.parsed(path, _hits))
    return read, found


def _listing() -> 'list[pathlib.Path]':
    """Every ``*.py`` file under :file:`tests/`, none excluded, listed apart from the scan's own walk."""
    return sorted(pathlib.Path(top, name) for top, _, names in os.walk(ROOT / 'tests')
                  for name in names if name.endswith('.py'))


class CollectorBlockAssertionTests(unittest.TestCase):
    """The tree-wide check, and the detector's own edges."""

    maxDiff = None

    def test_no_assertion_reads_a_list_inside_its_block(self) -> None:
        read, found = scan_tree()
        self.assertEqual(read, _listing(), 'the scan skipped modules under tests/')
        self.assertEqual([f'{path}:{line} {collector}' for path, line, collector in found if path not in EXEMPT], [],
                         "assert on a collector's list once its block ends (#3649)")

    def test_the_exempt_reads_are_found(self) -> None:
        """The contract test reads each collector's list inside its block, so a scan that matches nothing fails."""
        _, found = scan_tree()
        self.assertEqual(sorted({collector for path, _, collector in found if path in EXEMPT}), sorted(COLLECTORS),
                         'the scan missed a read the contract test makes on purpose, so it cannot be trusted')

    def test_detector_edges(self) -> None:
        """Flags a read of the ``as`` target inside the block, through any import, and nothing else."""
        cases = {
            # label: (lines flagged, source)
            'a self.assert* call': ([3], '''
                from tests._support import collect_warnings
                with collect_warnings() as messages:
                    self.assertEqual(messages, [])
            '''),
            'an assert statement, nested': ([5], '''
                from tests._support import collect_warnings
                with collect_warnings() as messages:
                    for case in CASES:
                        with self.subTest(case=case):
                            assert not messages
            '''),
            'an alias, after another item': ([3], '''
                from tests.protocols._rebuild import reported as _reported
                with mimic(None), _reported() as reported:
                    self.assertIn('warned: x', reported)
            '''),
            'through the module': ([5, 7, 9], '''
                from tests import _support
                import tests._support
                import tests._support as support
                with _support.collect_logs_and_warnings() as messages:
                    self.assertEqual(messages, [])
                with tests._support.collect_protocol_warnings() as messages:
                    self.assertEqual(messages, [])
                with support.collect_warnings() as messages:
                    self.assertEqual(messages, [])
            '''),
            'a subscript or attribute target': ([3, 5], '''
                from tests.protocols._rebuild import reported
                with reported() as found[value]:
                    self.assertEqual(found['scapy'], [])
                with reported() as self.found:
                    self.assertEqual(self.found, [])
                    self.assertEqual(result, [])
            '''),
            'after the block': ([], '''
                from tests._support import collect_warnings
                with collect_warnings() as messages:
                    self.assertEqual(result, [])
                self.assertEqual(messages, [])
            '''),
            'in a function the block defines': ([], '''
                from tests._support import collect_warnings
                with collect_warnings() as messages:
                    self.addCleanup(lambda: self.assertEqual(messages, []))
                    def check():
                        self.assertEqual(messages, [])
            '''),
            'a collector filling live': ([], '''
                from tests._support import collect_logged_and_caught
                with collect_logged_and_caught() as (logged, caught):
                    self.assertEqual((logged, caught), ([], []))
            '''),
            'a name no import binds to a collector': ([], '''
                def reported(): ...
                with reported() as messages, self.reported() as more:
                    self.assertEqual((messages, more), ([], []))
            '''),
        }
        for label, (flagged, source) in cases.items():
            with self.subTest(case=label):
                self.assertEqual([line for line, _ in scan(textwrap.dedent(source).lstrip('\n'))], flagged)


if __name__ == '__main__':
    unittest.main()
