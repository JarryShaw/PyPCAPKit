# -*- coding: utf-8 -*-
"""No ``setUp`` installs exception-hook sentinels before importing :mod:`pcapkit`.

GitHub issue #2637. Outside development mode, ``import pcapkit`` itself installs
tbtrim's :data:`sys.excepthook` and :data:`threading.excepthook`. Under
:func:`tests._support.reimport_once_per_class` the first test of a class
imports the package afresh, so a ``setUp`` that installs its sentinels before
that import has them replaced by the import, not by the code under test. The
check then fails only for whichever test runs first in its class on a worker,
which is how ``--dist load`` turned the PyPy leg red. A call to
:func:`tests._support.install_hook_sentinels` installs them as an assignment
does, and that helper puts both hooks back after the test.

This module is unit-tier: it parses source and never imports the package.

"""
from __future__ import annotations

import ast
import os
import pathlib
import shutil
import sys
import tempfile
import textwrap
import threading
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import install_hook_sentinels
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Optional

#: Directory scanned for test classes.
TESTS = ROOT / 'tests'

#: The hook slots a sentinel is installed into.
HOOKS = frozenset({('sys', 'excepthook'), ('threading', 'excepthook')})

#: The helper that installs a sentinel into each of :data:`HOOKS`.
HELPER = install_hook_sentinels.__name__


def _purges(stmt: 'ast.stmt') -> bool:
    """Whether ``stmt`` is a call that may drop :mod:`pcapkit` from :data:`sys.modules`."""
    if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)):
        return False
    func = stmt.value.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, 'id', None)
    return name in ('reimport_once_per_class', 'purge_modules')


def _imports_pcapkit(stmt: 'ast.stmt') -> bool:
    """Whether ``stmt`` imports :mod:`pcapkit` or one of its submodules."""
    if isinstance(stmt, ast.Import):
        return any(alias.name.split('.')[0] == 'pcapkit' for alias in stmt.names)
    return isinstance(stmt, ast.ImportFrom) and (stmt.module or '').split('.')[0] == 'pcapkit'


def _sets_hook(stmt: 'ast.stmt') -> bool:
    """Whether ``stmt`` assigns to ``sys.excepthook`` or ``threading.excepthook``, or calls :data:`HELPER`."""
    if isinstance(stmt, (ast.Expr, ast.Assign)) and isinstance(stmt.value, ast.Call):
        func = stmt.value.func
        if (func.attr if isinstance(func, ast.Attribute) else getattr(func, 'id', None)) == HELPER:
            return True
    if not isinstance(stmt, ast.Assign):
        return False
    for target in stmt.targets:
        for node in ast.walk(target):
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and (node.value.id, node.attr) in HOOKS):
                return True
    return False


def _early_sentinel(method: 'ast.FunctionDef') -> 'Optional[int]':
    """The line where ``method`` sets a hook after a purge and before an import, if any.

    Only the method's own statements count, not those of a function it defines,
    such as the cleanup that puts the saved hooks back.

    """
    purged = False
    for stmt in method.body:
        if _purges(stmt):
            purged = True
        elif _imports_pcapkit(stmt):
            purged = False
        elif purged and _sets_hook(stmt):
            return stmt.lineno
    return None


def scan(source: str) -> 'tuple[int, list[tuple[str, int]]]':
    """Methods in ``source`` that purge and set a hook, and those that set it too early.

    Args:
        source: Module source text.

    Returns:
        The number of methods that purge and then set a hook, and ``(qualified
        name, line)`` for each of them that sets it before importing :mod:`pcapkit`.

    """
    pairing, offending = 0, []
    for cls in ast.walk(ast.parse(source)):
        if not isinstance(cls, ast.ClassDef):
            continue
        for method in cls.body:
            if not isinstance(method, ast.FunctionDef):
                continue
            body = method.body
            starts = [index for index, stmt in enumerate(body) if _purges(stmt)]
            if not (starts and any(_sets_hook(stmt) for stmt in body[starts[0]:])):
                continue
            pairing += 1
            line = _early_sentinel(method)
            if line is not None:
                offending.append((f'{cls.name}.{method.name}', line))
    return pairing, offending


def scan_tree() -> 'tuple[list[pathlib.Path], int, list[str]]':
    """:func:`scan` over every module under :data:`TESTS`.

    Returns:
        The modules read, the number of methods that purge and then set a hook,
        and ``path:line qualified name`` for each of them that sets it too early,
        the path relative to :data:`ROOT`.

    """
    read, pairing, found = [], 0, []  # type: list[pathlib.Path], int, list[str]
    for path in sorted(TESTS.rglob('*.py')):
        count, offending = scan(path.read_text(encoding='utf-8'))
        read.append(path)
        pairing += count
        found.extend(f'{path.relative_to(ROOT).as_posix()}:{line} {name}' for name, line in offending)
    return read, pairing, found


def _listing() -> 'list[pathlib.Path]':
    """Every ``*.py`` file under :file:`tests/`, none excluded, listed apart from the scan's own walk."""
    return sorted(pathlib.Path(top, name) for top, _, names in os.walk(ROOT / 'tests')
                  for name in names if name.endswith('.py'))


class HookSentinelImportOrderTests(unittest.TestCase):
    """The tree-wide check, and the detector's own edges."""

    maxDiff = None

    def test_no_sentinel_precedes_the_import(self) -> None:
        read, _, found = scan_tree()
        # NOTE: the tree need hold no method pairing a purge with a sentinel (#3547), so this
        # checks that the walk read every module; TreeScanTests checks what it finds.
        self.assertEqual(read, _listing(), 'the scan skipped modules under tests/')
        self.assertEqual(found, [], 'import pcapkit before installing the sentinels (GitHub issue #2637)')

    def test_detector_edges(self) -> None:
        """Flags a sentinel set between a purge and the import, and nothing else."""
        sentinel = '        sys.excepthook, threading.excepthook = a, b\n'
        cases = {
            # label: (methods flagged, setUp body after the purge)
            'sentinel before the import': (['T.setUp'], sentinel + '        import pcapkit\n'),
            'sentinel, no import': (['T.setUp'], '        threading.excepthook = b\n'),
            'import first': ([], '        import pcapkit\n' + sentinel),
            'submodule import first': ([], '        from pcapkit.utilities import exceptions\n' + sentinel),
            'restore in a nested function': ([], '        def restore():\n    ' + sentinel
                                             + '        self.addCleanup(restore)\n'),
            'helper before the import': (['T.setUp'], f'        self.sentinels = {HELPER}(self)\n'
                                         '        import pcapkit\n'),
            'helper, no import': (['T.setUp'], f'        {HELPER}(self)\n'),
            'import, then the helper': ([], f'        import pcapkit\n        self.sentinels = {HELPER}(self)\n'),
        }
        for label, (flagged, body) in cases.items():
            with self.subTest(case=label):
                source = 'class T:\n    def setUp(self):\n        reimport_once_per_class(self)\n' + body
                _, offending = scan(source)
                self.assertEqual([name for name, _ in offending], flagged)

    def test_the_helper_puts_both_hooks_back(self) -> None:
        """The helper's stand-ins fill both slots, and its cleanup restores what they replaced."""
        saved = sys.excepthook, threading.excepthook
        case = unittest.TestCase()
        try:
            sentinels = install_hook_sentinels(case)
            installed = sys.excepthook, threading.excepthook
        finally:
            case.doCleanups()
            restored = sys.excepthook, threading.excepthook
            sys.excepthook, threading.excepthook = saved
        self.assertEqual(installed, sentinels)
        self.assertTrue(set(sentinels).isdisjoint(saved))
        self.assertEqual(restored, saved)


class TreeScanTests(unittest.TestCase):
    """:func:`scan_tree` finds a pairing and reports an early sentinel by path.

    It writes its modules under a temporary :file:`tests/`, at which :data:`ROOT`
    and :data:`TESTS` are pointed.

    """

    #: Relative path -> source: a sentinel installed before the import, in a
    #: subdirectory, and one installed after it.
    MODULES = {
        'tests/nested/test_early.py': textwrap.dedent(f'''
            class T:
                def setUp(self):
                    reimport_once_per_class(self)
                    {HELPER}(self)
                    import pcapkit
        '''),
        'tests/test_late.py': textwrap.dedent('''
            class U:
                def setUp(self):
                    purge_modules(['pcapkit'])
                    import pcapkit
                    sys.excepthook = sentinel
        '''),
    }

    def setUp(self) -> None:
        root = pathlib.Path(tempfile.mkdtemp(prefix='pcapkit-2637-')).resolve()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for relative, source in self.MODULES.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding='utf-8')
        self.root = root
        patcher = mock.patch.dict(globals(), ROOT=root, TESTS=root / 'tests')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_walk_counts_both_and_flags_the_early_one(self) -> None:
        self.assertEqual(scan_tree(), ([self.root / relative for relative in sorted(self.MODULES)], 2,
                                       ['tests/nested/test_early.py:5 T.setUp']))


if __name__ == '__main__':
    unittest.main()
