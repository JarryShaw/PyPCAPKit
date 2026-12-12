# -*- coding: utf-8 -*-
"""A crawler run as a script exits ``0`` once it has written its module (#3605).

Each crawler's ``__main__`` guard ended ``sys.exit(Crawler())``. ``sys.exit`` exits
``0`` on ``None`` and with the code on an ``int``; any other code CPython prints to
stderr and exits ``1`` on, so ``python -m pcapkit.vendor.<name>`` exited ``1`` after
its write. The guard now only instantiates the crawler.

* ``ScriptExitTests`` runs crawlers as ``python -m`` does, in a child interpreter,
  with the write sent to a temporary file. Nothing is fetched: each reads its
  ``DATA`` literal.
* ``GuardTests`` reads every crawler's guard by AST, and runs it as ``__main__``
  with ``Vendor.__init__`` stubbed, so nothing is fetched or written.

"""
from __future__ import annotations

import ast
import collections
import importlib.util
import os
import pathlib
import runpy
import subprocess  # nosec: B404
import sys
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import scale_timeout
from tests.vendor._crawler import ROOT, defined_crawlers, import_from_checkout

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: Whether the crawlers import: they need ``requests`` and ``bs4``, as in
#: tests/vendor/test_crawler_reachability_unit.py.
HAS_CRAWLER_DEPS = all(importlib.util.find_spec(name) is not None for name in ('requests', 'bs4'))

#: Crawlers reading a ``DATA`` literal, by module and class: one whose module
#: imports ``sys`` for its guard alone, and one that keeps it for ``sys.path``.
DATA_CRAWLERS = {'linux.arphrd': 'ARPHRD', 'ipx.socket': 'Socket'}

#: What ``runpy`` warns when a package imports its own submodule, as each crawler
#: package does; ``python -m`` warns it too, before the guard runs.
RUNPY_WARNING = r"'[\w.]+' found in sys\.modules after import of package"

#: Written to stderr by ``CHILD`` just before the run, so the test reads only
#: what the run itself writes, not the import's warnings.
MARK = '--- the crawler runs (#3605) ---'

#: The child interpreter: the imports ``python -m`` makes before it runs the target,
#: then the run, as ``__main__``. ``argv`` is the target, the file to write, whether
#: ``Vendor._request`` raises, ``MARK`` and ``RUNPY_WARNING``.
CHILD = '''\
import runpy
import sys
import warnings

from pcapkit.vendor import default

target, dest, mode, mark, runpy_warning = sys.argv[1:]
__import__(target)
default.Vendor._dest_path = classmethod(lambda cls: dest)
if mode == 'raise':
    def _request(self):
        raise RuntimeError('crawler failed')
    default.Vendor._request = _request
print(default.__file__)
warnings.filterwarnings('ignore', runpy_warning, RuntimeWarning)
sys.stderr.write(mark + '\\n')
sys.stderr.flush()
runpy.run_module(target, run_name='__main__', alter_sys=True)
'''


def is_main_guard(node: 'ast.stmt') -> 'bool':
    """Whether ``node`` is an ``if __name__ == '__main__':`` block."""
    return (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
            and isinstance(node.test.left, ast.Name) and node.test.left.id == '__name__'
            and len(node.test.comparators) == 1
            and isinstance(node.test.comparators[0], ast.Constant)
            and node.test.comparators[0].value == '__main__')


def is_exit(node: 'ast.Call') -> 'bool':
    """Whether ``node`` calls ``sys.exit``, ``exit``, ``quit`` or ``SystemExit``."""
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr == 'exit' and isinstance(func.value, ast.Name) and func.value.id == 'sys'
    return isinstance(func, ast.Name) and func.id in ('exit', 'quit', 'SystemExit')


def calls_of(node: 'ast.AST', names: 'frozenset[str]') -> 'list[ast.Call]':
    """The calls under ``node`` of a class named in ``names``."""
    return [call for call in ast.walk(node) if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name) and call.func.id in names]


@unittest.skipUnless(HAS_CRAWLER_DEPS, 'requests and/or beautifulsoup4 not installed')
class ScriptExitTests(unittest.TestCase):
    """A crawler run as ``python -m``, in a child interpreter."""

    def setUp(self) -> None:
        import_from_checkout(self, 'pcapkit.vendor.default')

    def run_script(self, target: 'str', mode: 'str') -> 'tuple[int, str, Optional[str]]':
        """Run ``target`` as a script: its exit status, the run's stderr and what it wrote."""
        env = {key: value for key, value in os.environ.items()
               if not key.startswith('PCAPKIT_')
               and key not in ('PYTHONSAFEPATH', 'PYTHONWARNINGS', 'PYTHONDEVMODE')}
        env['PYTHONPATH'] = os.pathsep.join(filter(None, (str(ROOT), os.environ.get('PYTHONPATH'))))
        with tempfile.TemporaryDirectory(prefix='pcapkit-vendor-3605-') as tmp:
            dest = pathlib.Path(tmp, 'const.py')
            result = subprocess.run([sys.executable, '-c', CHILD,  # nosec: B603
                                     f'pcapkit.vendor.{target}', str(dest), mode, MARK, RUNPY_WARNING],
                                    cwd=ROOT, env=env, capture_output=True, text=True,
                                    timeout=scale_timeout(120), check=False)
            written = dest.read_text(encoding='utf-8') if dest.exists() else None

        _, mark, stderr = result.stderr.partition(MARK + '\n')
        self.assertTrue(mark, f'the child failed before the run:\n{result.stderr}')
        origin = pathlib.Path(result.stdout.strip()).resolve()
        if ROOT not in origin.parents:
            self.skipTest(f'the child imported {origin}, outside {ROOT}')
        return result.returncode, stderr, written

    def test_a_script_run_exits_0_and_writes_nothing_to_stderr(self) -> None:
        for target, name in DATA_CRAWLERS.items():
            with self.subTest(target=target):
                status, stderr, written = self.run_script(target, 'write')
                self.assertEqual((status, stderr), (0, ''),
                                 f'python -m pcapkit.vendor.{target} exits {status} after its write')
                self.assertIn(f'\nclass {name}(', written or '')

    def test_a_script_run_that_raises_exits_1(self) -> None:
        for target in DATA_CRAWLERS:
            with self.subTest(target=target):
                status, stderr, written = self.run_script(target, 'raise')
                self.assertEqual(status, 1, stderr)
                self.assertIn('RuntimeError: crawler failed', stderr)
                self.assertIsNone(written)


@unittest.skipUnless(HAS_CRAWLER_DEPS, 'requests and/or beautifulsoup4 not installed')
class GuardTests(unittest.TestCase):
    """Every crawler module's ``__main__`` guard."""

    if TYPE_CHECKING:
        Vendor: 'Any'
        crawlers: 'dict[str, frozenset[str]]'

    def setUp(self) -> None:
        vendor, default = import_from_checkout(self, 'pcapkit.vendor', 'pcapkit.vendor.default')
        self.Vendor = default.Vendor
        found = collections.defaultdict(set)  # type: dict[str, set[str]]
        for crawler in defined_crawlers(vendor, self.Vendor).values():
            found[crawler.__module__].add(crawler.__name__)
        self.crawlers = {module: frozenset(names) for module, names in sorted(found.items())}
        self.assertTrue(self.crawlers, 'no crawler found under pcapkit/vendor/')

    def test_no_guard_exits_with_its_crawler(self) -> None:
        old, missing = {}, []  # type: dict[str, str], list[str]
        for module, names in self.crawlers.items():
            path = ROOT.joinpath(*module.split('.')).with_suffix('.py')
            source = path.read_text(encoding='utf-8')
            guards = [node for node in ast.parse(source, filename=str(path)).body if is_main_guard(node)]
            if len(guards) != 1 or not calls_of(guards[0], names):
                missing.append(module)
                continue
            for node in ast.walk(guards[0]):
                if isinstance(node, ast.Call) and is_exit(node) and any(calls_of(arg, names) for arg in node.args):
                    old[module] = str(ast.get_source_segment(source, node))
        self.assertEqual(missing, [], 'these crawler modules have no __main__ guard instantiating their crawler')
        self.assertEqual(old, {}, 'these guards exit with the crawler instance, which CPython prints and exits 1 on')

    def run_guard(self, module: 'str') -> 'tuple[Any, list[str]]':
        """Run ``module`` as ``__main__``: its exit code, and the crawlers it built."""
        built = []  # type: list[str]

        def init(crawler: 'Any') -> None:
            built.append(type(crawler).__name__)

        with mock.patch.object(self.Vendor, '__init__', init), warnings.catch_warnings():
            warnings.filterwarnings('ignore', RUNPY_WARNING, RuntimeWarning)
            try:
                runpy.run_module(module, run_name='__main__')
            except SystemExit as error:
                return error.code, built
        return None, built

    def test_every_guard_instantiates_its_crawler_and_exits_0(self) -> None:
        exits, made = {}, {}  # type: dict[str, str], dict[str, list[str]]
        for module, names in self.crawlers.items():
            code, built = self.run_guard(module)
            if code not in (None, 0):
                exits[module] = type(code).__name__
            if len(built) != 1 or built[0] not in names:
                made[module] = built
        self.assertEqual(exits, {}, 'run as __main__, these crawlers exit with a code that is not 0')
        self.assertEqual(made, {}, 'run as __main__, these crawlers do not build their crawler once')


if __name__ == '__main__':
    unittest.main()
