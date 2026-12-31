# -*- coding: utf-8 -*-
"""The tier guard's own tests.

:mod:`tests._tiers` stops a unit-tier module from reading a generated sample
capture. It is the kind of code that is only exercised when somebody makes the
mistake it exists to catch, so it needs tests of its own -- a guard that has
quietly stopped working is worse than no guard, because everybody has stopped
looking.

These are worth pinning, as the ways this could rot:

* the tier rule here still matches the one CI runs
  (:class:`TierClassificationTests`;
  :mod:`tests.project.test_tier_steps_1958` runs the steps, #3148);
* committedness comes from git rather than from a list of names that goes stale
  the moment another capture is committed (:class:`CommittedCaptureTests`);
* a violation is caught and explained, the legitimate reads next to it are not,
  and several violations in one module are listed in the order those violations
  appear in the file rather than in the order a tree walk happened to reach them
  (:class:`AuditTests`, :class:`RuntimeCheckTests`);
* the suite as it stands is clean (:class:`SuiteIsCleanTests`), and a checkout
  without git degrades instead of failing (:class:`DegradationTests`).

The invariant next door, that each job installs what the ``HAS_*`` gates it
reaches ask for, is checked on ``latest`` alone by
:mod:`tests.project.test_dependency_gates_745_a_coverage`, as nothing at collection
asks :mod:`tests._dependency_gates` (#3547).

The test tiers of #1958 are checked here too (:class:`TestTierTests`): every test
module resolves to exactly one, ``ALL`` or ``LATEST``, and a malformed ``__tier__``
fails.

This module is itself unit-tier, so it reads no capture at all: the violating
modules it needs are written into a temporary directory and audited by path.

"""
from __future__ import annotations

import ast
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
import unittest.mock
from typing import TYPE_CHECKING

from tests import _tiers, conftest as _conftest
from tests._support import scale_timeout, write_module

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): tests/conftest.py runs this guard at collection on every leg,
#: with that leg's own ast module.
__tier__ = 'ALL'


def on_disk_test_modules() -> 'list[str]':
    """Every ``test_*.py`` file under :file:`tests/`, relative to the root, sorted.

    The walk :func:`~tests._tiers.suite_modules` is checked against, with the
    same exclusions: :file:`__pycache__` and the
    :func:`probe module <tests._tiers.is_probe_module>`, which
    :class:`tests.test_tier_guard_xdist.XdistSubprocessTests` may have on disk
    while the walk runs (#2341).

    """
    return sorted(path.relative_to(_tiers.ROOT).as_posix() for path in _tiers.TESTS_ROOT.rglob('test_*.py')
                  if '__pycache__' not in path.parts and not _tiers.is_probe_module(path))


class TierClassificationTests(unittest.TestCase):
    """:func:`~tests._tiers.is_unit_tier` against the CI ignore rules."""

    def test_tier_is_decided_by_path(self) -> None:
        """Each ``--ignore`` and ``--ignore-glob`` of the unit job, and a control."""
        cases = {
            'tests/corekit/test_multidict.py': True,
            'tests/test_tier_guard.py': True,
            'tests/protocols/misc/pcap/test_header_frame_unit.py': True,
            'tests/protocols/transport/test_tcp_runtime.py': False,
            'tests/protocols/test_pcapng_regression.py': False,
            'tests/integration/test_engine_parity.py': False,
            'tests/integration/nested/test_deeper.py': False,
            # Outside tests/ altogether: no tier, so not the unit tier.
            'examples/generators/pcap.py': False,
            'pcapkit/interface/core.py': False,
        }
        for relative, expected in cases.items():
            with self.subTest(module=relative):
                self.assertIs(_tiers.is_unit_tier(relative), expected)

    def test_absolute_and_relative_paths_agree(self) -> None:
        """A path is classified the same however it is spelled."""
        relative = 'tests/protocols/test_pcapng_regression.py'
        self.assertIs(_tiers.is_unit_tier(relative),
                      _tiers.is_unit_tier(_tiers.ROOT / relative))


class ProjectPinRuleTests(unittest.TestCase):
    """#1954: :func:`~tests._tiers.varies_by_interpreter`, the rule behind the project pins."""

    def varies(self, source: 'str') -> 'bool':
        with tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
            return _tiers.varies_by_interpreter(write_module(pathlib.Path(temp), 'test_probe.py', source))

    def test_each_way_of_reaching_the_package_is_seen(self) -> None:
        cases = {
            'import pcapkit': 'import pcapkit\n',
            'nested from-import': 'def test():\n    from pcapkit.protocols import Raw\n',
            'import_module, literal': 'import importlib\nimportlib.import_module("pcapkit.foundation")\n',
            'import_module, computed': 'import importlib\ndef f(name):\n    importlib.import_module(name)\n',
            'mock.patch target': 'from unittest import mock\n@mock.patch("pcapkit.utilities.logging.logger")\n'
                                 'def test(_):\n    pass\n',
            # #4360: a target passed by keyword names it as one passed first does.
            'mock.patch target by keyword': 'from unittest import mock\n'
                                            '@mock.patch(target="pcapkit.utilities.logging.logger")\n'
                                            'def test(_):\n    pass\n',
            'find_spec by keyword': 'import importlib.util\n'
                                    'SPEC = importlib.util.find_spec(name="pcapkit.foundation")\n',
            'run_module by keyword': 'import runpy\nrunpy.run_module(mod_name="pcapkit")\n',
            # #4360: the module runpy runs, and the one -m runs a name holds.
            'run_module': 'import runpy\nrunpy.run_module("pcapkit")\n',
            'run_module, computed': 'import runpy\ndef f(name):\n    runpy.run_module(name, run_name="__main__")\n',
            '-m held by a name': 'import subprocess, sys\nMODULE = "pcapkit"\n'
                                 'subprocess.run([sys.executable, "-m", MODULE])\n',
            '-m in a child': 'import subprocess, sys\nsubprocess.run([sys.executable, "-m", "pcapkit"])\n',
            '-c in a child': 'import subprocess, sys\nSCRIPT = "import pcapkit"\n'
                             'subprocess.run([sys.executable, "-c", SCRIPT])\n',
            '-c in an f-string of names': 'import subprocess, sys\nSCRIPT = "import pcapkit"\n'
                                          'subprocess.run(f"{sys.executable} -c \'{SCRIPT}\'", shell=True)\n',
            '-c beside an f-string of literals': 'import subprocess, sys\n'
                                                 'subprocess.run([sys.executable, "-c", "import pcapkit", f"x"])\n',
            'version branch': 'import sys, unittest\n@unittest.skipIf(sys.version_info < (3, 12), "")\n'
                              'def test():\n    pass\n',
            'implementation branch': 'import sys\nGRAAL = sys.implementation.name == "graalpy"\n',
            # JarryShaw/DictDumper#319: the other interpreter facts, a computed __import__, and each other call that
            # runs a child, a script or a file.
            'hexversion branch': 'import sys\nNEW = sys.hexversion >= 0x030D0000\n',
            'hexversion branch, imported bare': 'from sys import hexversion\nNEW = hexversion >= 0x030D0000\n',
            'python_version branch': 'import platform\nNEW = platform.python_version() >= "3.13"\n',
            'python_version_tuple branch': 'import platform\n'
                                           'NEW = platform.python_version_tuple() >= ("3", "13", "0")\n',
            '__import__, computed': 'def f(name):\n    __import__(name)\n',
            **{f'-c in a child through {call}': f'import asyncio, subprocess, sys\nSCRIPT = "import pcapkit"\n'
               f'{call}([sys.executable, "-c", SCRIPT])\n'
               for call in ('subprocess.Popen', 'subprocess.call', 'subprocess.check_call',
                            'subprocess.check_output', 'asyncio.create_subprocess_exec')},
            **{f'a script through {call}': f'import asyncio, os\nSCRIPT = "import pcapkit"\n{call}(SCRIPT)\n'
               for call in ('exec', 'eval', 'os.system', 'asyncio.create_subprocess_shell')},
            **{f'a file that imports it, through {call}': 'import imp, runpy\n'
               f'from importlib.machinery import SourceFileLoader\n{call}("tests/_support.py")\n'
               for call in ('runpy.run_path', 'SourceFileLoader', 'imp.load_source')},
            'a script that imports it, by path': 'import importlib.util\nfrom tests._tiers import ROOT\n'
                                                 'importlib.util.spec_from_file_location('
                                                 '"b", ROOT / "util" / "pyshark_encap_map.py")\n',
            'a computed script name': 'import importlib.util\ndef load(name):\n'
                                      '    importlib.util.spec_from_file_location(name, f"util/{name}.py")\n',
            'a module that imports it on import': 'from tests.project.test_pyshark_encap_map import ROOT\n',
            # Its functions import it, and the whole module runs.
            'a helper whose functions do, whole': 'import tests._support\nCALL = tests._support\n',
            # #2899: a script handed to the function that runs it, as an argument.
            'an argument a child runs': 'import subprocess, sys\ndef child(script):\n'
                                        '    subprocess.run([sys.executable, "-c", script])\nchild("import pcapkit")\n',
            # #2899: a name taken runs the top-level names its definition reads.
            'a name whose definition reads one that does': 'from tests._support import skip_if_stand_in\n',
            # #2899: a directory a child collects runs every file under it.
            'a test directory a child collects': 'import subprocess, sys\n'
                                                 'subprocess.run([sys.executable, "-m", "pytest", "tests/cli"])\n',
            'a module a child runs by name': 'import subprocess, sys\n'
                                             'subprocess.run([sys.executable, "-m", "unittest", "tests._support"])\n',
            'a file a child runs by a ./ path': 'import subprocess, sys\n'
                                                'subprocess.run([sys.executable, "./tests/_support.py"])\n',
            # #2899: a gate in a decorator, a call that also runs on import, still counts.
            'a class taken whose decorator branches': 'from tests.project.test_release_tags_the_run_sha_1634 '
                                                       'import TestTheCountsAreOfTheReleasedTiers\n',
            # A script string bound each way _bindings follows, then run with -c.
            'an annotated assignment': 'import subprocess, sys\nSCRIPT: str = "import pcapkit"\n'
                                       'subprocess.run([sys.executable, "-c", SCRIPT])\n',
            'an assignment expression': 'import subprocess, sys\nif (script := "import pcapkit"):\n'
                                        '    subprocess.run([sys.executable, "-c", script])\n',
            'a loop variable': 'import subprocess, sys\nfor script in ("import pcapkit",):\n'
                               '    subprocess.run([sys.executable, "-c", script])\n',
            'a comprehension variable': 'import subprocess, sys\n[subprocess.run([sys.executable, "-c", script])'
                                        ' for script in ["import pcapkit"]]\n',
            'a default': 'import subprocess, sys\ndef launch(script="import pcapkit"):\n'
                         '    subprocess.run([sys.executable, "-c", script])\n',
            'a keyword argument': 'import subprocess, sys\ndef launch(script):\n'
                                  '    subprocess.run([sys.executable, "-c", script])\n'
                                  'launch(script="import pcapkit")\n',
            'a *args argument': 'import subprocess, sys\ndef launch(*scripts):\n'
                                '    subprocess.run([sys.executable, "-c", *scripts])\nlaunch("import pcapkit")\n',
            'an attribute of self': 'import subprocess, sys\nclass Test:\n    def setUp(self):\n'
                                    '        self.script = "import pcapkit"\n    def test(self):\n'
                                    '        subprocess.run([sys.executable, "-c", self.script])\n',
            'a method argument': 'import subprocess, sys\nclass Test:\n    def launch(self, script):\n'
                                 '        subprocess.run([sys.executable, "-c", script])\n    def test(self):\n'
                                 '        self.launch("import pcapkit")\n',
            'a path a call builds': 'import importlib.util, os\nfrom tests._tiers import ROOT\n'
                                    'importlib.util.spec_from_file_location("s", os.path.join(ROOT, "util", '
                                    '"pyshark_encap_map.py"))\n',
            # JarryShaw/DictDumper#550's rows.
            'a constant a function reads': 'import subprocess, sys\nSCRIPT = "import pcapkit"\ndef test():\n'
                                           '    subprocess.run([sys.executable, "-c", SCRIPT])\n',
            'a function called off an object': 'import subprocess, sys, types\ndef launch(script):\n'
                                               '    subprocess.run([sys.executable, "-c", script])\n'
                                               'NS = types.SimpleNamespace(launch=launch)\n'
                                               'NS.launch("import pcapkit")\n',
            'a first parameter named self, called bare': 'import subprocess, sys\ndef launch(self, script):\n'
                                                         '    subprocess.run([sys.executable, "-c", script])\n'
                                                         'launch(None, "import pcapkit")\n',
            'a method of a literal': 'import subprocess, sys\n'
                                     'subprocess.run([sys.executable, "-c", "import pcapkit ".strip()])\n',
            'a version on the right': 'import sys\nNEW = (3, 13) <= sys.version_info\n',
            'unparsable': 'def broken(:\n',
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assertIs(self.varies(source), True)

    def test_a_relative_import_resolves_against_its_package(self) -> None:
        """In :file:`tests/project`, ``from .. import _parent_probe`` and ``from .._from_probe import VALUE`` run
        a helper in :file:`tests/`, and ``from . import _sibling_probe`` one in :file:`tests/project`."""
        cases = {
            '_parent_probe': ('tests', 'from .. import _parent_probe\n'),
            '_sibling_probe': ('tests/project', 'from . import _sibling_probe\n'),
            '_from_probe': ('tests', 'from .._from_probe import VALUE\n'),
        }
        with tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
            root = pathlib.Path(temp).resolve()
            (root / 'tests' / 'project').mkdir(parents=True)
            probes = {}  # type: dict[str, pathlib.Path]
            for name, (directory, source) in cases.items():
                (root / directory / f'{name}.py').write_text('VALUE = 1\nimport pcapkit\n', encoding='utf-8')
                probes[name] = root / 'tests' / 'project' / f'test_probe{name}.py'
                probes[name].write_text(source, encoding='utf-8')
            self.classify_in(root)
            for name, probe in probes.items():
                with self.subTest(case=name):
                    self.assertIs(_tiers.varies_by_interpreter(probe), True)

    def classify_in(self, root: 'pathlib.Path') -> None:
        """Classify ``root`` in place of the repository until the test ends, the caches of what a path
        or module resolves to emptied on the way in and out, so neither tree's files answer for the other's."""
        caches = (_tiers._loadable_files, _tiers._loadable_names, _tiers._paths_named,
                  _tiers._module_file, _tiers._region_reach, _tiers.varies_by_interpreter)

        def clear() -> None:
            for cache in caches:
                cache.cache_clear()

        clear()
        self.addCleanup(clear)
        patcher = unittest.mock.patch.object(_tiers, 'ROOT', root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_relative_path_is_read_from_the_root(self) -> None:
        """A path relative to :data:`~tests._tiers.ROOT` names the file there, not under the working directory,
        here an empty one."""
        temp = tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-')  # pylint: disable=consider-using-with
        self.addCleanup(temp.cleanup)
        elsewhere = tempfile.TemporaryDirectory(prefix='pcapkit-pin-cwd-')  # pylint: disable=consider-using-with
        self.addCleanup(elsewhere.cleanup)
        root = pathlib.Path(temp.name).resolve()
        (root / 'tests' / 'project').mkdir(parents=True)
        probe = 'tests/project/test_probe.py'
        (root / probe).write_text('VALUE = 1\n', encoding='utf-8')
        self.classify_in(root)
        patcher = unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root / 'tests')
        patcher.start()
        self.addCleanup(patcher.stop)
        # Left before the directories are removed, as cleanups run last first.
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(elsewhere.name)
        with self.subTest(call='varies_by_interpreter'):
            self.assertIs(_tiers.varies_by_interpreter(probe), False)
        with self.subTest(call='is_project_pin'):
            self.assertIs(_tiers.is_project_pin(probe), True)

    def test_the_files_a_module_may_run_by_path_are_followed(self) -> None:
        """A file a module runs by path under :data:`~tests._tiers.LOADABLE_DIRS`, or at the root, is read, so one
        that imports the package makes the module vary; one under :file:`pcapkit/` is not."""
        cases = {'tests/varying.py': True, 'util/varying.py': True, 'examples/varying.py': True,
                 'docs/source/varying.py': True, 'root_varying.py': True, 'pcapkit/varying.py': False}
        with tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
            root = pathlib.Path(temp).resolve()
            (root / 'tests' / 'project').mkdir(parents=True)
            probes = {}  # type: dict[str, pathlib.Path]
            for number, name in enumerate(cases):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text('import pcapkit\n', encoding='utf-8')
                probes[name] = root / 'tests' / 'project' / f'test_probe{number}.py'
                probes[name].write_text(f'import runpy\nrunpy.run_path({name!r})\n', encoding='utf-8')
            self.classify_in(root)
            self.assertEqual({name: _tiers.varies_by_interpreter(probe) for name, probe in probes.items()}, cases)

    def test_a_directory_names_the_files_under_it_alone(self) -> None:
        """A module running a directory reads the files under it, not one beside it that imports the package."""
        with tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
            root = pathlib.Path(temp).resolve()
            (root / 'tests' / 'project').mkdir(parents=True)
            (root / 'util' / 'sub').mkdir(parents=True)
            (root / 'util' / 'sub' / 'plain.py').write_text('VALUE = 1\n', encoding='utf-8')
            (root / 'util' / 'varying.py').write_text('import pcapkit\n', encoding='utf-8')
            probe = root / 'tests' / 'project' / 'test_probe.py'
            probe.write_text("import runpy\nrunpy.run_path('util/sub')\n", encoding='utf-8')
            self.classify_in(root)
            self.assertIs(_tiers.varies_by_interpreter(probe), False)

    def test_a_relative_import_outside_the_repository_reads_nothing(self) -> None:
        """A module written outside the repository resolves a relative import from no package, rather than
        failing, as JarryShaw/DictDumper@3c6e2ac reads it (#4376)."""
        self.assertIs(self.varies('from . import helper\n'), False)

    def test_a_cls_attribute_a_classmethod_argument_and_either_binding_are_read(self) -> None:
        """``cls.`` attributes are read as ``self.`` ones, a classmethod called through ``cls`` binds its arguments
        past ``cls``, and ``-m`` with a name holding either of two modules varies where either is the package, as
        JarryShaw/DictDumper@3c6e2ac reads them (#4376)."""
        head = 'import subprocess, sys, unittest\nclass T(unittest.TestCase):\n    @classmethod\n'
        cases = {
            'a cls attribute': head + '    def setUpClass(cls):\n        cls.CODE = "import pcapkit"\n'
                                      '    @classmethod\n    def tearDownClass(cls):\n'
                                      '        subprocess.run([sys.executable, "-c", cls.CODE])\n',
            'a classmethod argument': head + '    def run_code(cls, code):\n'
                                             '        subprocess.run([sys.executable, "-c", code])\n'
                                             '    @classmethod\n    def setUpClass(cls):\n'
                                             '        cls.run_code("import pcapkit")\n',
            '-m with one of two': 'import subprocess, sys\nMODULE = "json"\nif sys.argv:\n    MODULE = "pcapkit"\n'
                                  'subprocess.run([sys.executable, "-m", MODULE])\n',
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assertIs(self.varies(source), True)

    def test_a_util_script_a_block_a_package_and_a_computed_path_are_read(self) -> None:
        """A script under :file:`util/` imported by its name, as a test with :file:`util/` on :data:`sys.path` does;
        a name a helper binds in an ``if``, ``else`` or ``finally`` block, ``import os.path`` binding ``os``; a
        package's ``__init__.py``; and a path built past a computed part, which names the file by what follows that
        part, are each read, as JarryShaw/DictDumper@3c6e2ac reads them (#4376)."""
        newer = 'import sys\nif sys.version_info >= (3, 13):\n'
        cases = {
            'a util script imported by name': ({'util/varying.py': 'import pcapkit\n'}, 'import varying\n'),
            'a name an if binds': ({'tests/_block_if.py': newer + '    X = 1\n'}, 'from tests._block_if import X\n'),
            'a name an else binds': ({'tests/_block_else.py': newer + '    pass\nelse:\n    X = 1\n'},
                                     'from tests._block_else import X\n'),
            'a name a finally binds': ({'tests/_block_finally.py': 'import sys\ntry:\n    pass\nfinally:\n'
                                                                   '    X = sys.version_info >= (3, 13)\n'},
                                       'from tests._block_finally import X\n'),
            'import os.path in an if': ({'tests/_block_os.py': newer + '    import os.path\n'
                                                                       'def X():\n    return os.path.sep\n'},
                                        'from tests._block_os import X\n'),
            "a package's __init__.py": ({'tests/_package/__init__.py': 'import pcapkit\n'}, 'import tests._package\n'),
            'a path past a computed part': ({'tests/some/varying.py': 'import pcapkit\n'},
                                            'import pathlib, runpy\nROOT = pathlib.Path(__file__).parents[2]\n'
                                            'def run(sub):\n    runpy.run_path(ROOT / "tests" / sub / "varying.py")\n'),
        }
        with tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
            root = pathlib.Path(temp).resolve()
            (root / 'tests' / 'project').mkdir(parents=True)
            probes = {}  # type: dict[str, pathlib.Path]
            for number, (label, (files, source)) in enumerate(cases.items()):
                for name, text in files.items():
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text(text, encoding='utf-8')
                probes[label] = root / 'tests' / 'project' / f'test_probe{number}.py'
                probes[label].write_text(source, encoding='utf-8')
            self.classify_in(root)
            self.assertEqual({label: _tiers.varies_by_interpreter(probe) for label, probe in probes.items()},
                             dict.fromkeys(cases, True))

    def test_helpers_that_import_each_other_are_each_read_once(self) -> None:
        """The walk reads each region once, so helpers importing each other end it, and it passes over one it has
        read rather than stopping there: helpers that each import such a pair are each read, whichever the walk
        takes first. Each read is checked as it happens, so a walk that loops fails at its first repeat rather than
        hanging."""
        pair = {'_ping_holder': '_pong_holder', '_pong_holder': '_ping_holder'}
        cases = {
            'a pair': ('_ping_holder', pair),
            'two importers of a pair': ('_left_holder, _right_holder',
                                        {**pair, '_left_holder': '_ping_holder, _pong_holder',
                                         '_right_holder': '_ping_holder, _pong_holder'}),
        }
        reach = _tiers._region_reach
        read = []  # type: list[tuple[pathlib.Path, Optional[frozenset[str]]]]

        def read_once(path: 'pathlib.Path', names: 'Optional[frozenset[str]]'
                      ) -> 'tuple[bool, frozenset[tuple[pathlib.Path, Optional[frozenset[str]]]]]':
            self.assertNotIn((path, names), read)
            read.append((path, names))
            return reach(path, names)

        for label, (imported, helpers) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
                root = pathlib.Path(temp).resolve()
                (root / 'tests' / 'project').mkdir(parents=True)
                for name, imports in helpers.items():
                    (root / 'tests' / f'{name}.py').write_text(f'from tests import {imports}\n', encoding='utf-8')
                probe = root / 'tests' / 'project' / 'test_probe.py'
                probe.write_text(f'from tests import {imported}\n', encoding='utf-8')
                # Classified first, so the caches it empties are the classifier's own, not the stand-in's.
                self.classify_in(root)
                read.clear()
                with unittest.mock.patch.object(_tiers, '_region_reach', side_effect=read_once):
                    self.assertIs(_tiers.varies_by_interpreter(probe), False)
                self.assertEqual(sorted(path.stem for path, _ in read), sorted([*helpers, probe.stem]))

    def test_what_another_file_holds_is_followed_as_far_as_it_runs(self) -> None:
        """A script string a helper binds, a helper bound to a name of its own, a definition calling another and a
        comparison in the block that binds a name reach what the helper runs; a comparison that merely runs on import
        does not, nor does what a helper bound to a name holds beyond the attributes read off it. Each helper is named
        for its case alone, as the classifier caches what a module name resolves to."""
        cases = {
            '_script_holder': ('SCRIPT = "import pcapkit"\n', 'import subprocess, sys\n'
                               'from tests._script_holder import SCRIPT\n'
                               'subprocess.run([sys.executable, "-c", SCRIPT])\n', True),
            '_bound_holder': ('def check():\n    import pcapkit\n',
                              'from tests import _bound_holder as helper\nhelper.check()\n', True),
            '_chain_holder': ('def check():\n    load()\n\n\ndef load():\n    import pcapkit\n',
                              'from tests._chain_holder import check\ncheck()\n', True),
            '_skip_holder': ('import sys, unittest\n@unittest.skipIf(sys.version_info < (3, 13), "")\n'
                             'class Old(unittest.TestCase):\n    pass\nVALUE = 1\n',
                             'from tests._skip_holder import VALUE\n', False),
            '_block_holder': ('import sys\nif sys.version_info >= (3, 13):\n    import json as VALUE\n'
                              'else:\n    import pickle as VALUE\n', 'from tests._block_holder import VALUE\n', True),
            '_attribute_holder': ('VALUE = 1\ndef check():\n    import pcapkit\n',
                                  'from tests import _attribute_holder as helper\nVALUE = helper.VALUE\n', False),
            # A statement that binds no name is passed over, not the end of the definitions read.
            '_docstring_holder': ('"""A docstring binds no name."""\nimport sys\nVALUE = sys.version_info >= (3, 13)\n',
                                  'from tests._docstring_holder import VALUE\n', True),
            # A name read twice is passed over, not the end of the names a definition reads.
            '_reread_holder': ('import sys\nWIDTH = 40\nNEW = sys.version_info >= (3, 13)\n'
                               'VALUE = {"new": NEW, "width": WIDTH, "height": WIDTH}\n',
                               'from tests._reread_holder import VALUE\n', True),
            # CPython's names share one context node: one already read is passed over, not the end of the walk.
            '_shared_context_holder': ('import sys\nNEW = bool(sys.version_info >= (3, 13))\nVALUE = NEW\n',
                                       'from tests._shared_context_holder import VALUE\n', True),
            # JarryShaw/DictDumper#550's rows. A name an except clause binds, or an annotated assignment, is
            # defined there too.
            '_except_holder': ('import sys\ntry:\n    pass\nexcept ImportError:\n'
                               '    VALUE = sys.version_info >= (3, 13)\n',
                               'from tests._except_holder import VALUE\n', True),
            '_annotated_holder': ('import sys\nVALUE: bool = sys.version_info >= (3, 13)\n',
                                  'from tests._annotated_holder import VALUE\n', True),
            # A name a definition stores is not one it reads.
            '_stored_holder': ('import sys\nwith open(__file__) as NEW:\n    VALUE = 1\n'
                               'NEW = sys.version_info >= (3, 13)\n',
                               'from tests._stored_holder import VALUE\n', False),
            # The name a statement imports among others is the one followed.
            '_two_names_holder': ('OTHER = "pass"\nSCRIPT = "import pcapkit"\n',
                                  'import subprocess, sys\nfrom tests._two_names_holder import OTHER, SCRIPT\n'
                                  'subprocess.run([sys.executable, "-c", SCRIPT])\n', True),
            # #4360: a name the module also assigns holds what the helper binds too, since which binding runs is
            # not read.
            '_reassigned_holder': ('SCRIPT = "import pcapkit"\n',
                                   'import os, subprocess, sys\nfrom tests._reassigned_holder import SCRIPT\n'
                                   'if os.name == "nt":\n    SCRIPT = "pass"\n'
                                   'subprocess.run([sys.executable, "-c", SCRIPT])\n', True),
            '_renamed_holder': ('SCRIPT = "import pcapkit"\n',
                                'import subprocess, sys\nfrom tests._renamed_holder import SCRIPT as S\n'
                                'subprocess.run([sys.executable, "-c", S])\n', True),
            # A module used bare is read whole; one imported under a name of its own, for what is read off it.
            '_bare_holder': ('def check():\n    import pcapkit\n',
                             'from tests import _bare_holder as helper\nCHECKS = [helper]\n', True),
            '_import_as_holder': ('VALUE = 1\ndef check():\n    import pcapkit\n',
                                  'import tests._import_as_holder as helper\nVALUE = helper.VALUE\n', False),
            '_plain_import_holder': ('def check():\n    import pcapkit\n',
                                     'import tests._plain_import_holder\ntests._plain_import_holder.check()\n', True),
            '_unaliased_holder': ('def check():\n    import pcapkit\n',
                                  'from tests import _unaliased_holder\n_unaliased_holder.check()\n', True),
            '_star_holder': ('import sys\nNEW = sys.version_info >= (3, 13)\n', 'from tests._star_holder import *\n',
                             True),
        }
        for name, (helper, source, varies) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
                root = pathlib.Path(temp).resolve()
                (root / 'tests' / 'project').mkdir(parents=True)
                (root / 'tests' / f'{name}.py').write_text(helper, encoding='utf-8')
                probe = root / 'tests' / 'project' / 'test_probe.py'
                probe.write_text(source, encoding='utf-8')
                with unittest.mock.patch.object(_tiers, 'ROOT', root):
                    self.assertIs(_tiers.varies_by_interpreter(probe), varies)

    def test_a_function_a_module_calls_on_import_runs_with_the_literals_the_call_passes(self) -> None:
        """A function a helper calls by name on import runs, onwards from call to call and as a bare
        decorator, each string literal the call passes bound to its parameter; one it only defines does
        not run, and a parameter it assigns is not bound."""
        load = ('import importlib.util, pathlib\nROOT = pathlib.Path(__file__).resolve().parents[1]\n'
                'def load(name):\n'
                '    return importlib.util.spec_from_file_location(name, ROOT / "util" / f"{name}.py")\nVALUE = 1\n')
        launch = 'import subprocess, sys\ndef launch(script):\n'
        cases = {
            '_call_helper': ('def check():\n    import pcapkit\nVALUE = 1\ncheck()\n', True),
            '_uncalled_helper': ('def check():\n    import pcapkit\nVALUE = 1\n', False),
            '_onward_helper': ('def check():\n    load()\ndef load():\n    import pcapkit\n'
                               'VALUE = 1\ncheck()\n', True),
            '_recursive_helper': ('def check(name):\n    check(name)\n    import pcapkit\n'
                                  'VALUE = 1\ncheck("a")\n', True),
            '_decorator_helper': ('def register(function):\n    import pcapkit\n    return function\n'
                                  '@register\ndef test():\n    pass\nVALUE = 1\n', True),
            '_plain_script_helper': (load + 'load("plain")\n', False),
            '_varying_script_helper': (load + 'load("varying")\n', True),
            '_import_helper': ('import importlib\ndef load(name):\n    importlib.import_module(name)\n'
                               'VALUE = 1\nload("plain")\n', False),
            '_module_helper': (launch + '    subprocess.run([sys.executable, "-m", script])\n'
                               'VALUE = 1\nlaunch("pcapkit")\n', True),
            '_assigned_helper': (launch + '    script = "import pcapkit"\n'
                                 '    subprocess.run([sys.executable, "-c", script])\n'
                                 'VALUE = 1\nlaunch("pass")\n', True),
            # JarryShaw/DictDumper#550's rows. A parameter a function nested in it assigns is bound all the same.
            '_nested_assigned_helper': (launch + '    def inner():\n        script = "pass"\n'
                                        '    subprocess.run([sys.executable, "-c", script])\n'
                                        'def later():\n    launch("import pcapkit")\n'
                                        'VALUE = 1\nlaunch("pass")\n', False),
            # A method is no function the module calls.
            '_method_helper': ('class Helper:\n    def check(self):\n        import pcapkit\n'
                               'def check():\n    pass\nVALUE = 1\ncheck()\n', False),
            # A function's own decorator runs only when the function does.
            '_nested_decorator_helper': ('def register(function):\n    import pcapkit\n    return function\n'
                                         'def outer():\n    @register\n    def inner():\n        pass\n'
                                         'VALUE = 1\n', False),
            # A default runs.
            '_default_helper': ('def load():\n    import pcapkit\ndef check(value=load()):\n    pass\n'
                                'VALUE = 1\n', True),
            # Bound to what this call passes, not to every argument the module passes it.
            '_rebound_helper': (launch + '    subprocess.run([sys.executable, "-c", script])\n'
                                'def later():\n    launch("import pcapkit")\nVALUE = 1\nlaunch("pass")\n', False),
            '_fstring_helper': ('import importlib.util\ndef load(name):\n'
                                '    importlib.util.spec_from_file_location(name, f"util/{name}.py")\n'
                                'VALUE = 1\nload("plain")\n', False),
            '_varying_fstring_helper': ('import importlib.util\ndef load(name):\n'
                                        '    importlib.util.spec_from_file_location(name, f"util/{name}.py")\n'
                                        'VALUE = 1\nload("varying")\n', True),
            '_directory_helper': (launch.replace('script', 'name') + '    from tests._tiers import ROOT\n'
                                  '    subprocess.run([sys.executable, "-m", "pytest", ROOT / "util" / name])\n'
                                  'VALUE = 1\nlaunch("deep")\n', True),
            '_guarded_helper': ('try:\n    def check():\n        import pcapkit\nexcept ImportError:\n    pass\n'
                                'VALUE = 1\ncheck()\n', True),
            '_keyword_helper': (launch + '    subprocess.run([sys.executable, "-m", script])\n'
                                'VALUE = 1\nlaunch(script="pcapkit")\n', True),
            # Each call is followed into every definition of its name, past one it already followed.
            '_redefined_helper': ('import subprocess, sys\nif sys.platform == "win32":\n    def launch(script):\n'
                                  '        subprocess.run([sys.executable, "-m", script])\nelse:\n'
                                  '    def launch():\n        pass\nVALUE = 1\nlaunch("pcapkit")\n'
                                  'launch("pytest")\n', True),
            # No position is known past ``*args``, and ``!r`` quotes the text.
            '_starred_helper': (load.replace('load(name)', 'load(first, name)') + 'load(*["a"], "plain")\n', True),
            '_repr_helper': ('import importlib.util\ndef load(name):\n'
                             '    importlib.util.spec_from_file_location(name, f"util/{name!r}.py")\n'
                             'VALUE = 1\nload("plain")\n', True),
            # A number is no literal name, nor is one formatted with a spec.
            '_number_helper': (load + 'load(1)\n', True),
            '_format_spec_helper': ('import importlib.util\ndef load(name):\n'
                                    '    importlib.util.spec_from_file_location(name, f"util/{name:>5}.py")\n'
                                    'VALUE = 1\nload("plain")\n', True),
        }
        with tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
            root = pathlib.Path(temp).resolve()
            (root / 'tests' / 'project').mkdir(parents=True)
            (root / 'util').mkdir()
            (root / 'util' / 'plain.py').write_text('VALUE = 1\n', encoding='utf-8')
            (root / 'util' / 'varying.py').write_text('import pcapkit\n', encoding='utf-8')
            (root / 'util' / 'deep').mkdir()
            (root / 'util' / 'deep' / 'varying.py').write_text('import pcapkit\n', encoding='utf-8')
            probes = {}  # type: dict[str, pathlib.Path]
            for name, (helper, _) in cases.items():
                (root / 'tests' / f'{name}.py').write_text(helper, encoding='utf-8')
                probes[name] = root / 'tests' / 'project' / f'test_probe{name}.py'
                probes[name].write_text(f'from tests.{name} import VALUE\n', encoding='utf-8')
            self.classify_in(root)
            for name, (_, varies) in cases.items():
                with self.subTest(case=name):
                    self.assertIs(_tiers.varies_by_interpreter(probes[name]), varies)

    def test_a_call_through_another_name_is_read_as_the_call(self) -> None:
        """A call that imports or runs, made by a name bound only to one, by an import under another name, an
        assignment or ``:=``, or through ``getattr``, reaches the package as the call itself does; a name rebound to
        anything else is no such call (JarryShaw/DictDumper#319)."""
        child = '[sys.executable, "-c", "import pcapkit"]'
        cases = {
            'import_module as im': 'from importlib import import_module as im\nim("pcapkit")\n',
            'import_module as im, computed': 'from importlib import import_module as im\ndef f(name):\n    im(name)\n',
            'im = importlib.import_module': 'import importlib\nim = importlib.import_module\nim("pcapkit")\n',
            'getattr(importlib, "import_module")': 'import importlib\ngetattr(importlib, "import_module")("pcapkit")\n',
            '__import__ assigned': 'load = __import__\nload("pcapkit")\n',
            'find_spec as fs, dotted': 'from importlib.util import find_spec as fs\nfs("pcapkit.foundation")\n',
            'patch as p': 'from unittest.mock import patch as p\n@p("pcapkit.utilities.logging.logger")\n'
                          'def test(_):\n    pass\n',
            'p = mock.patch, in a with': 'from unittest import mock\np = mock.patch\ndef test():\n'
                                         '    with p("pcapkit.utilities.logging.logger"):\n        pass\n',
            'run as r': f'import sys\nfrom subprocess import run as r\nr({child})\n',
            'x = subprocess.run': f'import subprocess, sys\nx = subprocess.run\nx({child})\n',
            'a chain of names': f'import subprocess, sys\nx = subprocess.run\ny = x\ny({child})\n',
            'getattr(subprocess, "run")': f'import subprocess, sys\ngetattr(subprocess, "run")({child})\n',
            'run with :=': f'import subprocess, sys\n(r := subprocess.run)({child})\n',
            'run as r, a file by path': 'import sys\nfrom subprocess import run as r\n'
                                        'r([sys.executable, "tests/_support.py"])\n',
            'spec_from_file_location as locate': 'from importlib.util import spec_from_file_location as locate\n'
                                                 'from tests._tiers import ROOT\n'
                                                 'locate("b", ROOT / "util" / "pyshark_encap_map.py")\n',
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assertIs(self.varies(source), True)

        independent = {
            'run as r, naming nothing': 'from subprocess import run as r\nr(["make", "docs"])\n',
            'r rebound to print': f'import subprocess, sys\nr = subprocess.run\nr = print\nr({child})\n',
            'r rebound by a loop': f'import subprocess, sys\nr = subprocess.run\nfor r in (print,):\n    r({child})\n',
            **{f'r also bound by {kind}': f'import subprocess, sys\nr = subprocess.run\n{other}\nr({child})\n'
               for kind, other in (('a parameter', 'def f(r):\n    pass'), ('a def', 'def r(*args):\n    pass'),
                                   ('a class', 'class r:\n    pass'),
                                   ('an except', 'try:\n    pass\nexcept OSError as r:\n    pass'))},
            'r unpacked beside a star': f'import subprocess, sys\nr, *rest = subprocess.run, 1\nr({child})\n',
            'getattr of another name': f'import subprocess, sys\ngetattr(subprocess, "getoutput")({child})\n',
            # JarryShaw/DictDumper#550's rows.
            'a call other than getattr': f'import subprocess, sys\nr = hasattr(subprocess, "run")\nr({child})\n',
            'getattr given one argument': f'import subprocess, sys\nr = getattr(subprocess)\nr({child})\n',
        }
        if hasattr(ast, 'MatchAs'):  # ``match`` is 3.10+
            independent.update({
                f'r also bound by {kind}': f'import subprocess, sys\nr = subprocess.run\n{other}\nr({child})\n'
                for kind, other in (('a case', 'match 0:\n    case r:\n        pass'),
                                    ('a case star', 'match []:\n    case [*r]:\n        pass'),
                                    ('a case rest', 'match {}:\n    case {**r}:\n        pass'))})
        for label, source in independent.items():
            with self.subTest(case=label):
                self.assertIs(self.varies(source), False)

    def test_the_text_filter_never_hides_an_alias(self) -> None:
        """Given its text, :func:`~tests._tiers.call_aliases` walks no module naming none of the functions and no
        ``getattr``, and still reads a name spelt with an escape, by adjacent literals, or with a character the
        parser folds to it (#4209)."""
        calls = _tiers._CALLS
        cases = {
            'naming none': ('x = len\nx(1)\n', {}),
            'an escape': ("import subprocess\nr = getattr(subprocess, 'r\\x75n')\n", {'r': {'run'}}),
            'adjacent literals': ("import subprocess\nr = getattr(subprocess, 'r' 'un')\n", {'r': {'run'}}),
            'a folded character': ('from subprocess import \uff52un as r\n', {'r': {'run'}}),
        }
        for label, (source, expected) in cases.items():
            with self.subTest(case=label):
                aliases = _tiers.call_aliases(ast.parse(source), calls, source)
                self.assertEqual({name: set(held) for name, held in aliases.items() if name not in calls}, expected)
        with tempfile.TemporaryDirectory(prefix='pcapkit-pin-rule-') as temp:
            path = write_module(pathlib.Path(temp), 'test_gone.py', 'from subprocess import run as r\n')
            self.assertIsNotNone(_tiers._parse_module(path))
            path.unlink()  # parsed, then gone: read whole
            self.assertEqual(_tiers._calls(path)['r'], frozenset({'run'}))

    def test_name_bindings_reads_what_each_binding_binds(self) -> None:
        """An assignment, plain, annotated, unpacked as long or with ``:=``, binds its value, and ``from m import n
        as a`` binds ``m.n``; every other binding binds :data:`None` (JarryShaw/DictDumper#319)."""
        tree = ast.parse(textwrap.dedent("""
            import os.path
            from subprocess import run as r
            a = 1
            b: int = 2
            c, [d] = 3, [4]
            e, f = 5, *[6]
            (g := 7)
            for h in ():
                pass
            del a
            def i(j, *k, l=8, **m):
                pass
            class n:
                pass
            try:
                pass
            except OSError as o:
                pass
            with open('x') as p:
                pass
            """))

        def shown(value: 'Optional[ast.expr]') -> 'object':
            if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name):
                return f'{value.value.id}.{value.attr}'
            return value.value if isinstance(value, ast.Constant) else value

        found = {name: [shown(value) for value in bound] for name, bound in _tiers.name_bindings(tree).items()}
        self.assertEqual(found, {
            'os': [None], 'r': ['subprocess.run'], 'a': [1, None], 'b': [2], 'c': [3], 'd': [4], 'e': [None],
            'f': [None], 'g': [7], 'h': [None], 'i': [None], 'j': [None], 'k': [None], 'l': [None], 'm': [None],
            'n': [None], 'o': [None], 'p': [None],
        })
        if not hasattr(ast, 'MatchAs'):  # ``match`` is 3.10+
            return
        tree = ast.parse('match 0:\n    case [q, *s] | {"k": q, **s}:\n        pass\n    case t:\n        pass\n')
        self.assertEqual(_tiers.name_bindings(tree), {'q': (None, None), 's': (None, None), 't': (None,)})

    def test_name_bindings_reads_a_type_parameter_as_binding_none(self) -> None:
        """On a tree built by hand, so 3.11, which has no type parameter syntax, checks it too
        (JarryShaw/DictDumper#319)."""
        class Param(ast.AST):
            _fields = ('name',)

        tree = ast.Module(body=[Param(name='T')], type_ignores=[])
        with unittest.mock.patch.object(_tiers, '_NAMED_BINDERS', (Param,)):
            self.assertEqual(_tiers.name_bindings(tree), {'T': (None,)})

    @unittest.skipUnless(hasattr(ast, 'TypeVar'), 'type parameter syntax is from Python 3.12')
    def test_name_bindings_reads_each_kind_of_type_parameter_as_binding_none(self) -> None:
        """Parsed, so each kind :data:`tests._tiers._NAMED_BINDERS` lists is checked against the real syntax
        (#4224)."""
        tree = ast.parse('def generic[T, *Ts, **P](value: T) -> T:\n    return value\n'
                         'class Box[U, *Us, **Q]:\n    pass\n'
                         'type Alias[V, *Vs, **R] = list[V]\n')
        names = ('generic', 'value', 'T', 'Ts', 'P', 'Box', 'U', 'Us', 'Q', 'Alias', 'V', 'Vs', 'R')
        self.assertEqual(_tiers.name_bindings(tree), dict.fromkeys(names, (None,)))

    def test_text_and_scripts_that_import_nothing_are_independent(self) -> None:
        cases = {
            'reads text': 'from tests._tiers import ROOT\nTEXT = (ROOT / "pcapkit" / "__init__.py").read_text()\n',
            'names it in prose': 'MESSAGE = "run python -c \'import pcapkit\' to check"\n'
                                 'PATH = "util/bump_version.py"\n',
            'a dotted name, not imported': 'NAME = "pcapkit.foundation.extraction"\n',
            # #4280: a script held to util/'s 3.8 floor, since this module runs on every
            # leg and reads the file with the leg's own parser.
            'a script that imports nothing, by path': 'import importlib.util\nfrom tests._tiers import ROOT\n'
                                                      'importlib.util.spec_from_file_location('
                                                      '"c", ROOT / "util" / "release_tags.py")\n',
            'a helper whose other names would': 'from tests._tiers import ROOT, is_unit_tier\n',
            # #2899: a function body runs when it is called, not on import, and of a
            # module object only the attributes read run.
            'a helper whose other functions would': 'from tests._support import bash_argv\n',
            'an attribute of a helper module': 'from tests import _support as support\n'
                                               'ARGV = support.bash_argv("-c", "true")\n',
            'a version only assigned': 'import types\nFAKE = types.SimpleNamespace()\nFAKE.version_info = (3, 5)\n',
            'a single word, no directory': 'import subprocess\nsubprocess.run(["make", "docs"])\n',
            # JarryShaw/DictDumper#550's rows.
            'another fact of sys or platform compared': 'import platform, sys\nMANY = len(sys.argv) > 1\n'
                                                        'LINUX = platform.system() == "Linux"\n',
            'a version read off no module': 'import types\nFAKE = types.SimpleNamespace(a=types.SimpleNamespace())\n'
                                            'OLD = FAKE.a.version_info < FAKE.version_info\n',
            'an attribute set on another object': 'import subprocess, sys, types\nOTHER = types.SimpleNamespace()\n'
                                                  'OTHER.script = "import pcapkit"\nclass Test:\n'
                                                  '    def test(self):\n'
                                                  '        subprocess.run([sys.executable, "-c", self.script])\n',
            'an annotation without a value': 'import subprocess, sys\nscript: str\nscript = "pass"\n'
                                             'subprocess.run([sys.executable, "-c", script])\n',
            'an attribute read off another object': 'import subprocess, sys, types\nclass Test:\n'
                                                    '    def setUp(self):\n        self.script = "import pcapkit"\n'
                                                    '    def test(self):\n        subprocess.run([sys.executable, "-c",'
                                                    ' OTHER.script])\nOTHER = types.SimpleNamespace(script="pass")\n',
            'an f-string naming no file': 'import subprocess, sys\n'
                                          'subprocess.run([sys.executable, "-c", f"print({sys.argv!r})"])\n',
            # A computed patch or find_spec target imports nothing, as _COMPUTED_IMPORTS says.
            'a computed patch target': 'from unittest import mock\nTARGET = "os." + "getcwd"\n'
                                       'PATCH = mock.patch(TARGET)\n',
            'a computed find_spec target': 'import importlib.util\nNAME = "j" + "son"\n'
                                           'SPEC = importlib.util.find_spec(NAME)\n',
            'another module run with -m': 'import subprocess, sys\nsubprocess.run([sys.executable, "-m", "pip"])\n',
            # #4360: a literal target passed by keyword is read, not taken for a computed one.
            'another module imported by keyword': 'import importlib\nimportlib.import_module(name="json")\n',
            'another module run by keyword': 'import runpy\nrunpy.run_module(mod_name="json")\n',
            'the package named in a list': 'ARGS = ["--name", "pcapkit"]\n',
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assertIs(self.varies(source), False)

    def test_a_pin_is_an_independent_unit_tier_module_under_tests_project(self) -> None:
        cases = {
            'tests/project/test_isort_clean.py': True,
            'tests/project/test_workflows_at_a_glance_1732.py': True,
            'tests/project/test_public_api.py': False,  # imports pcapkit
            'tests/project/test_release_gates.py': False,  # branches on sys.version_info
            'tests/project/test_docs_ambiguous_xrefs_1775_unit.py': False,  # loads docs/source/conf.py
            'tests/test_tier_guard.py': False,  # not under tests/project
            'tests/project/__init__.py': False,
            'util/ci_timing.py': False,
        }
        for module, expected in cases.items():
            with self.subTest(module=module):
                self.assertIs(_tiers.is_project_pin(module), expected)
                self.assertIs(_tiers.is_project_pin(_tiers.ROOT / module), expected)

    def test_the_pins_are_sorted_paths_the_rule_accepts(self) -> None:
        pins = _tiers.project_pin_paths()
        self.assertTrue(pins)
        self.assertEqual(list(pins), sorted(set(pins)))
        rest = [path.relative_to(_tiers.ROOT).as_posix()
                for path in (_tiers.TESTS_ROOT / _tiers.PROJECT_PINS_DIR).rglob('test_*.py')
                if path.relative_to(_tiers.ROOT).as_posix() not in pins]
        self.assertTrue(rest)
        for module in pins:
            with self.subTest(module=module):
                self.assertTrue(module.startswith(f'tests/{_tiers.PROJECT_PINS_DIR}/'))
                self.assertTrue(_tiers.is_unit_tier(module))
                self.assertFalse(_tiers.varies_by_interpreter(module))
        for module in rest:
            with self.subTest(module=module):
                self.assertTrue(_tiers.varies_by_interpreter(module) or _tiers.module_tier(module) == _tiers.TIER_ALL)
        # #1958: every pin is in the LATEST tier, which the other legs leave out.
        self.assertEqual(set(pins) - set(_tiers.latest_tier_paths()), set())

    def test_a_module_that_marks_itself_all_is_no_pin(self) -> None:
        """#1958: the marker wins here too, and a ``LATEST`` marker does not make a pin of a module that varies."""
        cases = {
            'text alone': ('TEXT = "pcapkit"\n', True),
            'text, marked ALL': ("TEXT = 'pcapkit'\n__tier__ = 'ALL'\n", False),
            'text, marked LATEST': ("TEXT = 'pcapkit'\n__tier__ = 'LATEST'\n", True),
            'pcapkit, marked LATEST': ("import pcapkit\n__tier__ = 'LATEST'\n", False),
        }
        for label, (source, expected) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix='pcapkit-pin-tier-') as temp:
                root = pathlib.Path(temp).resolve()
                (root / _tiers.PROJECT_PINS_DIR).mkdir()
                path = write_module(root / _tiers.PROJECT_PINS_DIR, 'test_probe.py', source)
                with unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root):
                    self.assertIs(_tiers.is_project_pin(path), expected)


class TestTierTests(unittest.TestCase):
    """#1958: every test module has exactly one test tier, and the marker is checked."""

    def tier_of(self, source: 'str', name: 'str' = 'test_probe.py') -> 'str':
        """The tier of a module holding ``source``, under a temporary :file:`tests/`."""
        with tempfile.TemporaryDirectory(prefix='pcapkit-test-tier-') as temp:
            path = write_module(pathlib.Path(temp), name, source)
            with unittest.mock.patch.object(_tiers, 'TESTS_ROOT', pathlib.Path(temp).resolve()):
                return _tiers.module_tier(path)

    def test_every_module_resolves_to_exactly_one_tier(self) -> None:
        """The tiers partition the test modules, and the ``LATEST`` list is the one tier."""
        modules = _tiers.suite_modules()
        self.assertEqual(list(modules), sorted(set(modules)))
        tiers = {}  # type: dict[str, list[str]]
        for module in modules:
            with self.subTest(module=module):
                tier = _tiers.module_tier(module)
                self.assertIn(tier, _tiers.TIERS)
                self.assertEqual(_tiers.module_tier(_tiers.ROOT / module), tier)
                tiers.setdefault(tier, []).append(module)
        self.assertEqual(set(tiers), set(_tiers.TIERS))
        self.assertEqual(list(_tiers.latest_tier_paths()), tiers[_tiers.TIER_LATEST])
        self.assertEqual(list(_tiers.all_tier_paths()), tiers[_tiers.TIER_ALL])
        self.assertEqual(sorted(tiers[_tiers.TIER_ALL] + tiers[_tiers.TIER_LATEST]), list(modules))
        for module in tiers[_tiers.TIER_ALL]:
            with self.subTest(module=module):
                self.assertEqual(_tiers.declared_tier(module), _tiers.TIER_ALL)
        self.assertEqual(list(modules), on_disk_test_modules())

    def test_all_is_opt_in(self) -> None:
        """#1963: ``ALL`` is a curated list, so only a marker puts a module in it."""
        cases = {
            'no marker, exercising pcapkit': ('import pcapkit\n', _tiers.TIER_LATEST),
            'no marker, reading text': ('TEXT = "pcapkit"\n', _tiers.TIER_LATEST),
            'opted in, exercising pcapkit': ("import pcapkit\n__tier__ = 'ALL'\n", _tiers.TIER_ALL),
            'a sweep, marked': ("import pcapkit\n__tier__ = 'LATEST'\n", _tiers.TIER_LATEST),
            'an interpreter-bound guard, marked': ("import ast\n__tier__ = 'ALL'\n", _tiers.TIER_ALL),
            'annotated': ("import pcapkit\n__tier__: str = 'LATEST'\n", _tiers.TIER_LATEST),
        }
        for label, (source, expected) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self.tier_of(source), expected)

    def test_an_invalid_marker_fails(self) -> None:
        cases = {
            'not a tier': "__tier__ = 'PERIODIC'\n",
            'lower case': "__tier__ = 'latest'\n",
            'not a string': '__tier__ = 1\n',
            'not a literal': "TIER = 'ALL'\n__tier__ = TIER\n",
            'assigned twice': "__tier__ = 'ALL'\n__tier__ = 'LATEST'\n",
            'assigned conditionally': "import sys\nif sys.version_info < (3, 12):\n    __tier__ = 'ALL'\n",
            'assigned in a function': "def test():\n    __tier__ = 'ALL'\n",
            'annotated without a value': '__tier__: str\n',
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(_tiers.InvalidTierError) as caught:
                    self.tier_of(source)
                self.assertIn('test_probe.py', str(caught.exception))
                self.assertIn(_tiers.TIER_MARKER, str(caught.exception))

    def test_a_module_that_branches_on_the_interpreter_states_its_tier(self) -> None:
        """A version gate is never ``LATEST`` by omission: such a module says which tier it is in.

        Detection is syntactic and best-effort: :mod:`sys` under an alias, a flag imported
        from :mod:`pcapkit.utilities.compat`, or a gate in an imported helper is not seen.

        """
        cases = {
            'a version gate': ('import sys\nNEW = sys.version_info >= (3, 12)\n', True),
            'an implementation gate': ('import sys\nGRAAL = sys.implementation.name == "graalpy"\n', True),
            'a bare import': ('from sys import version_info\nOLD = version_info < (3, 9)\n', True),
            'pcapkit alone': ('import pcapkit\n', False),
            'a version only read': ('import sys\nprint(sys.version_info)\n', False),
            'a build flag': ('import sys\nAWARE = sys.flags.context_aware_warnings\n', True),
            'the GIL probe': ('import sys\nGIL = sys._is_gil_enabled()\n', True),
            'a config var': ('import sysconfig\nFT = sysconfig.get_config_var("Py_GIL_DISABLED")\n', True),
            'hasattr on sys': ('import sys\nSET = hasattr(sys, "tracebacklimit")\n', True),
            'getattr on sys': ('import sys\nLIMIT = getattr(sys, "tracebacklimit", None)\n', True),
            'getattr on another object': ('import os\nSEP = getattr(os, "sep")\n', False),
            'a size limit': ('import sys\nBIG = 1 << 40 > sys.maxsize\n', True),
            'a size limit only read': ('import sys\nprint(sys.maxsize)\n', False),
        }
        for label, (source, expected) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix='pcapkit-test-tier-') as temp:
                path = write_module(pathlib.Path(temp), 'test_probe.py', source)
                with unittest.mock.patch.object(_tiers, 'TESTS_ROOT', pathlib.Path(temp).resolve()):
                    self.assertIs(_tiers.branches_on_interpreter(path), expected)
        for module in _tiers.suite_modules():
            if _tiers.branches_on_interpreter(module):
                with self.subTest(module=module):
                    self.assertIsNotNone(_tiers.declared_tier(module),
                                         f'{module} branches on the interpreter; state its tier with '
                                         f"{_tiers.TIER_MARKER} = {_tiers.TIER_ALL!r} or {_tiers.TIER_LATEST!r} "
                                         '(the check is syntactic and best-effort: aliases, probes of other '
                                         'modules and flags imported from compat are not seen)')

    def test_only_a_test_module_has_a_tier(self) -> None:
        for path in ('tests/_support.py', 'tests/_tiers.py', 'util/ci_timing.py', 'tests/project',
                     'tests/project/test_no_such_module.py'):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    _tiers.module_tier(path)

    def test_every_marker_states_a_reason(self) -> None:
        """Every ``__tier__`` says why it is there, under a ``#: Test tier (#1958):`` comment."""
        for module in _tiers.suite_modules():
            if _tiers.declared_tier(module) is None:
                continue
            lines = (_tiers.ROOT / module).read_text(encoding='utf-8').splitlines()
            index = next(number for number, line in enumerate(lines) if line.startswith(_tiers.TIER_MARKER))
            with self.subTest(module=module):
                self.assertTrue(lines[index - 1].startswith('#: '), lines[index - 1])
                comment = []
                for line in reversed(lines[:index]):
                    if not line.startswith('#: '):
                        break
                    comment.insert(0, line)
                self.assertTrue(comment[0].startswith('#: Test tier (#1958): '), comment[0])

    def test_the_sweeps_and_the_pins_are_latest_and_the_hand_picked_round_trips_are_not(self) -> None:
        """The owner's rulings on #1958, paraphrased: hand-picked round trips run on every leg, sweeps on ``latest``."""
        for module, tier in {
                'tests/protocols/test_option_roundtrip_unit.py': _tiers.TIER_LATEST,
                'tests/protocols/test_capture_roundtrip_runtime.py': _tiers.TIER_LATEST,
                'tests/protocols/test_dispatch_reachability_unit.py': _tiers.TIER_LATEST,
                'tests/protocols/test_short_read_roundtrip_unit.py': _tiers.TIER_LATEST,
                'tests/protocols/link/test_link_edge_roundtrip_unit.py': _tiers.TIER_ALL,
                'tests/protocols/transport/test_tcp_ns_flag_roundtrip_unit.py': _tiers.TIER_ALL,
                'tests/corekit/test_from_dict_roundtrip_unit.py': _tiers.TIER_ALL,
                'tests/project/test_isort_clean.py': _tiers.TIER_LATEST,
                'tests/project/test_public_api.py': _tiers.TIER_ALL,
                'tests/test_tier_guard.py': _tiers.TIER_ALL,
        }.items():
            with self.subTest(module=module):
                self.assertEqual(_tiers.module_tier(module), tier)
        self.assertEqual(set(_tiers.project_pin_paths()) - set(_tiers.latest_tier_paths()), set())

    def test_the_fixture_selection_splits_by_tier(self) -> None:
        """``fixture_tier_paths('ALL')`` is the whole selection less its ``LATEST`` entries."""
        everything = _tiers.fixture_tier_paths()
        selected = _tiers.fixture_tier_paths(_tiers.TIER_ALL)
        latest = set(_tiers.latest_tier_paths())
        self.assertEqual(list(selected), sorted(set(selected)))
        dropped = [entry for entry in everything if entry not in selected]
        self.assertTrue(dropped)
        for entry in dropped:
            with self.subTest(entry=entry):
                module = entry.partition('::')[0]
                self.assertTrue(module in latest or (_tiers.ROOT / module).is_dir())
        for entry in selected:
            with self.subTest(entry=entry):
                module = entry.partition('::')[0]
                self.assertNotIn(module, latest)
                self.assertTrue(entry in everything or any(module.startswith(other.rstrip('/') + '/')
                                                           for other in everything))
        with self.assertRaises(ValueError):
            _tiers.fixture_tier_paths('NIGHTLY')

    def test_a_directory_holding_a_latest_module_is_split(self) -> None:
        """pytest ignores no path it was handed, so the ``ALL`` selection names a mixed directory's modules."""
        integration = f'tests/{next(iter(_tiers.FIXTURE_TIER_DIRS))}'
        members = [path for path in _tiers.suite_modules() if path.startswith(integration + '/')]
        _tiers.fixture_tier_paths.cache_clear()
        self.addCleanup(_tiers.fixture_tier_paths.cache_clear)
        real = _tiers.module_tier
        with unittest.mock.patch.object(_tiers, 'module_tier',
                                        lambda path: _tiers.TIER_ALL if path in members else real(path)):
            self.assertIn(integration, _tiers.fixture_tier_paths(_tiers.TIER_ALL))
        _tiers.fixture_tier_paths.cache_clear()
        marked = members[0]
        with unittest.mock.patch.object(_tiers, 'module_tier',
                                        lambda path: _tiers.TIER_LATEST if path == marked
                                        else _tiers.TIER_ALL if path in members else real(path)):
            selected = _tiers.fixture_tier_paths(_tiers.TIER_ALL)
        self.assertNotIn(integration, selected)
        self.assertNotIn(marked, selected)
        self.assertEqual([entry for entry in selected if entry.startswith(integration + '/')], members[1:])


class EnclosingScopeTests(unittest.TestCase):
    """:func:`~tests._tiers._enclosing_scope`, on synthetic sources.

    Needs no git and no real module -- it is a pure function of an
    :mod:`ast` tree and a line number, so it is pinned the same way
    :class:`AuditTests` pins :func:`~tests._tiers.audit_module`: against
    source written for the purpose, not against whatever the suite happens to
    contain.

    """

    def test_a_method_on_a_class_reports_both_names(self) -> None:
        tree = ast.parse(textwrap.dedent("""
            class Tests:
                def test_it(self):
                    line_two = 2
            """))
        # Line 3 is `def test_it(self):` itself; line 4 is its body.
        self.assertEqual(_tiers._enclosing_scope(tree, 4), ('Tests', 'test_it'))

    def test_a_module_level_function_reports_no_class(self) -> None:
        tree = ast.parse(textwrap.dedent("""
            def test_it():
                line_two = 2
            """))
        self.assertEqual(_tiers._enclosing_scope(tree, 3), (None, 'test_it'))

    def test_a_line_outside_every_function_reports_nothing(self) -> None:
        tree = ast.parse(textwrap.dedent("""
            class Tests:
                def test_it(self):
                    pass
            """))
        self.assertIsNone(_tiers._enclosing_scope(tree, 1))

    def test_the_innermost_function_wins_over_its_enclosing_method(self) -> None:
        """A nested helper's line belongs to the helper, not the test method.

        Not a shape the suite's own skip idiom uses, but
        :func:`~tests._tiers.skip_idiom_test_ids` documents that "most tightly
        wrapping" is the rule, and this is what pins it.

        """
        tree = ast.parse(textwrap.dedent("""
            class Tests:
                def test_it(self):
                    def helper():
                        line_four = 4
                    helper()
            """))
        self.assertEqual(_tiers._enclosing_scope(tree, 5), ('Tests', 'helper'))

    def test_two_sibling_classes_are_not_confused(self) -> None:
        tree = ast.parse(textwrap.dedent("""
            class First:
                def test_a(self):
                    pass

            class Second:
                def test_b(self):
                    line_seven = 7
            """))
        self.assertEqual(_tiers._enclosing_scope(tree, 8), ('Second', 'test_b'))


class FixtureTierSelectionTests(unittest.TestCase):
    """:func:`~tests._tiers.skip_idiom_modules` and :func:`~tests._tiers.fixture_tier_paths`.

    Together these are what the ``integration`` job runs instead of the whole
    suite -- see :class:`tests.project.test_tier_steps_1958.WorkflowAgreementTests`
    for the half of the guarantee that lives in the workflow file itself.

    """

    def setUp(self) -> None:
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

    def test_skip_idiom_modules_matches_an_independent_scan(self) -> None:
        """Built from the same lower-level facts, but not by calling the function.

        Re-derived here from :func:`~tests._tiers.sample_path_calls` and
        :func:`~tests._tiers.committed_captures` directly, the same way
        :class:`CommittedCaptureTests`'s
        ``test_every_tracked_name_exists_and_matches_git`` re-derives the
        committed set independently of
        :func:`~tests._tiers.committed_captures` -- calling
        :func:`~tests._tiers.skip_idiom_modules` a second time would only show
        that it agrees with itself.

        """
        tracked = _tiers.committed_captures()
        assert tracked is not None

        expected = set()
        for path in sorted(_tiers.TESTS_ROOT.rglob('*.py')):
            if not _tiers.is_unit_tier(path):
                continue
            for call in _tiers.sample_path_calls(str(path)):
                if call.handled and call.name is not None and not _tiers._is_committed(call.name, tracked):
                    expected.add(path)
                    break

        self.assertEqual(set(_tiers.skip_idiom_modules()), expected)

    def test_skip_idiom_modules_matches_a_grep_based_scan(self) -> None:
        """A second, textually independent check, catching a bug the first one could not.

        The scan above is re-derived from :func:`~tests._tiers.sample_path_calls`
        and :func:`~tests._tiers.committed_captures`, so a bug shared by those two
        primitives and :func:`~tests._tiers.skip_idiom_modules` would pass it
        undetected -- all three would agree with each other and still be wrong.
        This check shares nothing with them: it is a plain substring scan of the
        file text, no :mod:`ast` involved.

        :file:`tests/_tiers.py` itself and :file:`tests/test_tier_guard.py`, this
        module, are excluded on purpose, not overlooked. Both mention
        ``sample_path(`` and ``except FileNotFoundError`` freely -- in docstrings,
        in error messages, and in source strings ``write_module()`` writes out for
        other tests to audit -- without containing a single real call to either.
        Including them fails at once for exactly that reason (measured), which is
        the point: a check that cannot fail is not a check.

        The :func:`xdist probe <tests._tiers.is_probe_module>` is left out too, as
        :func:`on_disk_test_modules` leaves it out (#2341): off POSIX no lock holds
        it still, so the walk can list it and the read then find it gone. Its
        source handles no capture's absence, so neither side of the comparison
        could ever hold it.

        Restricted to ``test_*.py`` for the same reason :mod:`pytest` itself
        is (see ``python_files`` in :file:`pyproject.toml`): a module outside
        that pattern is not a test module regardless of what
        :func:`~tests._tiers.is_unit_tier` says about its path, and
        :file:`tests/_tiers.py` is the case in point.

        """
        grep_matches = set()
        for path in sorted(_tiers.TESTS_ROOT.rglob('test_*.py')):
            if path == _tiers.TESTS_ROOT / 'test_tier_guard.py' or _tiers.is_probe_module(path):
                continue
            if not _tiers.is_unit_tier(path):
                continue
            text = path.read_text(encoding='utf-8')
            if 'sample_path(' in text and 'except FileNotFoundError' in text:
                grep_matches.add(path)

        self.assertEqual(set(_tiers.skip_idiom_modules()), grep_matches)

    def test_every_handled_call_names_a_literal_capture(self) -> None:
        """A computed name inside a handler would be invisible to the scan above.

        Pins the fact that no unit-tier module needs the computed case, so
        that the day one does, this fails loudly instead of that module's
        fixture-backed coverage silently dropping out of
        :func:`~tests._tiers.fixture_tier_paths` -- see
        :func:`~tests._tiers.skip_idiom_modules`'s docstring for the mechanism.

        """
        for path in sorted(_tiers.TESTS_ROOT.rglob('*.py')):
            if not _tiers.is_unit_tier(path):
                continue
            for call in _tiers.sample_path_calls(str(path)):
                if call.handled and call.name is None:
                    self.fail(
                        f'{path.relative_to(_tiers.ROOT)}:{call.lineno} handles a computed '
                        f'sample_path() call -- skip_idiom_modules() cannot tell whether it '
                        f'reads a generated capture and may need including by hand'
                    )

    def test_skip_idiom_test_ids_resolve_to_a_real_method_in_a_skip_idiom_module(self) -> None:
        """Every node ID names a method that really exists, in a module the
        module-level scan above also flagged.

        Checked by parsing the module independently with :mod:`ast` rather
        than by importing it -- unit-tier modules are not meant to be imported
        outside pytest collecting them, and a static check is enough to prove
        the node ID is not wrong.

        """
        skip_idiom = {module.relative_to(_tiers.ROOT).as_posix() for module in _tiers.skip_idiom_modules()}

        for node_id in _tiers.skip_idiom_test_ids():
            with self.subTest(node_id=node_id):
                parts = node_id.split('::')
                self.assertGreaterEqual(len(parts), 2, f'{node_id!r} is not a module::function node ID')
                relative, *scope = parts
                self.assertIn(relative, skip_idiom, f'{relative} was not flagged by skip_idiom_modules()')

                tree = ast.parse((_tiers.ROOT / relative).read_text(encoding='utf-8'))
                node = tree  # type: ast.AST
                for name in scope:
                    found = next(
                        (child for child in ast.walk(node)
                         if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                         and child.name == name),
                        None,
                    )
                    self.assertIsNotNone(found, f'{node_id}: no definition named {name!r} in {relative}')
                    node = found

    def test_fixture_tier_paths_includes_every_component(self) -> None:
        """The directory, suffix, and skip-idiom components are all present."""
        paths = _tiers.fixture_tier_paths()
        self.assertIn('tests/integration', paths)

        for path in sorted(_tiers.TESTS_ROOT.rglob('*.py')):
            relative_to_tests = path.relative_to(_tiers.TESTS_ROOT)
            under_fixture_dir = not _tiers.FIXTURE_TIER_DIRS.isdisjoint(relative_to_tests.parts[:-1])
            if under_fixture_dir:
                continue
            if path.name.endswith(_tiers.FIXTURE_TIER_SUFFIXES):
                with self.subTest(module=str(relative_to_tests)):
                    self.assertIn(path.relative_to(_tiers.ROOT).as_posix(), paths)

        for node_id in _tiers.skip_idiom_test_ids():
            with self.subTest(node_id=node_id):
                self.assertIn(node_id, paths)

    def test_fixture_tier_paths_never_selects_a_pure_unit_tier_module(self) -> None:
        """The property the whole partition depends on: nothing runs twice.

        Every entry is either outside the unit tier by
        :func:`~tests._tiers.is_unit_tier`, or is a
        :func:`~tests._tiers.skip_idiom_test_ids` node ID scoped to one method
        of a :func:`~tests._tiers.skip_idiom_modules` module -- never a
        unit-tier module, or a bare unit-tier module path with no ``::``
        scope, or the ``test`` and ``integration`` jobs would be back to
        running the same test twice.

        """
        skip_idiom = set(_tiers.skip_idiom_modules())
        node_ids = set(_tiers.skip_idiom_test_ids())
        paths = _tiers.fixture_tier_paths()
        self.assertTrue(paths, 'fixture_tier_paths() returned nothing')

        for entry in paths:
            with self.subTest(entry=entry):
                if '::' in entry:
                    # A skip-idiom node ID: legal only when it is one of the
                    # exact IDs skip_idiom_test_ids() names -- not merely a
                    # module skip_idiom_modules() flagged, which would still
                    # pull the whole file in and reintroduce the duplication
                    # this split exists to avoid.
                    self.assertIn(entry, node_ids)
                    continue

                candidate = _tiers.ROOT / entry
                if candidate.is_dir():
                    continue  # a directory argument, e.g. tests/integration
                self.assertTrue(candidate.is_file(), f'{entry} does not exist')
                if _tiers.is_unit_tier(candidate):
                    self.assertIn(
                        candidate, skip_idiom,
                        f'{entry} is a bare unit-tier module path, not a node ID scoped to one '
                        f'of its methods -- it would run in both the test and integration jobs'
                    )


class CommittedCaptureTests(unittest.TestCase):
    """Committedness is asked of git, not remembered."""

    def setUp(self) -> None:
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

    def test_committed_set_comes_from_the_index(self) -> None:
        """A committed capture is in the set and a generated one is not.

        ``in.pcap`` and ``test.pcap`` sit in the same directory and are
        indistinguishable by name -- the only thing that separates them is that
        git tracks one of them.

        """
        tracked = _tiers.committed_captures()
        assert tracked is not None
        self.assertIn('in.pcap', tracked)
        self.assertNotIn('test.pcap', tracked)

    def test_every_tracked_name_exists_and_matches_git(self) -> None:
        """The set is the index's answer verbatim, prefix stripped.

        "Verbatim" is checked by re-deriving the index here, independently of
        :func:`~tests._tiers.committed_captures` -- a second call to that same
        function would only prove it agrees with itself, not that it agrees
        with git. A hardcoded, stale, or otherwise wrong literal set would fail
        the comparison below; it would pass a body asserting nothing but
        non-emptiness and the absence of a ``/``.

        """
        tracked = _tiers.committed_captures()
        assert tracked is not None
        self.assertTrue(tracked, 'git tracks no capture at all, which cannot be right')

        relative_root = _tiers.SAMPLE_ROOT.relative_to(_tiers.ROOT).as_posix()
        # Shell out directly rather than through `_tiers._git` -- going through
        # the implementation's own helper would only show that
        # `committed_captures()` agrees with itself, not with git. The failure
        # tolerance mirrors `_git`'s for the same reason it exists there: no
        # executable, no repository, or a non-zero exit is "cannot tell", not
        # "the sets disagree", and a source tarball's test run should not fail
        # for a rule it cannot possibly break.
        try:
            completed = subprocess.run(
                ('git', 'ls-files', '-z', '--', relative_root),
                cwd=str(_tiers.ROOT), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=scale_timeout(30), check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self.skipTest(f'git ls-files could not be run independently: {exc}')
        if completed.returncode != 0:
            self.skipTest('git ls-files exited non-zero on a fresh, independent re-derivation')

        listing = completed.stdout.decode('utf-8', 'surrogateescape')
        prefix = relative_root + '/'
        expected = {
            entry[len(prefix):] for entry in listing.split('\0')
            if entry and entry.startswith(prefix)
        }
        self.assertEqual(
            tracked, expected,
            'committed_captures() disagrees with a freshly re-derived `git ls-files`'
        )

        for name in tracked:
            with self.subTest(capture=name):
                self.assertNotIn('/', name, 'names are relative to examples/captures/')
                self.assertTrue(
                    (_tiers.SAMPLE_ROOT / name).is_file(),
                    f'git tracks examples/captures/{name} but it is not on disk'
                )

    def test_capture_suggestions_are_captures(self) -> None:
        """The suggestion is the tracked set filtered to captures and sorted.

        Equality against a set built independently of
        :func:`~tests._tiers.committed_capture_names` is the point, but on an
        empty tracked set it holds vacuously -- both sides would be ``()`` --
        so the ``assertTrue`` guard below comes first, the same guard its
        sibling ``test_every_tracked_name_exists_and_matches_git`` carries for
        the same reason. Only past that guard do the two example-name
        assertions add anything: they are satisfied by any list that happens
        to contain ``in.pcap`` and omit ``out.txt``, hardcoded or not, so they
        stay a readable sanity check on top of the real one rather than the
        thing holding the test up.

        """
        tracked = _tiers.committed_captures()
        assert tracked is not None
        self.assertTrue(tracked, 'git tracks no capture at all, which cannot be right')
        expected = tuple(sorted(name for name in tracked if name.endswith(_tiers.CAPTURE_SUFFIXES)))

        suggestions = _tiers.committed_capture_names()
        self.assertEqual(suggestions, expected)
        self.assertIn('in.pcap', suggestions)
        self.assertNotIn('out.txt', suggestions)


class AuditTests(unittest.TestCase):
    """:func:`~tests._tiers.audit_module` on modules written for the purpose."""

    def setUp(self) -> None:
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-tier-guard-')
        self.addCleanup(tmpdir.cleanup)
        self.tmp_path = pathlib.Path(tmpdir.name)

    def test_generated_capture_is_flagged(self) -> None:
        """The mistake the guard exists for, and what it says about it."""
        module = write_module(self.tmp_path, 'test_wrong_unit.py', """
            from tests._support import sample_path


            def test_reads_a_generated_capture():
                assert sample_path('test.pcap')
            """)

        findings = _tiers.audit_module(module)
        self.assertEqual(len(findings), 1)

        message = findings[0]
        self.assertIn('test_wrong_unit.py:5', message)
        self.assertIn("'test.pcap'", message)
        self.assertIn('generated fixture', message)
        self.assertIn('must not depend on a generated fixture', message)
        # The two real ways out have to be named, or the message only tells the
        # reader that they are wrong and not what to do instead.
        self.assertIn('in.pcap', message)
        self.assertIn('*_runtime.py', message)
        self.assertIn('tests/integration/', message)
        self.assertIn(_tiers.REGENERATE_SAMPLES_CMD, message)

    def test_committed_capture_is_not_flagged(self) -> None:
        """The same call with a committed capture is fine."""
        module = write_module(self.tmp_path, 'test_right_unit.py', """
            from tests._support import sample_path


            def test_reads_a_committed_capture():
                assert sample_path('in.pcap')
            """)
        self.assertEqual(_tiers.audit_module(module), [])

    def test_handled_absence_is_not_flagged(self) -> None:
        """The skip idiom opts a call out, because it is tier-safe already."""
        module = write_module(self.tmp_path, 'test_handled_unit.py', """
            import unittest

            from tests._support import sample_path


            class Tests(unittest.TestCase):
                def test_skips_without_the_fixture(self):
                    try:
                        path = sample_path('test.pcap')
                    except FileNotFoundError as exc:
                        self.skipTest(str(exc))
                    assert path
            """)
        self.assertEqual(_tiers.audit_module(module), [])

    def test_handler_elsewhere_in_the_module_does_not_opt_a_call_out(self) -> None:
        """Only the guarded ``try`` body counts, not the whole module."""
        module = write_module(self.tmp_path, 'test_partly_handled_unit.py', """
            import unittest

            from tests._support import sample_path


            class Tests(unittest.TestCase):
                def test_handled(self):
                    try:
                        assert sample_path('test.pcap')
                    except FileNotFoundError as exc:
                        self.skipTest(str(exc))

                def test_unhandled(self):
                    assert sample_path('http6.cap')
            """)

        findings = _tiers.audit_module(module)
        self.assertEqual(len(findings), 1)
        self.assertIn("'http6.cap'", findings[0])

    def test_an_else_clause_is_not_a_handler(self) -> None:
        """A call in ``try``/``else`` is outside the protected body."""
        module = write_module(self.tmp_path, 'test_else_unit.py', """
            import unittest

            from tests._support import sample_path


            class Tests(unittest.TestCase):
                def test_reads_in_the_else_clause(self):
                    try:
                        pass
                    except FileNotFoundError:
                        self.skipTest('no fixture')
                    else:
                        assert sample_path('test.pcap')
            """)
        self.assertEqual(len(_tiers.audit_module(module)), 1)

    def test_a_computed_name_is_left_to_the_runtime_check(self) -> None:
        """A static pass cannot know the name, and does not guess at one."""
        module = write_module(self.tmp_path, 'test_computed_unit.py', """
            from tests._support import sample_path

            CAPTURES = ('test.pcap', 'http6.cap')


            def test_reads_several_captures():
                for capture in CAPTURES:
                    assert sample_path(capture)
            """)

        self.assertEqual(_tiers.audit_module(module), [])
        calls = _tiers.sample_path_calls(str(module))
        self.assertEqual([call.name for call in calls], [None])

    def test_a_module_level_tuple_joined_onto_sample_root_is_flagged(self) -> None:
        """#2426: the indirection this guard missed on PR #2421's first revision.

        ``tests/foundation/reassembly/test_datagram_deferred_pickle_2417_unit.py``
        read four generated captures through exactly this shape -- a module-level
        ``CAPTURES`` tuple, read in a ``for`` loop whose body joined
        ``SAMPLE_ROOT / name`` -- and no ``sample_path`` call appears anywhere, so
        :func:`~tests._tiers.sample_path_calls` saw nothing. CI's unit-tests leg
        genuinely failed on that revision, on every affected interpreter, because
        the capture was not on disk; this guard's own static pass is what missed
        the violation, not CI.

        """
        module = write_module(self.tmp_path, 'test_root_join_loop_unit.py', """
            from tests._tiers import SAMPLE_ROOT

            CAPTURES = ('test.pcap', 'http6.cap')


            class Tests:
                def test_every_capture(self):
                    for name in CAPTURES:
                        path = SAMPLE_ROOT / name
                        assert path.is_file()
            """)

        findings = _tiers.audit_module(module)
        self.assertEqual(len(findings), 2)
        self.assertIn("test_root_join_loop_unit.py:9", findings[0])
        self.assertIn("'test.pcap'", findings[0])
        self.assertIn("test_root_join_loop_unit.py:9", findings[1])
        self.assertIn("'http6.cap'", findings[1])

        calls = _tiers.sample_root_join_calls(str(module))
        self.assertEqual([(call.lineno, call.name, call.handled) for call in calls],
                         [(9, 'test.pcap', False), (9, 'http6.cap', False)])
        # Invisible to the sample_path-call scan, which is the whole point.
        self.assertEqual(_tiers.sample_path_calls(str(module)), ())

    def test_a_direct_module_level_name_joined_onto_sample_root_is_flagged(self) -> None:
        """The simpler shape: no loop, a single module-level string joined straight."""
        module = write_module(self.tmp_path, 'test_root_join_direct_unit.py', """
            from tests._tiers import SAMPLE_ROOT

            CAPTURE = 'test.pcap'


            def test_reads_it():
                path = SAMPLE_ROOT / CAPTURE
                assert path.is_file()
            """)

        findings = _tiers.audit_module(module)
        self.assertEqual(len(findings), 1)
        self.assertIn("test_root_join_direct_unit.py:7", findings[0])
        self.assertIn("'test.pcap'", findings[0])

    def test_a_committed_capture_joined_onto_sample_root_is_not_flagged(self) -> None:
        """The same loop shape, over a committed name, is fine -- as a direct
        ``sample_path('in.pcap')`` call already is."""
        module = write_module(self.tmp_path, 'test_root_join_committed_unit.py', """
            from tests._tiers import SAMPLE_ROOT

            CAPTURES = ('in.pcap',)


            def test_reads_a_committed_capture(self) -> None:
                for name in CAPTURES:
                    path = SAMPLE_ROOT / name
                    assert path.is_file()
            """)
        self.assertEqual(_tiers.audit_module(module), [])

    def test_a_handled_join_onto_sample_root_is_not_flagged(self) -> None:
        """The skip idiom opts the loop out, the same as it does a ``sample_path`` call."""
        module = write_module(self.tmp_path, 'test_root_join_handled_unit.py', """
            import unittest

            from tests._tiers import SAMPLE_ROOT

            CAPTURES = ('test.pcap',)


            class Tests(unittest.TestCase):
                def test_skips_without_the_fixture(self):
                    try:
                        for name in CAPTURES:
                            path = SAMPLE_ROOT / name
                            assert path.is_file()
                    except FileNotFoundError as exc:
                        self.skipTest(str(exc))
            """)
        self.assertEqual(_tiers.audit_module(module), [])

    def test_a_computed_iterable_joined_onto_sample_root_is_left_to_a_human(self) -> None:
        """Deliberately narrow (see the module docstring's #2426 note): a ``for``
        loop whose iterable is not a bare module-level name or an inline literal
        tuple/list -- here, ``sorted(CAPTURES)`` rather than bare ``CAPTURES`` --
        is not resolved, even though ``CAPTURES`` itself is a module-level tuple
        this guard could otherwise see straight through.

        ``CAPTURES`` has to be module-level and unambiguous for this to actually
        discriminate: a loop over a mere function parameter would pass whether or
        not the resolver follows ``sorted(...)``, since the parameter is not a
        module-level binding either way.

        """
        module = write_module(self.tmp_path, 'test_root_join_computed_unit.py', """
            from tests._tiers import SAMPLE_ROOT

            CAPTURES = ('test.pcap', 'http6.cap')


            def test_reads_them_sorted():
                for name in sorted(CAPTURES):
                    path = SAMPLE_ROOT / name
                    assert path.is_file()
            """)
        self.assertEqual(_tiers.audit_module(module), [])
        self.assertEqual(_tiers.sample_root_join_calls(str(module)), ())

    def test_a_qualified_call_is_recognised(self) -> None:
        """``_support.sample_path(...)`` counts as much as the bare name."""
        module = write_module(self.tmp_path, 'test_qualified_unit.py', """
            from tests import _support


            def test_reads_a_generated_capture():
                assert _support.sample_path('test.pcap')
            """)
        self.assertEqual(len(_tiers.audit_module(module)), 1)

    def test_a_module_that_never_mentions_the_helper_is_cheap_and_clean(self) -> None:
        """The fast path: no ``sample_path``, nothing parsed, nothing found."""
        module = write_module(self.tmp_path, 'test_unrelated_unit.py', """
            def test_arithmetic():
                assert 1 + 1 == 2
            """)
        self.assertEqual(_tiers.audit_module(module), [])
        self.assertEqual(_tiers.sample_path_calls(str(module)), ())

    def test_calls_and_findings_come_out_in_source_order(self) -> None:
        """Four violations at three nesting depths, reported top to bottom.

        The arrangement is the whole test, and the module below is wrong for the
        walk in two independent ways, because each half of the ``(lineno,
        col_offset)`` sort key needs a case that fails without it.

        Across lines, ``lineno``: :func:`ast.walk` is breadth-first, so it reaches
        the *shallowest* call first however late in the file it is written. Here
        the earliest call is the most deeply nested one and the latest is at module
        level, so an unsorted collection reports lines 14, 11, 7, 7 -- the file
        read backwards.

        Within line 7, ``col_offset``: the two calls there are the ``body`` and the
        ``test`` of a conditional expression, and :class:`ast.IfExp` stores its
        fields ``test, body, orelse`` while source writes them ``body, test,
        orelse``. The walk therefore reaches ``'http6.cap'`` before
        ``'test.pcap'``, which is written to its left, and sorting on ``lineno``
        alone preserves that -- a stable sort leaves a tie in walk order. Only
        ``col_offset`` puts the pair back.

        A tuple of two calls would pin neither half: :class:`ast.Tuple` keeps
        its elements in one field list, so the walk yields them left to right
        already and the test passes with ``col_offset`` dropped.
        :class:`ast.Dict` is the other shape that gets a single line wrong,
        since all of its ``keys`` are walked before any of its ``values``.

        """
        module = write_module(self.tmp_path, 'test_order_unit.py', """
            from tests._support import sample_path


            class Tests:
                def test_from_a_nested_function(self):
                    def helper():
                        return sample_path('test.pcap') if sample_path('http6.cap') else None
                    return helper()

                def test_from_a_method(self):
                    return sample_path('http.cap')


            TOP_LEVEL = sample_path('dhcp_big_endian.pcapng')
            """)

        expected = [(7, 'test.pcap'), (7, 'http6.cap'), (11, 'http.cap'),
                    (14, 'dhcp_big_endian.pcapng')]

        calls = _tiers.sample_path_calls(str(module))
        self.assertEqual([(call.lineno, call.name) for call in calls], expected)

        # audit_module emits one finding per call and inherits this order, which is
        # what the reader of a failed collection sees. Matched on the
        # capture name as well as the line, because the two calls on line 7 share a
        # line and the name is the only thing that distinguishes them -- so this is
        # the assertion that catches a lost col_offset in the diagnostic itself.
        findings = _tiers.audit_module(module)
        pattern = re.compile(r":(\d+) is a unit-tier test module and reads '([^']+)'")
        located = [pattern.search(finding) for finding in findings]
        self.assertTrue(all(match is not None for match in located), findings)
        self.assertEqual([(int(match.group(1)), match.group(2))
                          for match in located if match is not None], expected)

    def test_an_unparseable_module_is_not_this_guards_problem(self) -> None:
        """A syntax error is reported by pytest, far better than from here."""
        module = write_module(self.tmp_path, 'test_broken_unit.py', """
            def test_broken(:
                sample_path('test.pcap')
            """)
        self.assertEqual(_tiers.audit_module(module), [])


class RuntimeCheckTests(unittest.TestCase):
    """:func:`~tests._tiers.check_unit_tier_read`, the call-time half."""

    #: A unit-tier path that does not exist. Tier membership is a property of the
    #: path, so nothing needs to be on disk to ask about it -- and using a real
    #: module would tie these assertions to that module's line numbers.
    UNIT_MODULE = str(_tiers.TESTS_ROOT / 'protocols' / 'test_imaginary_unit.py')
    #: The same, in a fixture-dependent tier.
    RUNTIME_MODULE = str(_tiers.TESTS_ROOT / 'protocols' / 'test_imaginary_runtime.py')
    INTEGRATION_MODULE = str(_tiers.TESTS_ROOT / 'integration' / 'test_imaginary.py')

    def setUp(self) -> None:
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

    def test_unit_tier_read_of_a_generated_capture_is_refused(self) -> None:
        problem = _tiers.check_unit_tier_read('test.pcap', self.UNIT_MODULE, 12)
        self.assertIsNotNone(problem)
        assert problem is not None
        self.assertIn('test_imaginary_unit.py:12', problem)

    def test_unit_tier_read_of_a_committed_capture_is_allowed(self) -> None:
        self.assertIsNone(_tiers.check_unit_tier_read('in.pcap', self.UNIT_MODULE, 12))

    def test_fixture_dependent_tiers_may_read_anything(self) -> None:
        for module in (self.RUNTIME_MODULE, self.INTEGRATION_MODULE):
            with self.subTest(module=module):
                self.assertIsNone(_tiers.check_unit_tier_read('test.pcap', module, 12))

    def test_an_unknown_caller_is_allowed(self) -> None:
        """No ``__file__``, no tier, no judgement."""
        self.assertIsNone(_tiers.check_unit_tier_read('test.pcap', None, None))

    def test_the_decision_does_not_depend_on_the_capture_being_present(self) -> None:
        """The property that makes this fire locally rather than only in CI.

        Asked of a capture that is certainly on disk -- ``in.pcap``, which is
        committed -- while git is made to say it tracks nothing. The read is
        still refused, which is the point: the decision is "is this tracked",
        never "is this here". A guard that waited for the file to be missing
        would go on passing on every machine that has run ``make samples``,
        which is the late failure it exists to replace.

        """
        self.assertTrue((_tiers.SAMPLE_ROOT / 'in.pcap').is_file())

        with unittest.mock.patch.object(_tiers, 'committed_captures',
                                        return_value=frozenset()):
            problem = _tiers.check_unit_tier_read('in.pcap', self.UNIT_MODULE, 12)

        self.assertIsNotNone(problem)
        assert problem is not None
        self.assertIn("'in.pcap'", problem)


class SuiteIsCleanTests(unittest.TestCase):
    """The suite as it stands satisfies the rule."""

    def test_no_unit_tier_module_depends_on_a_generated_capture(self) -> None:
        """Every unit-tier module on disk, not merely the collected ones.

        :file:`tests/conftest.py` audits what the current invocation collected,
        which is the whole unit tier in CI but only a slice of it when somebody
        runs one directory. This covers the rest, so a violation added to a
        module that a narrow run never touches still has something looking at it.

        """
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

        # Where the reader's hold is a no-op, the probe on disk may be another
        # worker's live one, a violation nobody committed (#2114). Under the
        # lock it is only ever a leftover, so it is scanned there.
        unlocked = _conftest.fcntl is None
        findings = []  # type: list[str]
        for path in sorted(_tiers.TESTS_ROOT.rglob('*.py')):
            if _tiers.is_unit_tier(path) and not (unlocked and _tiers.is_probe_module(path)):
                findings.extend(_tiers.audit_module(path))

        self.assertEqual(findings, [], '\n\n'.join(findings))


class ProbeModuleTests(unittest.TestCase):
    """The xdist probe never reaches a tier listing, on disk or just gone (#2114).

    :class:`tests.test_tier_guard_xdist.XdistSubprocessTests` writes the probe
    and removes it under a lock whose reader's hold is a no-op off POSIX, so on
    Windows a listing can see it and :func:`~tests._tiers.module_tier` then find it gone.
    Each test builds its own :file:`tests/` in a temporary directory, so none
    touches the tree or contends with a real probe.

    """

    def setUp(self) -> None:
        root = pathlib.Path(tempfile.mkdtemp(prefix='pcapkit-2114-')).resolve()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        tests = root / 'tests'
        (tests / 'protocols').mkdir(parents=True)
        (tests / 'test_kept.py').write_text('', encoding='utf-8')
        self.probe = tests / 'protocols' / _tiers.PROBE_MODULE_NAME
        self.probe.write_text('', encoding='utf-8')
        for patcher in (unittest.mock.patch.object(_tiers, 'ROOT', root),
                        unittest.mock.patch.object(_tiers, 'TESTS_ROOT', tests)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_probe_on_disk_is_not_a_suite_module(self) -> None:
        """Only the reserved path is left out: the same name elsewhere is listed."""
        elsewhere = _tiers.TESTS_ROOT / _tiers.PROBE_MODULE_NAME
        elsewhere.write_text('', encoding='utf-8')
        self.assertTrue(_tiers.is_probe_module(self.probe))
        self.assertTrue(_tiers.is_probe_module(f'tests/protocols/{_tiers.PROBE_MODULE_NAME}'))
        self.assertFalse(_tiers.is_probe_module(elsewhere))
        self.assertEqual(_tiers.suite_modules(),
                         ('tests/test_kept.py', f'tests/{_tiers.PROBE_MODULE_NAME}'))

    def test_the_on_disk_scan_agrees_with_the_listing_while_the_probe_exists(self) -> None:
        """As on the Windows leg (#2341): the module-list check runs with the probe on disk.

        Fails without the fix with ``First differing element 0:
        'tests/protocols/test_zzz_xdist_guard_probe_unit.py'``.

        """
        self.assertTrue(self.probe.exists())
        self.assertEqual(on_disk_test_modules(), list(_tiers.suite_modules()))
        self.assertEqual(on_disk_test_modules(), ['tests/test_kept.py'])

    def test_a_probe_removed_mid_listing_does_not_break_the_tiers(self) -> None:
        """As on the Windows leg: the probe is removed between the walk and the tier read.

        Fails without the fix with the Windows leg's ``ValueError: ... is not a
        test module (tests/**/test_*.py), so it has no test tier``.

        """
        real = _tiers._test_module

        def removed_first(path: 'pathlib.Path | str') -> 'pathlib.Path':
            self.probe.unlink(missing_ok=True)
            return real(path)

        with unittest.mock.patch.object(_tiers, '_test_module', side_effect=removed_first):
            self.assertEqual(_tiers.latest_tier_paths.__wrapped__(), ('tests/test_kept.py',))
            self.assertEqual(_tiers.all_tier_paths.__wrapped__(), ())
        self.assertFalse(self.probe.exists())

    def test_a_probe_removed_mid_walk_is_never_read_by_the_grep_scan(self) -> None:
        """As on the Windows leg: the probe is removed between the grep scan's walk and its read.

        Fails without the fix with the Windows leg's ``FileNotFoundError`` naming
        the probe.

        """
        case = FixtureTierSelectionTests('test_skip_idiom_modules_matches_a_grep_based_scan')
        real = _tiers.is_unit_tier

        def removed_after_the_walk(path: 'pathlib.Path | str') -> 'bool':
            self.probe.unlink(missing_ok=True)
            return real(path)

        # Uncached, as the cached one may hold the real tree's answer.
        with unittest.mock.patch.object(_tiers, 'skip_idiom_modules', _tiers.skip_idiom_modules.__wrapped__), \
                unittest.mock.patch.object(_tiers, 'committed_captures', return_value=frozenset()), \
                unittest.mock.patch.object(_tiers, 'is_unit_tier', side_effect=removed_after_the_walk):
            case.test_skip_idiom_modules_matches_a_grep_based_scan()
        self.assertFalse(self.probe.exists())

    def test_the_whole_suite_scan_skips_the_probe_only_where_unlocked(self) -> None:
        """:class:`SuiteIsCleanTests` still reports a leftover probe wherever the lock works."""
        case = SuiteIsCleanTests('test_no_unit_tier_module_depends_on_a_generated_capture')
        method = case.test_no_unit_tier_module_depends_on_a_generated_capture
        with unittest.mock.patch.object(_tiers, 'guard_unavailable_reason', return_value=None), \
                unittest.mock.patch.object(_tiers, 'audit_module',
                                           side_effect=lambda path: [str(path)] * _tiers.is_probe_module(path)):
            with unittest.mock.patch.object(_conftest, 'fcntl', None):
                method()
            with unittest.mock.patch.object(_conftest, 'fcntl', object()):
                with self.assertRaises(AssertionError) as caught:
                    method()
        self.assertIn(str(self.probe), str(caught.exception))


class DegradationTests(unittest.TestCase):
    """Without git the guard stands down rather than guessing."""

    def test_audit_finds_nothing_when_git_cannot_answer(self) -> None:
        """A source tarball has no index, so nothing can be called generated."""
        with tempfile.TemporaryDirectory(prefix='pcapkit-tier-guard-') as tmpdir:
            module = write_module(pathlib.Path(tmpdir), 'test_wrong_unit.py', """
                from tests._support import sample_path


                def test_reads_a_generated_capture():
                    assert sample_path('test.pcap')
                """)

            with unittest.mock.patch.object(_tiers, 'committed_captures', return_value=None):
                self.assertEqual(_tiers.audit_module(module), [])

    def test_runtime_check_allows_everything_when_git_cannot_answer(self) -> None:
        with unittest.mock.patch.object(_tiers, 'committed_captures', return_value=None):
            self.assertIsNone(_tiers.check_unit_tier_read(
                'test.pcap', RuntimeCheckTests.UNIT_MODULE, 12))

    def test_a_git_failure_yields_a_reason_rather_than_an_exception(self) -> None:
        """``_git`` swallows every way the subprocess can fail."""
        for failure in (OSError('no git'), FileNotFoundError('no git')):
            with self.subTest(failure=type(failure).__name__):
                with unittest.mock.patch('subprocess.run', side_effect=failure):
                    self.assertIsNone(_tiers._git('rev-parse', '--show-toplevel'))
