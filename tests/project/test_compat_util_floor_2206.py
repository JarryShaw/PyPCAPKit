# -*- coding: utf-8 -*-
"""#2206, #4294, #4309: every ``Compat`` leg compiles every :file:`util/` script.

The project tests that hold a :file:`util/` script to 3.8 parse it with
``ast.parse(..., feature_version=UTIL_FLOOR)``, which CPython documents as
best-effort: on 3.14 it accepts parenthesized context managers, relaxed
decorators, ``a[*b]`` and quotes reused inside an f-string, none of which 3.8
compiles. The owner ruled for a real 3.8 compile beside ``Verify package``'s
``compileall`` of :mod:`pcapkit`. Pinned here, of the step ``Compile the util
scripts`` in :file:`.github/workflows/python-compatibility.yml`'s
``compatibility`` job:

* it runs on every leg, the floor's among them, once setup-python succeeded,
  whether or not the install ran (#3699), so each leg's own parser compiles the
  scripts under the warnings it raises (#4294), and is masked and reported as
  ``Verify package`` is;
* it compiles every :file:`util/` script git tracks (#4309), so 3.8's parser holds
  those outside
  :data:`~tests.project.test_requires_python_floor_2051.UTIL_FLOOR_SCRIPTS` to its
  grammar too (#4306), and adding a script or dropping one fails here until the
  step's list follows;
* a script that does not compile fails it with one annotation at
  ``ANNOTATION_LEVEL`` counting the failures and naming the first;
* it and ``Verify package`` run their ``compileall`` with ``-f`` and
  ``PYTHONWARNINGS=error::SyntaxWarning``, which no step's or job's ``env`` sets, so
  a ``SyntaxWarning`` fails the compile and nothing else (#4293): an invalid escape
  from CPython 3.12, a ``return`` in ``finally`` from 3.14. ``-f`` compiles a script
  whose ``.pyc`` is fresh, which would otherwise pass unread.

The list stays inline in the step, as plain commands do (see
:file:`docs/source/contributing/workflows.rst`, "Workflow Scripts"), and this
module is what keeps it in step with the tests.

"""

from __future__ import annotations

import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._support import bash_argv, scale_timeout
from tests._workflows import job
from tests.project.test_python_matrix_tiers_1633 import legs
from tests.project.test_release_gates import evaluate_condition
from tests.project.test_requires_python_floor_2051 import UTIL_FLOOR, UTIL_FLOOR_SCRIPTS

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflow and runs the tree's own floor tests.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
UTIL = ROOT / 'util'
WORKFLOW = 'python-compatibility.yml'
JOB = 'compatibility'
STEP = 'Compile the util scripts'
#: The floor as the matrix spells the leg's version.
FLOOR_VERSION = '.'.join(map(str, UTIL_FLOOR))
#: A :file:`util/` script named in a step's ``run:``.
UTIL_SCRIPT = re.compile(r'\butil/[\w-]+\.py\b')
#: The floor's leg, as the step's annotations name it.
LEG = f'Python {FLOOR_VERSION} (KTLO, non-blocking)'
#: How both steps start their compile (#4293).
COMPILE = 'if ! PYTHONWARNINGS=error::SyntaxWarning python -m compileall -q -f '
#: Each warning #4293 names: the lines a script gains, the line of those it is
#: reported at, and the first CPython raising it.
SYNTAX_WARNINGS = {
    'an invalid escape': ("PROBE = '\\d'\n", 1, (3, 12)),
    'a return in finally': ('def probe():\n    try:\n        pass\n    finally:\n        return\n', 5, (3, 14)),
}


def tracked_util_scripts() -> 'list[str]':
    """Every :file:`util/` script git tracks, or skip when this is not a checkout."""
    if shutil.which('git') is None or not (ROOT / '.git').exists():
        raise unittest.SkipTest('not a git checkout')
    result = subprocess.run(['git', 'ls-files', '-z', '--', 'util/*.py'], cwd=ROOT,  # nosec
                            capture_output=True, check=True)
    return sorted(name for name in result.stdout.decode('utf-8').split('\0') if name)


def step(name: 'str' = STEP) -> 'dict[str, Any]':
    """The ``compatibility`` job's step ``name``, the compile step by default."""
    found = [spec for spec in job(WORKFLOW, JOB)['steps'] if spec.get('name') == name]
    if len(found) != 1:
        raise AssertionError(f'{WORKFLOW} {JOB} holds {len(found)} steps named {name!r}')
    return found[0]


def run_step(cwd: 'pathlib.Path', tmp: 'pathlib.Path', script: 'str | None' = None,
             ) -> 'subprocess.CompletedProcess[str]':
    """The step's ``run:``, or ``script``, in ``cwd``, as the runner's bash runs it, with this interpreter as
    ``python`` and no ``PYTHONWARNINGS`` but the script's own."""
    bindir = tmp / 'bin'
    if not bindir.exists():
        bindir.mkdir()
        # A launcher: a symlink to a venv's interpreter loses the venv's packages, which Verify package's import needs.
        (bindir / 'python').write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B "$@"\n', encoding='utf-8')
        (bindir / 'python').chmod(0o755)
    env = {key: value for key, value in os.environ.items() if key != 'PYTHONWARNINGS'}
    env.update(PATH=f'{bindir}{os.pathsep}{os.environ["PATH"]}', RUNNER_TEMP=str(tmp),
               ANNOTATION_LEVEL='warning', LEG=LEG)
    return subprocess.run(bash_argv('-eo', 'pipefail', '-c', step()['run'] if script is None else script),
                          cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=scale_timeout(60))


def annotation(first: 'str', line: 'int', count: 'int' = 1) -> 'str':
    """The step's one annotation when ``count`` scripts fail to compile, the first at ``line`` of ``first``."""
    return (f'::warning title=util/ does not compile on {LEG.replace(",", "%2C")}::{count} scripts fail to compile, '
            f'the first at File "{first}", line {line}; see this step\'s log.')


class TestEveryLegCompilesTheUtilScripts(unittest.TestCase):
    """Each leg's compile, the 3.8 leg's covering what the util/ tests can only best-effort check."""

    def test_it_compiles_every_tracked_util_script(self) -> None:
        """#4309: the floor scripts and the others alike."""
        compiled = UTIL_SCRIPT.findall(step()['run'])
        self.assertEqual(compiled, sorted(set(compiled)), 'the list is sorted, each script once')
        self.assertLess(set(UTIL_FLOOR_SCRIPTS), set(compiled), 'every floor script, and the others')
        self.assertIn('util/conda-build.py', compiled, 'a hyphenated name is read')
        self.assertEqual(compiled, tracked_util_scripts())

    def test_it_runs_on_every_leg(self) -> None:
        """#4294: the floor's among them, so its parser still checks the grammar."""
        condition = str(step()['if'])
        versions = [leg['python-version'] for leg in legs(WORKFLOW, JOB)]
        self.assertIn(FLOOR_VERSION, versions, 'the floor is one of the legs')
        for python in ('success', 'failure'):
            for install in ('success', 'failure', 'skipped'):
                context = {'matrix': None, 'steps': {'python': {'outcome': python}, 'install': {'outcome': install}}}
                ran = [leg['python-version'] for leg in legs(WORKFLOW, JOB)
                       if evaluate_condition(condition, dict(context, matrix=leg))]
                with self.subTest(python=python, install=install):
                    self.assertEqual(ran, versions if python == 'success' else [])

    def test_it_is_masked_and_reported_as_verify_package_is(self) -> None:
        verify = step('Verify package')
        compile_util = step()
        self.assertIn('id', compile_util, 'KTLO summary reads only steps with an id')
        for key in ('continue-on-error', 'shell', 'env'):
            with self.subTest(key=key):
                self.assertEqual(compile_util.get(key), verify.get(key))

    def test_both_steps_treat_a_syntax_warning_as_an_error_in_the_compile_alone(self) -> None:
        """#4293: on the ``compileall`` command line, so ``import pcapkit`` and pip run without it."""
        for name in ('Verify package', STEP):
            spec = step(name)
            with self.subTest(step=name):
                self.assertEqual(spec['run'].count('PYTHONWARNINGS'), 1)
                self.assertEqual(spec['run'].count(COMPILE), 1)
                self.assertNotIn('PYTHONWARNINGS', spec.get('env') or {})
        self.assertNotIn('PYTHONWARNINGS', job(WORKFLOW, JOB).get('env') or {})


class TestAScriptThatDoesNotCompileFailsTheStep(unittest.TestCase):
    """The step's script, run against a copy of :file:`util/`, and ``Verify package``'s against one of
    :mod:`pcapkit`."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.tree = self.tmp / 'tree'
        shutil.copytree(UTIL, self.tree / 'util', ignore=shutil.ignore_patterns('__pycache__'))

    def test_the_tree_compiles_quietly(self) -> None:
        result = run_step(self.tree, self.tmp)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_a_syntax_error_fails_with_one_annotation(self) -> None:
        target = self.tree / 'util' / 'release_tags.py'
        lines = target.read_text(encoding='utf-8').count('\n')
        with target.open('a', encoding='utf-8') as file:
            file.write('def (:\n')
        result = run_step(self.tree, self.tmp)
        self.assertEqual(result.returncode, 1)
        annotations = [line for line in result.stdout.splitlines() if line.startswith('::')]
        self.assertEqual(annotations, [annotation('util/release_tags.py', lines + 1)])

    def test_a_syntax_warning_fails_it_from_the_cpython_raising_it(self) -> None:
        """#4293: with one annotation from that CPython on, and quietly before it. A run without
        ``PYTHONWARNINGS`` leaves the ``.pyc`` fresh first, so only ``-f`` compiles the script again."""
        if sys.implementation.name != 'cpython':
            self.skipTest("Python Compatibility's legs are CPython")
        quiet = step()['run'].replace('PYTHONWARNINGS=error::SyntaxWarning ', '')
        self.assertNotIn('PYTHONWARNINGS', quiet)
        target = self.tree / 'util' / 'release_tags.py'
        text = target.read_text(encoding='utf-8')
        for warning, (code, line, since) in SYNTAX_WARNINGS.items():
            with self.subTest(warning=warning):
                target.write_text(text + code, encoding='utf-8')
                result = run_step(self.tree, self.tmp, quiet)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
                result = run_step(self.tree, self.tmp)
                if sys.version_info >= since:
                    annotations = [entry for entry in result.stdout.splitlines() if entry.startswith('::')]
                    self.assertEqual((result.returncode, annotations),
                                     (1, [annotation('util/release_tags.py', text.count('\n') + line)]))
                else:
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_each_script_off_the_floor_set_fails_on_a_syntax_warning(self) -> None:
        """#4293, #4309: in every script off the floor set, from the CPython raising it, with one annotation
        counting them all, and quietly before it."""
        if sys.implementation.name != 'cpython':
            self.skipTest("Python Compatibility's legs are CPython")
        others = sorted(set(tracked_util_scripts()) - set(UTIL_FLOOR_SCRIPTS))
        self.assertTrue(others)
        texts = {name: (self.tree / name).read_text(encoding='utf-8') for name in others}
        for warning, (code, line, since) in SYNTAX_WARNINGS.items():
            with self.subTest(warning=warning):
                for name, text in texts.items():
                    (self.tree / name).write_text(text + code, encoding='utf-8')
                result = run_step(self.tree, self.tmp)
                if sys.version_info >= since:
                    annotations = [entry for entry in result.stdout.splitlines() if entry.startswith('::')]
                    first = annotation(others[0], texts[others[0]].count('\n') + line, len(others))
                    self.assertEqual((result.returncode, annotations), (1, [first]))
                else:
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_verify_package_fails_on_a_syntax_warning_from_the_python_raising_it(self) -> None:
        """#4293: in a module of a copy of :mod:`pcapkit`, from the CPython raising it, with one annotation, and
        quietly without ``PYTHONWARNINGS``. The import prints the version, so stderr alone is quiet."""
        if sys.implementation.name != 'cpython':
            self.skipTest("Python Compatibility's legs are CPython")
        shutil.copytree(ROOT / 'pcapkit', self.tree / 'pcapkit', ignore=shutil.ignore_patterns('__pycache__'))
        target = self.tree / 'pcapkit' / 'utilities' / 'warnings.py'
        text = target.read_text(encoding='utf-8')
        length, verify = text.count('\n'), step('Verify package')['run']
        quiet = verify.replace('PYTHONWARNINGS=error::SyntaxWarning ', '')
        self.assertNotIn('PYTHONWARNINGS', quiet)
        for warning, (code, line, since) in SYNTAX_WARNINGS.items():
            with self.subTest(warning=warning):
                target.write_text(text + code, encoding='utf-8')
                result = run_step(self.tree, self.tmp, quiet)
                self.assertEqual((result.returncode, result.stderr), (0, ''))
                result = run_step(self.tree, self.tmp, verify)
                if sys.version_info >= since:
                    annotations = [entry for entry in result.stdout.splitlines() if entry.startswith('::')]
                    self.assertEqual((result.returncode, annotations), (1, [
                        f'::warning title=pcapkit does not compile on {LEG.replace(",", "%2C")}::1 modules fail to '
                        f'compile, the first at File "pcapkit/utilities/warnings.py", line {length + line}; see this '
                        "step's log."]))
                else:
                    self.assertEqual((result.returncode, result.stderr), (0, ''))


if __name__ == '__main__':
    unittest.main()
