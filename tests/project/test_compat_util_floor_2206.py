# -*- coding: utf-8 -*-
"""#2206, #4294, #4309, #4495: every ``Compat`` leg compiles every :file:`util/` script and every other module.

The project tests that hold a :file:`util/` script to 3.8 parse it with
``ast.parse(..., feature_version=UTIL_FLOOR)``, which CPython documents as
best-effort: on 3.14 it accepts parenthesized context managers, relaxed
decorators, ``a[*b]`` and quotes reused inside an f-string, none of which 3.8
compiles. The owner ruled for a real 3.8 compile beside ``Verify package``'s
``compileall`` of :mod:`pcapkit`. Pinned here, of the step ``Compile the modules
outside pcapkit`` in :file:`.github/workflows/python-compatibility.yml`'s
``compatibility`` job:

* it runs on every leg, the floor's among them, once setup-python succeeded,
  whether or not the install ran (#3699), so each leg's own parser compiles the
  scripts under the warnings it raises (#4294), and is masked and reported as
  ``Verify package`` is;
* it compiles every :file:`util/` script git tracks (#4309), so 3.8's parser holds
  those outside
  :data:`~tests.project.test_requires_python_floor_2051.UTIL_FLOOR_SCRIPTS` to its
  grammar too (#4306);
* a script that does not compile fails it with one annotation at
  ``ANNOTATION_LEVEL`` counting the failures and naming the first;
* it then compiles every module git tracks outside :file:`pcapkit/`, which ``Verify
  package`` compiles, and :file:`util/` (#4495), :file:`tests/` among them, as the
  floor's leg runs the ``ALL`` tier alone (#1958), with the same annotation naming
  them; an empty list fails rather than compile :data:`sys.path`, and a
  :file:`util/` failure stops the step first;
* both steps compile through :file:`util/compile_modules.py` (#4501), which runs
  ``compileall`` with ``-f`` and ``PYTHONWARNINGS=error::SyntaxWarning``, which no
  step's or job's ``env`` sets, so a ``SyntaxWarning`` fails the compile and nothing
  else (#4293): an invalid escape from CPython 3.12, a ``return`` in ``finally`` from
  3.14. ``-f`` compiles a script whose ``.pyc`` is fresh, which would otherwise pass
  unread.

git lists both sets, so a script added or dropped is compiled or not with no edit
to the step; :file:`tests/project/test_compile_modules_4501.py` pins the script.

"""

from __future__ import annotations

import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._support import bash_argv, disable_git_maintenance, scale_timeout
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
STEP = 'Compile the modules outside pcapkit'
#: The floor as the matrix spells the leg's version.
FLOOR_VERSION = '.'.join(map(str, UTIL_FLOOR))
#: The floor's leg, as the step's annotations name it.
LEG = f'Python {FLOOR_VERSION} (KTLO, non-blocking)'
#: The script both steps compile through (#4501).
SCRIPT = 'util/compile_modules.py'
#: How the script runs each compile (#4293), as the stubs below log it.
COMPILE = 'error::SyntaxWarning|-m compileall -q -f -i -'
#: Each warning #4293 names: the lines a script gains, the line of those it is
#: reported at, and the first CPython raising it.
SYNTAX_WARNINGS = {
    'an invalid escape': ("PROBE = '\\d'\n", 1, (3, 12)),
    'a return in finally': ('def probe():\n    try:\n        pass\n    finally:\n        return\n', 5, (3, 14)),
}
#: ``python`` running the script on this interpreter, with itself as the script's ``sys.executable``,
#: and compiling nothing: each compile's ``PYTHONWARNINGS`` and arguments go to ``$RUNNER_TEMP/python-calls``,
#: and the files it reads, then ``--``, to ``$RUNNER_TEMP/python-listed``.
PYTHON_STUB = '''\
#!/bin/sh
if [ "$1" = util/compile_modules.py ]; then
  stub=$0
  shift
  exec {python} -B -c 'import runpy, sys; sys.executable = sys.argv.pop(1); sys.argv[0] = "util/compile_modules.py"; \\
runpy.run_path(sys.argv[0], run_name="__main__")' "$stub" "$@"
fi
printf '%s|%s\\n' "${PYTHONWARNINGS-}" "$*" >> "$RUNNER_TEMP/python-calls"
cat >> "$RUNNER_TEMP/python-listed"
echo -- >> "$RUNNER_TEMP/python-listed"
exit 0
'''.replace('{python}', shlex.quote(sys.executable))
#: The other modules a copy of the tree holds, each ``PROBE = 1``, as its ``git`` lists them.
OTHER_MODULES = ('examples/probe.py', 'tests/__init__.py', 'tests/protocols/test_probe_unit.py')
#: The annotation's title for the other modules, without the leg.
OTHERS = 'modules outside pcapkit/ and util/ do not compile on'


def tracked(pathspec: 'str') -> 'list[str]':
    """Every path git tracks under ``pathspec``, or skip when this is not a checkout."""
    if shutil.which('git') is None or not (ROOT / '.git').exists():
        raise unittest.SkipTest('not a git checkout')
    result = subprocess.run(['git', 'ls-files', '-z', '--', pathspec], cwd=ROOT,  # nosec
                            capture_output=True, check=True)
    return sorted(name for name in result.stdout.decode('utf-8').split('\0') if name)


def tracked_util_scripts() -> 'list[str]':
    """Every :file:`util/` script git tracks, or skip when this is not a checkout."""
    return tracked('util/*.py')


def tracked_other_modules() -> 'list[str]':
    """Every module git tracks outside :file:`pcapkit/` and :file:`util/`, read from all it tracks rather than by
    the step's pathspec."""
    return [name for name in tracked('.') if name.endswith('.py') and not name.startswith(('pcapkit/', 'util/'))]


def step(name: 'str' = STEP) -> 'dict[str, Any]':
    """The ``compatibility`` job's step ``name``, the compile step by default."""
    found = [spec for spec in job(WORKFLOW, JOB)['steps'] if spec.get('name') == name]
    if len(found) != 1:
        raise AssertionError(f'{WORKFLOW} {JOB} holds {len(found)} steps named {name!r}')
    return found[0]


def run_step(cwd: 'pathlib.Path', tmp: 'pathlib.Path', script: 'str | None' = None,
             python: 'str | None' = None) -> 'subprocess.CompletedProcess[str]':
    """The step's ``run:``, or ``script``, in ``cwd``, as the runner's bash runs it, with no ``PYTHONWARNINGS``.
    ``python`` is a stub in place of this interpreter."""
    bindir = tmp / 'bin'
    bindir.mkdir(exist_ok=True)
    # A launcher: a symlink to a venv's interpreter loses the venv's packages, which Verify package's import needs.
    (bindir / 'python').write_text(python or f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B "$@"\n',
                                   encoding='utf-8')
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


def module_annotation(first: 'str', line: 'int', count: 'int' = 1) -> 'str':
    """The step's one annotation when ``count`` other modules fail to compile, the first at ``line`` of ``first``."""
    return (f'::warning title={OTHERS} {LEG.replace(",", "%2C")}::{count} modules fail to compile, '
            f'the first at File "{first}", line {line}; see this step\'s log.')


def git(tree: 'pathlib.Path', *args: 'str') -> 'None':
    """Run ``git args`` in ``tree``, quietly."""
    subprocess.run(['git', *args], cwd=tree, capture_output=True, check=True)  # nosec


def repository(tree: 'pathlib.Path', *paths: 'str') -> 'None':
    """Make ``tree`` a git repository tracking ``paths``, its automatic maintenance off (#3863)."""
    git(tree, 'init', '-q')
    disable_git_maintenance(tree)
    git(tree, 'add', '--', *paths)


class TestEveryLegCompilesTheUtilScripts(unittest.TestCase):
    """Each leg's compile, the 3.8 leg's covering what the util/ tests can only best-effort check."""

    def test_it_compiles_every_tracked_util_script_then_every_other_module(self) -> None:
        """#4309, #4495: the step's own two calls, in this checkout, hand ``compileall`` every :file:`util/`
        script, the floor scripts and the others alike, then every module outside :file:`pcapkit/` and
        :file:`util/`, as :func:`tracked_other_modules` finds them, once each."""
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        result = run_step(ROOT, tmp, python=PYTHON_STUB)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        self.assertEqual((tmp / 'python-calls').read_text(encoding='utf-8').splitlines(), [COMPILE, COMPILE])
        scripts, others, rest = (tmp / 'python-listed').read_text(encoding='utf-8').split('--\n')
        self.assertEqual(rest, '')
        self.assertEqual(scripts.splitlines(), tracked_util_scripts())
        self.assertLess(set(UTIL_FLOOR_SCRIPTS), set(scripts.splitlines()), 'every floor script, and the others')
        self.assertIn('util/conda-build.py', scripts.splitlines(), 'a hyphenated name is listed')
        self.assertIn(SCRIPT, scripts.splitlines(), 'the script compiles itself')
        listed = others.splitlines()
        self.assertEqual(listed, tracked_other_modules())
        for name in ('tests/protocols/transport/test_value_rules_transport_4323_unit.py', 'docs/source/conf.py',
                     'typings/mypy_field_keywords.py'):
            self.assertIn(name, listed)
        self.assertTrue([name for name in listed if name.startswith('examples/')])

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
        compile_step = step()
        self.assertIn('id', compile_step, 'KTLO summary reads only steps with an id')
        for key in ('continue-on-error', 'shell', 'env'):
            with self.subTest(key=key):
                self.assertEqual(compile_step.get(key), verify.get(key))

    def test_no_step_or_job_sets_pythonwarnings(self) -> None:
        """#4293: the script sets it on ``compileall``'s environment alone, so ``import pcapkit`` and pip run
        without it; :data:`PYTHON_STUB` records it on each compile."""
        for name in ('Verify package', STEP):
            spec = step(name)
            with self.subTest(step=name):
                self.assertNotIn('PYTHONWARNINGS', spec['run'])
                self.assertNotIn('PYTHONWARNINGS', spec.get('env') or {})
        self.assertNotIn('PYTHONWARNINGS', job(WORKFLOW, JOB).get('env') or {})


@unittest.skipIf(shutil.which('git') is None, 'the step lists its modules with git')
class TestAScriptThatDoesNotCompileFailsTheStep(unittest.TestCase):
    """The step's script, run in a git repository holding a copy of :file:`util/` beside
    :data:`OTHER_MODULES`, and ``Verify package``'s against a copy of :mod:`pcapkit`."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.tree = self.tmp / 'tree'
        shutil.copytree(UTIL, self.tree / 'util', ignore=shutil.ignore_patterns('__pycache__'))
        for name in OTHER_MODULES:
            (self.tree / name).parent.mkdir(parents=True, exist_ok=True)
            (self.tree / name).write_text('PROBE = 1\n', encoding='utf-8')
        repository(self.tree, 'util', *OTHER_MODULES)

    def test_the_tree_compiles_quietly(self) -> None:
        result = run_step(self.tree, self.tmp)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_another_module_that_does_not_compile_fails_with_one_annotation(self) -> None:
        """#4495: counting each module git lists, and no other."""
        for name in (*OTHER_MODULES, 'tests/protocols/test_untracked.py'):
            (self.tree / name).write_text('PROBE = 1\ndef (:\n', encoding='utf-8')
        result = run_step(self.tree, self.tmp)
        self.assertEqual(result.returncode, 1)
        annotations = [line for line in result.stdout.splitlines() if line.startswith('::')]
        self.assertEqual(annotations, [module_annotation(OTHER_MODULES[0], 2, len(OTHER_MODULES))])
        self.assertNotIn('test_untracked.py', result.stdout)

    def test_another_module_raising_a_syntax_warning_fails_it_from_the_cpython_raising_it(self) -> None:
        """#4293, #4495: with one annotation from that CPython on, and quietly before it, as for a script. A
        plain compile leaves the ``.pyc`` fresh first, so only ``-f`` compiles the module again."""
        if sys.implementation.name != 'cpython':
            self.skipTest("Python Compatibility's legs are CPython")
        target = self.tree / OTHER_MODULES[1]
        for warning, (code, line, since) in SYNTAX_WARNINGS.items():
            with self.subTest(warning=warning):
                target.write_text('PROBE = 1\n' + code, encoding='utf-8')
                self.assertEqual(run_step(self.tree, self.tmp, f'python -m compileall -q {OTHER_MODULES[1]}')
                                 .returncode, 0)
                result = run_step(self.tree, self.tmp)
                if sys.version_info >= since:
                    annotations = [entry for entry in result.stdout.splitlines() if entry.startswith('::')]
                    self.assertEqual((result.returncode, annotations),
                                     (1, [module_annotation(OTHER_MODULES[1], 1 + line)]))
                else:
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_an_empty_list_fails_rather_than_compile_sys_path(self) -> None:
        """#4495: ``compileall -i`` of an empty list compiles :data:`sys.path`, so it never runs."""
        git(self.tree, 'rm', '-q', '--cached', '--', *OTHER_MODULES)
        result = run_step(self.tree, self.tmp, python=PYTHON_STUB)
        self.assertEqual((result.returncode, result.stderr), (1, ''))
        self.assertEqual(result.stdout.splitlines(), [
            f'::warning title={OTHERS} {LEG.replace(",", "%2C")}::git lists no modules matching *.py :!pcapkit/ '
            ':!util/ to compile.'])
        calls = (self.tmp / 'python-calls').read_text(encoding='utf-8').splitlines()
        self.assertEqual(calls, [COMPILE], 'the util/ compile alone')

    def test_a_util_failure_stops_the_step_before_the_other_modules(self) -> None:
        """#4495: with the :file:`util/` annotation alone."""
        target = self.tree / 'util' / 'release_tags.py'
        lines = target.read_text(encoding='utf-8').count('\n')
        with target.open('a', encoding='utf-8') as file:
            file.write('def (:\n')
        (self.tree / OTHER_MODULES[1]).write_text('def (:\n', encoding='utf-8')
        result = run_step(self.tree, self.tmp)
        self.assertEqual(result.returncode, 1)
        annotations = [line for line in result.stdout.splitlines() if line.startswith('::')]
        self.assertEqual(annotations, [annotation('util/release_tags.py', lines + 1)])

    def test_a_syntax_warning_fails_it_from_the_cpython_raising_it(self) -> None:
        """#4293: with one annotation from that CPython on, and quietly before it. A plain compile leaves the
        ``.pyc`` fresh first, so only ``-f`` compiles the script again."""
        if sys.implementation.name != 'cpython':
            self.skipTest("Python Compatibility's legs are CPython")
        target = self.tree / 'util' / 'release_tags.py'
        text = target.read_text(encoding='utf-8')
        for warning, (code, line, since) in SYNTAX_WARNINGS.items():
            with self.subTest(warning=warning):
                target.write_text(text + code, encoding='utf-8')
                self.assertEqual(run_step(self.tree, self.tmp, 'python -m compileall -q util').returncode, 0)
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
        quietly in a plain compile. The import prints the version, so stderr alone is quiet."""
        if sys.implementation.name != 'cpython':
            self.skipTest("Python Compatibility's legs are CPython")
        shutil.copytree(ROOT / 'pcapkit', self.tree / 'pcapkit', ignore=shutil.ignore_patterns('__pycache__'))
        target = self.tree / 'pcapkit' / 'utilities' / 'warnings.py'
        text = target.read_text(encoding='utf-8')
        length, verify = text.count('\n'), step('Verify package')['run']
        for warning, (code, line, since) in SYNTAX_WARNINGS.items():
            with self.subTest(warning=warning):
                target.write_text(text + code, encoding='utf-8')
                self.assertEqual(run_step(self.tree, self.tmp, 'python -m compileall -q pcapkit').returncode, 0)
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
