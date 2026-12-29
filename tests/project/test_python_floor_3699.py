# -*- coding: utf-8 -*-
"""#3699: a leg below the checked-out tree's ``requires-python`` is skipped by name.

The workflows live on ``main`` and sync into ``develop``, whose floor may pass a
KTLO version ``main`` still holds. Pinned here, of :file:`util/python_floor.py` and
the step ``Check the tree's Python floor`` that runs it:

* the helper's verdict for a version below, at and above a floor, an upper bound
  and no floor at all, through ``packaging`` and through the copies pip vendors;
* run as the step runs it, it sets ``below`` and, below the floor only, writes one
  ``::notice`` naming the leg's version and the floor, and a job-summary line, and
  exits 0 either way;
* every job that installs the package with :file:`util/pip_install.py` on a matrix
  Python runs the step ahead of its install, on the install's interpreter and
  leg, masked where the install is, and its install runs only where ``below`` is
  not ``true``;
* it fails open: where no TOML reader or no ``packaging`` imports, or
  :file:`pyproject.toml` is missing, unreadable or not TOML, or its
  ``requires-python`` is no specifier, it warns, sets ``below=false`` and exits 0;
* each ``engine-tests`` cell runs it ahead of its own install, and a cell below the
  floor stops there with a row of the cells' table;
* the running interpreter is never below the tree's floor, since a leg below it
  runs no tests.

"""

from __future__ import annotations

import ast
import builtins
import contextlib
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import bash_argv, scale_timeout
from tests._workflows import WORKFLOWS, load, steps
from tests.project.test_python_matrix_tiers_1633 import bash, release_status
from tests.project.test_release_gates import STATUS, evaluate_condition
from tests.project.test_release_tags_the_run_sha_1634 import script_command
from tests.project.test_requires_python_floor_2051 import executes
from util import python_floor

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): reads the workflows and runs a util/ script, the same on every leg.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'util' / 'python_floor.py'
STEP = "Check the tree's Python floor"
RUN = 'python util/python_floor.py'
#: The oldest interpreter a matrix holds, which runs the script whatever the tree's floor.
OLDEST = (3, 8)
#: Every job whose install creates its leg's interpreter with conda, as ``(workflow, job)``.
CONDA_EXPECTED = frozenset((workflow, job_id)
                           for workflow in ('conda-dry-run.yml', 'create-release.yml', 'cron-conda.yml')
                           for job_id in ('conda-test', 'conda-test-ktlo'))
CONDA_RUN = 'python util/python_floor.py --python-version "$PCAPKIT_PYTHON_VERSION"'
#: Where each floor step copies its summary line, as the job's other summary writers do (#2030).
SUMMARY_COPY = '${{ runner.temp }}/job-summary.md'
#: Every job that installs the package on a matrix Python, as ``(workflow, job)``.
EXPECTED = frozenset({
    ('experimental.yml', 'experimental'),
    ('python-compatibility.yml', 'compatibility'),
    ('unit-tests.yml', 'integration'),
    ('unit-tests.yml', 'integration-ktlo'),
    ('unit-tests.yml', 'pypcap-parity'),
    ('unit-tests.yml', 'pypcap-parity-ktlo'),
    ('unit-tests.yml', 'test'),
    ('unit-tests.yml', 'test-ktlo'),
    ('unit-tests.yml', 'test-latest-tier'),
})


def installing_jobs() -> 'dict[tuple[str, str], list[dict[str, Any]]]':
    """The steps of each job that sets up ``matrix.python-version`` and runs :file:`util/pip_install.py`."""
    found = {}
    for path in sorted(WORKFLOWS.glob('*.yml')):
        for job_id, spec in (load(path.name).get('jobs') or {}).items():
            steps = spec.get('steps') or []
            matrix_python = any('actions/setup-python' in str(step.get('uses', ''))
                                and 'matrix.python-version' in str((step.get('with') or {}).get('python-version'))
                                for step in steps)
            if matrix_python and any(executes(step.get('run'), 'util/pip_install.py') for step in steps):
                found[(path.name, job_id)] = steps
    return found


def conda_jobs() -> 'dict[tuple[str, str], list[dict[str, Any]]]':
    """The steps of each job whose install runs ``conda create`` for the leg's ``python=`` version."""
    found = {}
    for path in sorted(WORKFLOWS.glob('*.yml')):
        for job_id, spec in (load(path.name).get('jobs') or {}).items():
            steps = spec.get('steps') or []
            if any('conda create' in str(step.get('run', '')) and 'python=$PCAPKIT_PYTHON_VERSION' in str(step['run'])
                   for step in steps):
                found[(path.name, job_id)] = steps
    return found


@contextlib.contextmanager
def github_files() -> 'Iterator[tuple[pathlib.Path, pathlib.Path, dict[str, str]]]':
    """A ``$GITHUB_OUTPUT``, a ``$GITHUB_STEP_SUMMARY`` and the environment naming them."""
    with tempfile.TemporaryDirectory() as tmp:
        output, summary = pathlib.Path(tmp, 'output'), pathlib.Path(tmp, 'summary')
        output.touch()
        summary.touch()
        yield output, summary, {'GITHUB_OUTPUT': str(output), 'GITHUB_STEP_SUMMARY': str(summary),
                                'LEG': 'Python 3.10 (KTLO, non-blocking)'}


@contextlib.contextmanager
def pyproject(text: 'str') -> 'Iterator[pathlib.Path]':
    """A :file:`pyproject.toml` holding ``text``."""
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp, 'pyproject.toml')
        path.write_text(text, encoding='utf-8')
        yield path


class TestTheVerdict(unittest.TestCase):
    """Below, at and above a floor, as pip's ``check_requires_python`` reads one."""

    CASES = (
        ('>=3.11', '3.10.16', True),
        ('>=3.11', '3.11.0', False),
        ('>=3.11', '3.12.1', False),
        ('>=3.8', '3.8.0', False),
        ('>=3.8', '3.7.17', True),
        ('>=3.8,<4', '4.0.0', True),
        ('>= 3.11', '3.15.0', False),
        (None, '2.7.18', False),
        # A pre-release or dev leg counts as its release, as pip reads ``sys.version_info[:3]``.
        ('>=3.10', '3.10-dev', False),
        ('>=3.10', '3.10.0rc1', False),
        ('>=3.15', '3.15.0b2', False),
        ('>=3.11', '3.10-dev', True),
        ('>=3.11', '3.10.0rc1', True),
    )

    def test_each_version_against_its_floor(self) -> None:
        for spec, version, below in self.CASES:
            with self.subTest(spec=spec, version=version):
                self.assertIs(python_floor.below_floor(spec, version), below)

    def test_the_vendored_copies_give_the_same_verdict(self) -> None:
        try:
            import pip._vendor.packaging.specifiers  # pylint: disable=import-outside-toplevel,unused-import
            import pip._vendor.tomli  # pylint: disable=import-outside-toplevel,unused-import
        except ImportError:  # pragma: no cover
            self.skipTest('pip vendors no packaging or tomli here')
        # An entry of None makes the import raise ImportError, as on a leg that has neither.
        with mock.patch.dict(sys.modules, {'tomllib': None, 'packaging': None, 'packaging.specifiers': None}):
            self.assertEqual(python_floor.requires_python('[project]\nrequires-python = ">=3.11"\n'), '>=3.11')
            for spec, version, below in self.CASES:
                with self.subTest(spec=spec, version=version):
                    self.assertIs(python_floor.below_floor(spec, version), below)

    def test_requires_python_reads_the_project_table(self) -> None:
        self.assertEqual(python_floor.requires_python('[project]\nrequires-python = " >=3.11 "\n'), '>=3.11')
        self.assertIsNone(python_floor.requires_python('[project]\nname = "x"\n'))
        self.assertIsNone(python_floor.requires_python('[tool.x]\nrequires-python = ">=3.11"\n'))
        self.assertIsNone(python_floor.requires_python('[project]\nrequires-python = ""\n'))

    def test_the_version_is_the_interpreters_major_minor_micro(self) -> None:
        self.assertEqual(python_floor.running_version(), '.'.join(map(str, sys.version_info[:3])))

    def test_this_interpreter_is_never_below_the_trees_floor(self) -> None:
        spec = python_floor.requires_python((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        self.assertIsNotNone(spec, 'pyproject.toml declares no requires-python')
        self.assertFalse(python_floor.below_floor(spec, python_floor.running_version()),
                         f'tests ran on Python {python_floor.running_version()}, below {spec!r}')

    def test_it_keeps_to_the_oldest_legs_syntax(self) -> None:
        ast.parse(SCRIPT.read_text(encoding='utf-8'), filename=str(SCRIPT), feature_version=OLDEST)


class TestTheScript(unittest.TestCase):
    """Run as the step runs it."""

    def run_script(self, text: 'str', *args: 'str') -> 'tuple[subprocess.CompletedProcess[str], str, str]':
        """The script on ``text`` as ``pyproject.toml``: the process, ``$GITHUB_OUTPUT`` and the summary.

        The summary's copy, ``$JOB_SUMMARY_COPY``, is checked to hold what the summary does.

        """
        with github_files() as (output, summary, env), pyproject(text) as path:
            copy = path.with_name('job-summary.md')
            proc = subprocess.run([sys.executable, '-B', str(SCRIPT), '--pyproject', str(path), *args],
                                  env=dict(os.environ, JOB_SUMMARY_COPY=str(copy), **env), capture_output=True,
                                  text=True, check=False, timeout=scale_timeout(60))
            written = summary.read_text(encoding='utf-8')
            self.assertEqual(copy.read_text(encoding='utf-8') if copy.exists() else '', written,
                             'the job-summary.md copy differs from the summary')
            return proc, output.read_text(encoding='utf-8'), written

    def test_below_the_floor_it_notices_and_sets_below(self) -> None:
        proc, output, summary = self.run_script('[project]\nrequires-python = ">=99"\n')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(output, 'below=true\n')
        version = python_floor.running_version()
        self.assertEqual(proc.stdout.splitlines(), [
            f"::notice title=Python 3.10 (KTLO%2C non-blocking) is below the tree's Python floor::Python {version} "
            'is below requires-python ">=99" in the checked-out pyproject.toml, so the rest of this leg is skipped '
            '(#3699).'])
        self.assertEqual(summary, f'- Python 3.10 (KTLO, non-blocking): skipped, as Python {version} is below '
                                  'requires-python `>=99` (#3699).\n')

    def test_a_named_version_is_read_in_place_of_this_interpreters(self) -> None:
        for version, below in (('3.10', 'true'), ('3.11', 'false'), ('3.12.1', 'false')):
            with self.subTest(version=version):
                proc, output, summary = self.run_script('[project]\nrequires-python = ">=3.11"\n',
                                                        '--python-version', version)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(output, f'below={below}\n')
                self.assertEqual('is below requires-python' in proc.stdout, below == 'true', proc.stdout)
                self.assertEqual(f'Python {version} is below' in summary, below == 'true', summary)

    def test_at_or_above_the_floor_it_says_so_and_nothing_else(self) -> None:
        for text in ('[project]\nrequires-python = ">=3"\n', '[project]\nname = "x"\n'):
            with self.subTest(text=text):
                proc, output, summary = self.run_script(text)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(output, 'below=false\n')
                self.assertNotIn('::', proc.stdout)
                self.assertEqual(summary, '')

    def test_main_reads_the_checkouts_pyproject_by_default(self) -> None:
        self.assertEqual(python_floor.PYPROJECT, 'pyproject.toml', 'the step runs from the checkout\'s root')
        with github_files() as (output, _, env), mock.patch.dict(os.environ, env), \
                mock.patch.object(python_floor, 'PYPROJECT', str(ROOT / python_floor.PYPROJECT)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(python_floor.main([]), 0)
            self.assertEqual(output.read_text(encoding='utf-8'), 'below=false\n')
        self.assertIn('meets requires-python', out.getvalue())


def blocking(*names: 'str') -> 'Any':
    """An ``__import__`` that raises :exc:`ImportError` for each module of ``names``, imported or from-imported."""
    real = builtins.__import__

    def fake(name: 'str', globals: 'Any' = None, locals: 'Any' = None,  # pylint: disable=redefined-builtin
             fromlist: 'Any' = (), level: 'int' = 0) -> 'Any':
        if name in names or any(f'{name}.{item}' in names for item in fromlist or ()):
            raise ImportError(f'blocked: {name}')
        return real(name, globals, locals, fromlist, level)
    return fake


class TestItFailsOpen(unittest.TestCase):
    """What it cannot read warns and leaves the install to run, as before the step."""

    def run_main(self, path: 'pathlib.Path', *blocked: 'str',
                 args: 'tuple[str, ...]' = ()) -> 'tuple[int, str, str, str]':
        """``main()`` on ``path``, with ``blocked`` failing to import: status, stdout, output, summary."""
        with github_files() as (output, summary, env), mock.patch.dict(os.environ, env), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(builtins, '__import__', blocking(*blocked)):
            status = python_floor.main(['--pyproject', str(path), *args])
            return status, out.getvalue(), output.read_text(encoding='utf-8'), summary.read_text(encoding='utf-8')

    def assert_open(self, result: 'tuple[int, str, str, str]', reason: 'str') -> 'None':
        status, out, output, summary = result
        self.assertEqual(status, 0)
        self.assertEqual(output, 'below=false\n')
        self.assertEqual(summary, '')
        lines = out.splitlines()
        self.assertEqual(len(lines), 1, out)
        self.assertTrue(lines[0].startswith("::warning title=Python 3.10 (KTLO%2C non-blocking)%3A the tree's Python "
                                            'floor could not be read::'), lines[0])
        self.assertIn(reason, lines[0])
        self.assertTrue(lines[0].endswith('; the install runs as if the tree had no floor (#3699).'), lines[0])

    def test_no_toml_reader(self) -> None:
        with pyproject('[project]\nrequires-python = ">=99"\n') as path:
            self.assert_open(self.run_main(path, 'tomllib', 'pip._vendor.tomli'),
                             'neither tomllib nor the tomli pip vendors imports')

    def test_no_packaging(self) -> None:
        with pyproject('[project]\nrequires-python = ">=99"\n') as path:
            self.assert_open(self.run_main(path, 'packaging.specifiers', 'pip._vendor.packaging.specifiers'),
                             'neither packaging nor the packaging pip vendors imports')

    def test_a_missing_pyproject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assert_open(self.run_main(pathlib.Path(tmp, 'pyproject.toml')), 'could not be read')

    def test_an_unreadable_pyproject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.subTest(case='a directory'):
                self.assert_open(self.run_main(pathlib.Path(tmp)), 'could not be read')
            path = pathlib.Path(tmp, 'pyproject.toml')
            path.write_bytes(b'[project]\nrequires-python = "\xff>=99"\n')
            with self.subTest(case='not UTF-8'):
                self.assert_open(self.run_main(path), 'could not be read')

    def test_a_pyproject_that_is_not_toml(self) -> None:
        with pyproject('[project\nrequires-python = >=99\n') as path:
            self.assert_open(self.run_main(path), 'pyproject.toml is not TOML')

    def test_the_toml_error_names_the_path_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, 'elsewhere.toml')
            path.write_text('[project\n', encoding='utf-8')
            result = self.run_main(path)
            self.assert_open(result, f'{path} is not TOML')
            self.assertNotIn('pyproject.toml', result[1])

    def test_an_invalid_specifier(self) -> None:
        for spec in ('banana', '~=3', '=>3.11'):
            with self.subTest(spec=spec), pyproject(f'[project]\nrequires-python = "{spec}"\n') as path:
                self.assert_open(self.run_main(path), f"requires-python {spec!r} is not a version specifier")

    def test_an_unparseable_python_version(self) -> None:
        # #3699: ``contains()`` answers False for a string it cannot parse, which read as below the floor.
        for version in ('pypy3.10', '3.x', 'banana'):
            with self.subTest(version=version), pyproject('[project]\nrequires-python = ">=3.11"\n') as path:
                self.assert_open(self.run_main(path, args=('--python-version', version)),
                                 f'Python {version!r} is not a version')

    def test_the_script_exits_0_as_the_step_runs_it(self) -> None:
        proc, output, summary = TestTheScript.run_script(self, '[project]\nrequires-python = "banana"\n')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(output, 'below=false\n')
        self.assertEqual(summary, '')
        self.assertIn('::warning title=', proc.stdout)


class TestTheEngineCellsCheckFirst(unittest.TestCase):
    """``engine-tests``' cell script runs the check ahead of its own install."""

    def setUp(self) -> None:
        spec = next(step for step in steps('unit-tests.yml', 'engine-tests')
                    if step.get('name') == 'Write the per-cell script')
        script = spec['run'].split("<<'CELL'\n", 1)[1].split('\nCELL\n', 1)[0]
        self.lines = script.split('\n')
        self.start = next(i for i, line in enumerate(self.lines) if RUN in line) - 1
        self.end = next(i for i, line in enumerate(self.lines) if i > self.start and line.strip() == 'fi') + 1

    def test_it_runs_after_the_venv_and_before_any_install(self) -> None:
        text = '\n'.join(self.lines)
        self.assertLess(text.index('bin/activate'), text.index(RUN))
        self.assertLess(text.index(RUN), text.index('python -m pip install'))
        self.assertEqual(text.count(RUN), 1)

    def run_block(self, floor: 'str') -> 'subprocess.CompletedProcess[str]':
        """The check's lines of the cell, in a tree whose floor is ``floor``, then a marker."""
        with tempfile.TemporaryDirectory() as tmp:
            tree = pathlib.Path(tmp)
            (tree / 'util').symlink_to(ROOT / 'util')
            (tree / 'pyproject.toml').write_text(f'[project]\nrequires-python = "{floor}"\n', encoding='utf-8')
            bindir = tree / 'bin'
            bindir.mkdir()
            (bindir / 'python').symlink_to(sys.executable)
            summary = tree / 'summary'
            env = dict(os.environ, PATH=f'{bindir}{os.pathsep}{os.environ["PATH"]}', RUNNER_TEMP=tmp, PY='3.10',
                       ENGINE='Scapy', EXPECT='supported', CELL_NAME='Scapy on Python 3.10',
                       GITHUB_STEP_SUMMARY=str(summary))
            block = '\n'.join(line[10:] if line.startswith(' ' * 10) else line.lstrip()
                              for line in self.lines[self.start - 4:self.end])
            proc = subprocess.run(bash_argv('-eu', '-c', block + '\necho REACHED-INSTALL'), cwd=tree, env=env,
                                  capture_output=True, text=True, check=False, timeout=scale_timeout(60))
            proc.summary = summary.read_text(encoding='utf-8') if summary.exists() else ''  # type: ignore[attr-defined]
            proc.table = (tree / 'job-summary.md').read_text(encoding='utf-8') if (tree / 'job-summary.md').exists() \
                else ''  # type: ignore[attr-defined]
            return proc

    def test_a_cell_below_the_floor_stops_before_its_install(self) -> None:
        proc = self.run_block('>=99')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn('REACHED-INSTALL', proc.stdout)
        self.assertIn("::notice title=Scapy on Python 3.10 is below the tree's Python floor::", proc.stdout)
        row = '| 3.10 | Scapy | supported | below requires-python, skipped |\n'
        self.assertEqual(proc.summary, row)  # type: ignore[attr-defined]
        self.assertEqual(proc.table, row)  # type: ignore[attr-defined]

    def test_a_cell_at_the_floor_goes_on_to_its_install(self) -> None:
        proc = self.run_block('>=3')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('REACHED-INSTALL', proc.stdout)
        self.assertEqual(proc.summary, '')  # type: ignore[attr-defined]


class TestTheCondaTestsCheckFirst(unittest.TestCase):
    """Each ``conda-test`` job asks for its leg's version on the base environment's Python, then installs."""

    def setUp(self) -> None:
        self.jobs = conda_jobs()

    def test_the_jobs_are_the_ones_named(self) -> None:
        self.assertEqual(frozenset(self.jobs), CONDA_EXPECTED)

    def test_each_runs_the_step_before_its_install(self) -> None:
        for key, steps in self.jobs.items():
            with self.subTest(job=key):
                ids = [step.get('id') for step in steps]
                self.assertEqual(ids.count('floor'), 1)
                floor, install = steps[ids.index('floor')], steps[ids.index('install')]
                self.assertLess(ids.index('floor'), ids.index('install'))
                self.assertLess(ids.index('miniconda'), ids.index('floor'))
                self.assertEqual(floor['name'], STEP)
                self.assertEqual(floor['run'], CONDA_RUN)
                self.assertEqual(floor['shell'], install['shell'])
                self.assertEqual(floor['env']['PCAPKIT_PYTHON_VERSION'], install['env']['PCAPKIT_PYTHON_VERSION'])
                self.assertEqual(floor['env']['PCAPKIT_PYTHON_VERSION'], '${{ matrix.python-version }}')
                summary = next(step for step in steps if step.get('name') == 'KTLO summary')
                self.assertEqual(floor['env']['LEG'], summary['env']['LEG'])
                self.assertEqual(floor.get('continue-on-error'), install.get('continue-on-error'))
                context = {'steps': {'miniconda': {'outcome': 'success'}, 'index': {'outcome': 'success'},
                                     'floor': {'outputs': {'below': 'true'}}}}
                self.assertTrue(evaluate_condition(floor['if'], context))
                self.assertFalse(evaluate_condition(install['if'], context))
                context['steps']['floor']['outputs']['below'] = 'false'
                self.assertTrue(evaluate_condition(install['if'], context))
                failed = {'steps': {'miniconda': {'outcome': 'failure'}}}
                self.assertFalse(evaluate_condition(floor['if'], failed))


class TestThePyPILegsCheckFirst(unittest.TestCase):
    """``pypi`` and ``pypi-ktlo`` check the floor before installing ``build``, and skip the rest of a leg below it."""

    #: The steps a KTLO leg runs whatever came before, to report its outcome.
    BOOKKEEPING = ("Record this KTLO leg's outcome", 'KTLO summary')

    def setUp(self) -> None:
        self.jobs = {job_id: steps('create-release.yml', job_id) for job_id in ('pypi', 'pypi-ktlo')}

    def walk(self, job_steps: 'list[dict[str, Any]]', below: 'str', ktlo: 'bool') -> 'dict[str, bool]':
        """Which steps after setup-python would run, by name, as each earlier one succeeds or skips."""
        context: 'dict[str, Any]' = {'matrix': {'python-version': '3.10', 'ktlo': ktlo},
                                     'needs': {'version_check': {'outputs': {'PYTHON_LATEST': '3.14'}}},
                                     'steps': {'setup': {'outcome': 'success'}}, STATUS: {'cancelled': False}}
        ran = {}
        ids = [step.get('id') for step in job_steps]
        for step in job_steps[ids.index('setup') + 1:]:
            runs = evaluate_condition(step['if'], context)
            ran[step['name']] = runs
            if step.get('id'):
                context['steps'][step['id']] = {'outcome': 'success' if runs else 'skipped', 'outputs': {}}
            if step.get('id') == 'floor' and runs:
                context['steps']['floor']['outputs']['below'] = below
        return ran

    def test_the_step_runs_after_setup_python_and_before_the_install(self) -> None:
        for job_id, job_steps in self.jobs.items():
            with self.subTest(job=job_id):
                ids = [step.get('id') for step in job_steps]
                self.assertEqual(ids.count('floor'), 1)
                floor, install = job_steps[ids.index('floor')], job_steps[ids.index('install')]
                self.assertEqual(ids.index('floor') + 1, ids.index('install'))
                self.assertEqual(ids.index('setup') + 1, ids.index('floor'))
                self.assertIn('pip install -U build', install['run'])
                self.assertEqual(floor['name'], STEP)
                self.assertEqual(floor['run'], RUN)
                summary = next(step for step in job_steps if step.get('name') == 'KTLO summary')
                self.assertEqual(floor['env']['LEG'], summary['env']['LEG'])
                self.assertEqual(floor.get('continue-on-error'), install.get('continue-on-error'))

    def test_below_the_floor_the_leg_builds_and_publishes_nothing(self) -> None:
        for job_id, job_steps in self.jobs.items():
            for ktlo in (False, True):
                with self.subTest(job=job_id, ktlo=ktlo):
                    ran = self.walk(job_steps, 'true', ktlo)
                    for name in self.BOOKKEEPING:
                        self.assertIs(ran.pop(name), ktlo)
                    self.assertIn('Publish to PyPI', ran)
                    self.assertEqual([name for name, runs in ran.items() if runs and name != STEP], [])
                    self.assertIs(ran.get(STEP), True)

    def test_at_or_above_it_the_leg_runs_as_before(self) -> None:
        for job_id, job_steps in self.jobs.items():
            for below in ('false', ''):
                with self.subTest(job=job_id, below=below):
                    ran = self.walk(job_steps, below, False)
                    for name in ('Install and Setup', 'Build Package', 'Publish to PyPI',
                                 'Upload package to GitHub Release', 'Check PyPI lists this leg\'s files'):
                        self.assertTrue(ran[name], name)

    def test_a_leg_below_the_floor_records_skipped(self) -> None:
        # #3699: ``release_status`` reads ``success`` as built and published, which a skipped leg was not.
        cases = (('true', 'success success success skipped skipped skipped skipped skipped skipped', 'skipped'),
                 ('true', 'success success failure', 'failure'),
                 ('false', 'success success success success success', 'success'),
                 ('false', 'success success success failure skipped', 'failure'),
                 ('', 'success success failure', 'failure'),
                 ('', 'success success', 'success'))
        for job_id, job_steps in self.jobs.items():
            record = next(step for step in job_steps if step.get('id') == 'ktlo')
            with self.subTest(job=job_id):
                self.assertEqual(record['env'].get('BELOW'), '${{ steps.floor.outputs.below }}')
            for below, outcomes, expected in cases:
                with self.subTest(job=job_id, below=below, outcomes=outcomes), \
                        tempfile.TemporaryDirectory() as tmp:
                    output = pathlib.Path(tmp, 'output')
                    output.write_text('', encoding='utf-8')
                    env = {'LEG': '3.10', 'OUTCOMES': outcomes, 'GITHUB_OUTPUT': str(output), 'BELOW': below}
                    result = bash(record['run'], env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output.read_text(encoding='utf-8'), f'ktlo_310={expected}\n')

    def test_release_status_states_a_skipped_leg_as_skipped(self) -> None:
        command = script_command(release_status()['run'])
        assert command is not None
        env = {'PCAPKIT_EVENT_NAME': 'push', 'PCAPKIT_WORKFLOW_RUN_CONCLUSION': '',
               'PCAPKIT_UNIT_TESTS': 'success', 'PCAPKIT_VERSION_CHECK': 'success',
               'PCAPKIT_GITHUB_JOB': 'success', 'PCAPKIT_TAG_JOB': 'success',
               'PCAPKIT_PYPI_JOB': 'success', 'PCAPKIT_PYPI_KTLO_JOB': 'success',
               'PCAPKIT_CONDA_BUILD_JOB': 'success', 'PCAPKIT_CONDA_TEST_JOB': 'success',
               'PCAPKIT_CONDA_KTLO_JOB': 'success', 'PCAPKIT_CONDA_JOB': 'success', 'PCAPKIT_VERSION': '1.5.0',
               'PCAPKIT_TAG_EXISTS': 'false', 'PCAPKIT_CONDA_TAG_EXISTS': 'false', 'PCAPKIT_PYPI_COMPLETE': 'false',
               'PCAPKIT_CONDA_COMPLETE': 'false', 'PCAPKIT_DEV_RELEASE': 'false',
               'PCAPKIT_PYPI_KTLO_310': 'skipped', 'PCAPKIT_PYPI_KTLO_PYPY310': 'success',
               'PCAPKIT_PYPI_KTLO_PYPY311': 'success'}
        result = subprocess.run(command, env=dict(os.environ, **env), capture_output=True, text=True,
                                check=False, timeout=scale_timeout(60), cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        notice = next(line for line in result.stdout.splitlines()
                      if line.startswith('::notice title=KTLO legs (non-blocking)::'))
        self.assertIn('pypi 3.10=skipped pypy3.10=success pypy3.11=success.', notice)
        self.assertIn("a skipped one was below the tree's requires-python floor and built nothing (#3699)", notice)
        self.assertIn('a failure one failed but blocks nothing', notice)
        self.assertNotIn('built and published but', notice)
        self.assertNotRegex(result.stdout, r'(?m)^::(warning|error)')


class TestEveryInstallingJobChecksFirst(unittest.TestCase):
    """Each matrix-Python install waits on the floor step, which runs just ahead of it."""

    def setUp(self) -> None:
        self.jobs = installing_jobs()

    def test_the_jobs_are_the_ones_named(self) -> None:
        self.assertEqual(frozenset(self.jobs), EXPECTED)

    def test_each_runs_the_step_before_its_install(self) -> None:
        for key, steps in self.jobs.items():
            with self.subTest(job=key):
                ids = [step.get('id') for step in steps]
                self.assertEqual(ids.count('floor'), 1)
                floor, install = steps[ids.index('floor')], steps[ids.index('install')]
                self.assertLess(ids.index('floor'), ids.index('install'))
                self.assertEqual(floor['name'], STEP)
                self.assertEqual(floor['run'], RUN)
                self.assertNotIn(RUN, ' '.join(str(step.get('run', '')) for step in steps if step is not floor))
                self.assertIn('util/pip_install.py', install['run'])
                self.assertEqual(floor['env']['LEG'], install['env']['LEG'])
                self.assertEqual(floor.get('continue-on-error'), install.get('continue-on-error'))
                self.assertEqual(floor.get('shell', 'bash'), 'bash')
                self.assertEqual(floor['env'].get('JOB_SUMMARY_COPY'), SUMMARY_COPY)
                # On the install's interpreter, which no step between them changes.
                between = steps[ids.index('floor') + 1:ids.index('install')]
                self.assertFalse([step for step in between if 'uses' in step])

    def test_each_install_runs_only_where_the_leg_is_not_below(self) -> None:
        for key, steps in self.jobs.items():
            ids = [step.get('id') for step in steps]
            floor, install = steps[ids.index('floor')], steps[ids.index('install')]
            for python in ('success', 'failure'):
                for below in ('true', 'false', ''):
                    context = {'steps': {'python': {'outcome': python},
                                         'floor': {'outputs': {'below': below} if below else {}}}}
                    with self.subTest(job=key, python=python, below=below):
                        self.assertIs(evaluate_condition(floor['if'], context), python == 'success')
                        self.assertIs(evaluate_condition(install['if'], context),
                                      python == 'success' and below != 'true')

    def test_every_later_step_that_needs_the_package_waits_on_the_install(self) -> None:
        for key, steps in self.jobs.items():
            ids = [step.get('id') for step in steps]
            later = steps[ids.index('install') + 1:]
            for step in later:
                if step.get('id') in ('tests', 'verify', 'parallelism'):
                    with self.subTest(job=key, step=step.get('id')):
                        self.assertIn("steps.install.outcome == 'success'", str(step.get('if', '')))


if __name__ == '__main__':
    unittest.main()
