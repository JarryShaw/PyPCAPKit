# -*- coding: utf-8 -*-
"""#3921: Unit Tests imports the installed wheel and sdist from outside the tree.

* :class:`TestTheScript`: :file:`util/installed_package.py`, run from beside a source
  tree, passes a venv holding a copy of it, and fails, naming what is missing, one
  without ``py.typed``, without a module the package's ``__init__`` imports, without
  one no ``__init__`` imports, or without a subpackage's ``__init__.py``, and one
  whose module imports from a file outside it. It fails a venv holding no package,
  which a probe reading the working directory or the tree would pass, and an install
  of the source tree itself, as an editable one is, and passes a good install with
  ``PYTHONPATH`` naming the tree, which ``-I`` keeps out. Given several interpreters,
  it fails when any one does, whichever comes first. ``_extern``, which only the
  conda recipe's build creates, is left out of the walk.
* :class:`TestTheSourceTreeProbe`: a module that fails in the install passes only
  where it fails with the same error in the source tree, on the same interpreter,
  and its file is in the install.
* :class:`TestTheProbe`: :func:`probe` refuses a stand-in interpreter that outlives
  its timeout, ends on a line that is not JSON, prints JSON that is not an object, or
  exits non-zero after a report, and :func:`problems` reports a package that imported
  as a namespace package as one that did not import.
* :class:`TestTheJob`: ``installed-package`` runs once, on ``latest``, where a dist
  can change, builds as Create Release's ``pypi`` job builds, installs the sdist and
  the wheel into a venv each, runs the script on both, and ``required-checks`` needs
  it. Its light-path skips are :mod:`tests.project.test_light_pull_requests_2243`'s
  and :mod:`tests.project.test_unit_tests_queue`'s.

"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shlex
import shutil
import subprocess  # nosec: B404
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from tests._support import scale_timeout
from tests.project.test_python_versions_1660 import SCRIPT_STEP, live_outputs, resolve, setups
from tests.project.test_unit_tests_push_reports_2030 import write_launcher

if TYPE_CHECKING:
    from types import ModuleType
    from typing import Any

#: Test tier (#1958): drives a ``util/`` script on scratch venvs and reads the workflows, a question about the tree.
__tier__ = 'LATEST'

SCRIPT = _workflows.ROOT / 'util' / 'installed_package.py'
WORKFLOW = 'unit-tests.yml'
JOB = 'installed-package'
#: The steps after setup-python, in order.
STEPS = ('Build the sdist and the wheel', 'Install each into a venv of its own',
         'Import each install from outside the checkout')
#: The source tree each test copies into a venv: the package's ``__init__`` imports
#: ``formats`` and ``formats.xml``, and no ``__init__`` imports ``orphan``.
TREE = {
    '__init__.py': 'from pcapkit.formats import XML\n',
    'py.typed': '',
    'formats/__init__.py': 'from pcapkit.formats.xml import XML\n',
    'formats/xml.py': 'XML = None\n',
    'orphan.py': '',
}
#: A third-party module no venv here holds, as an uninstalled extra is.
EXTRA = 'pcapkit_3921_missing_extra'
#: What importing it raises, as :data:`~util.installed_package.PROBE` spells it.
MISSING = f"ModuleNotFoundError: No module named '{EXTRA}'"


def load_script() -> 'ModuleType':
    """:file:`util/installed_package.py`, which is a script and not a package."""
    spec = importlib.util.spec_from_file_location('installed_package', SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installed_package = load_script()


def job() -> 'dict[str, Any]':
    if not _workflows.WORKFLOWS.is_dir():
        raise unittest.SkipTest('.github/ is not shipped in the source distribution')
    return _workflows.job(WORKFLOW, JOB)


class _Trees(unittest.TestCase):
    """A source tree of :data:`TREE` under a scratch directory, and venvs holding copies of it."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3921-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name).resolve()
        self.source = self.root / 'src' / 'pcapkit'
        for name, text in TREE.items():
            self.write(name, text)

    def write(self, name: 'str', text: 'str', package: 'pathlib.Path | None' = None) -> 'None':
        """``text`` as file ``name`` of ``package``, the source tree by default."""
        path = (package or self.source) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def venv(self, name: 'str', *, install: 'bool' = True) -> 'tuple[str, pathlib.Path]':
        """A venv's interpreter, and its copy of the source tree, there only where ``install``."""
        home = self.root / name
        subprocess.run([sys.executable, '-m', 'venv', '--without-pip', str(home)],  # nosec: B603
                       capture_output=True, check=True, timeout=scale_timeout(120))
        python = str(home / 'Scripts' / 'python.exe' if os.name == 'nt' else home / 'bin' / 'python')
        site = subprocess.run([python, '-I', '-c', 'import sysconfig; print(sysconfig.get_path("purelib"))'],  # nosec
                              capture_output=True, text=True, check=True, timeout=scale_timeout(60)).stdout.strip()
        package = pathlib.Path(site).resolve() / 'pcapkit'
        if install:
            shutil.copytree(self.source, package)
        return python, package

    def run_script(self, *pythons: 'str', source: 'pathlib.Path | None' = None,
                   **env: 'str') -> 'tuple[int, str]':
        """The script's exit status and output, run from the source tree's parent with ``env`` added."""
        command = [sys.executable, str(SCRIPT), '--source', str(source or self.source), *pythons]
        done = subprocess.run(command, cwd=self.source.parent, env={**os.environ, **env},  # nosec: B603
                              capture_output=True, text=True, check=False, timeout=scale_timeout(300))
        return done.returncode, done.stdout + done.stderr

    def assertFails(self, python: 'str', title: 'str', message: 'str') -> 'None':
        status, output = self.run_script(python)
        self.assertEqual(status, 1, output)
        self.assertIn(f'::error title={title}::{python}: {message}', output)


class TestTheScript(_Trees):
    """The script, run from beside the source tree, on venvs holding copies of it."""

    def test_the_modules_are_every_python_file_of_the_tree(self) -> 'None':
        self.assertEqual(installed_package.modules(self.source), {
            'pcapkit': pathlib.Path('__init__.py'),
            'pcapkit.formats': pathlib.Path('formats', '__init__.py'),
            'pcapkit.formats.xml': pathlib.Path('formats', 'xml.py'),
            'pcapkit.orphan': pathlib.Path('orphan.py'),
        })

    def test_the_conda_only_extern_package_is_left_out(self) -> 'None':
        """``pcapkit._extern`` exists only in the tree the conda recipe builds from, so no install holds it."""
        self.write('_extern/__init__.py', '')
        self.write('_extern/vendored/__init__.py', '')
        self.assertEqual(set(installed_package.modules(self.source)),
                         {'pcapkit', 'pcapkit.formats', 'pcapkit.formats.xml', 'pcapkit.orphan'})
        python, package = self.venv('conda')
        shutil.rmtree(package / '_extern')
        status, output = self.run_script(python)
        self.assertEqual(status, 0, output)
        self.assertEqual(output, f'{python}: pcapkit from {package}, its 4 modules and py.typed\n')

    def test_a_complete_install_passes(self) -> 'None':
        python, package = self.venv('complete')
        status, output = self.run_script(python)
        self.assertEqual(status, 0, output)
        self.assertEqual(output, f'{python}: pcapkit from {package}, its 4 modules and py.typed\n')

    def test_an_install_without_py_typed_fails(self) -> 'None':
        python, package = self.venv('untyped')
        (package / 'py.typed').unlink()
        self.assertFails(python, 'The installed package has no py.typed',
                         f"importlib.resources.files('pcapkit') finds no py.typed in {package}")

    def test_an_install_without_a_module_the_package_imports_fails(self) -> 'None':
        python, package = self.venv('no-xml')
        (package / 'formats' / 'xml.py').unlink()
        self.assertFails(python, 'pcapkit did not import',
                         "ModuleNotFoundError: No module named 'pcapkit.formats.xml'")

    def test_an_install_without_a_module_no_init_imports_fails(self) -> 'None':
        python, package = self.venv('no-orphan')
        (package / 'orphan.py').unlink()
        self.assertFails(python, 'An installed module did not import',
                         "pcapkit.orphan: ModuleNotFoundError: No module named 'pcapkit.orphan'")

    def test_an_install_without_a_subpackages_init_fails(self) -> 'None':
        """With the package importing nothing, ``formats/`` imports as a namespace package, which has no file."""
        python, package = self.venv('namespace')
        (package / '__init__.py').write_text('', encoding='utf-8')
        (package / 'formats' / '__init__.py').unlink()
        self.assertFails(python, 'An installed module imported from elsewhere',
                         f'pcapkit.formats imported from None, not {package / "formats" / "__init__.py"}')

    def test_an_install_whose_module_imports_from_elsewhere_fails(self) -> 'None':
        """The package's ``__path__`` reaches past its directory, to an ``orphan`` it does not hold."""
        python, package = self.venv('elsewhere')
        other = self.root / 'other'
        other.mkdir()
        (package / 'orphan.py').rename(other / 'orphan.py')
        (package / '__init__.py').write_text(f'__path__.append({str(other)!r})\n' + TREE['__init__.py'],
                                             encoding='utf-8')
        self.assertFails(python, 'An installed module imported from elsewhere',
                         f'pcapkit.orphan imported from {other / "orphan.py"}, not {package / "orphan.py"}')

    def test_pythonpath_naming_the_tree_is_ignored(self) -> 'None':
        """``-I`` keeps ``PYTHONPATH`` out of the probe, which would otherwise import the tree."""
        python, package = self.venv('complete')
        status, output = self.run_script(python, PYTHONPATH=str(self.source.parent))
        self.assertEqual(status, 0, output)
        self.assertEqual(output, f'{python}: pcapkit from {package}, its 4 modules and py.typed\n')

    def test_a_venv_without_the_package_fails_beside_the_tree(self) -> 'None':
        python, _ = self.venv('empty', install=False)
        self.assertFails(python, 'pcapkit did not import', "ModuleNotFoundError: No module named 'pcapkit'")

    def test_an_install_of_the_source_tree_fails(self) -> 'None':
        python, package = self.venv('editable', install=False)
        (package.parent / 'tree.pth').write_text(f'{self.source.parent}\n', encoding='utf-8')
        self.assertFails(python, 'pcapkit imported from the source tree',
                         f'{self.source} is the source tree, not an install')

    def test_each_interpreter_is_reported(self) -> 'None':
        good, package = self.venv('good')
        bad, _ = self.venv('bad', install=False)
        status, output = self.run_script(good, bad)
        self.assertEqual(status, 1, output)
        self.assertIn(f'{good}: pcapkit from {package}, its 4 modules and py.typed\n', output)
        self.assertIn(f'::error title=pcapkit did not import::{bad}: ', output)

    def test_a_failure_before_a_pass_still_fails(self) -> 'None':
        """The last interpreter does not decide: the job's order, wheel then sdist, would pass a broken wheel."""
        bad, _ = self.venv('bad', install=False)
        good, package = self.venv('good')
        status, output = self.run_script(bad, good)
        self.assertEqual(status, 1, output)
        self.assertIn(f'::error title=pcapkit did not import::{bad}: ', output)
        self.assertIn(f'{good}: pcapkit from {package}, its 4 modules and py.typed\n', output)

    def test_an_interpreter_that_does_not_run_fails(self) -> 'None':
        missing = str(self.root / 'missing' / 'python')
        status, output = self.run_script(missing)
        self.assertEqual(status, 1, output)
        self.assertIn(f'::error title=The probe did not run::{missing}: the probe did not run: ', output)

    def test_a_source_without_the_package_fails(self) -> 'None':
        python, _ = self.venv('complete')
        status, output = self.run_script(python, source=self.root)
        self.assertEqual(status, 1, output)
        self.assertIn(f'::error title=No pcapkit source tree::{self.root} holds no __init__.py', output)


class TestTheSourceTreeProbe(_Trees):
    """A module that fails in the install, held against the same interpreter's import of the source tree."""

    def test_a_module_failing_as_in_the_source_tree_passes(self) -> 'None':
        """An engine module importing an extra the venv lacks fails in the tree too, so it is reported."""
        self.write('engine.py', f'import {EXTRA}\n')
        python, package = self.venv('extra')
        status, output = self.run_script(python)
        self.assertEqual(status, 0, output)
        self.assertEqual(output, f'{python}: pcapkit from {package}, its 5 modules and py.typed; 1 of the modules '
                                 'fail to import as in the source tree\n'
                                 f'::group::{python}: the modules that fail as in the source tree\n'
                                 f'pcapkit.engine: {MISSING}\n::endgroup::\n')

    def test_a_module_failing_in_the_install_alone_fails(self) -> 'None':
        self.write('engine.py', '')
        python, package = self.venv('install-only')
        self.write('engine.py', f'import {EXTRA}\n', package)
        self.assertFails(python, 'An installed module did not import', f'pcapkit.engine: {MISSING}')

    def test_a_module_failing_otherwise_in_the_source_tree_fails(self) -> 'None':
        self.write('engine.py', 'raise RuntimeError("the tree\'s own")\n')
        python, package = self.venv('otherwise')
        self.write('engine.py', f'import {EXTRA}\n', package)
        self.assertFails(python, 'An installed module did not import', f'pcapkit.engine: {MISSING}')

    def test_a_failing_module_the_install_lacks_fails(self) -> 'None':
        """Its failing package fails both imports alike, so only its file, missing, tells the two apart."""
        self.write('engines/__init__.py', f'import {EXTRA}\n')
        self.write('engines/scapy.py', '')
        python, package = self.venv('lacking')
        (package / 'engines' / 'scapy.py').unlink()
        status, output = self.run_script(python)
        self.assertEqual(status, 1, output)
        self.assertIn(f'::error title=An installed module did not import::{python}: pcapkit.engines.scapy: '
                      f'{MISSING}\n', output)
        self.assertNotIn('pcapkit.engines:', output)

    def test_the_source_tree_is_probed_first_on_the_path(self) -> 'None':
        """The second probe imports the tree, not the install the same interpreter holds."""
        python, _ = self.venv('complete')
        report = installed_package.probe(python, list(installed_package.modules(self.source)),
                                         path=self.source.parent)
        self.assertEqual({name: entry['file'] for name, entry in report['modules'].items()},
                         {name: str(self.source / relative)
                          for name, relative in installed_package.modules(self.source).items()})

    def test_a_source_tree_probe_importing_elsewhere_excuses_nothing(self) -> 'None':
        """Where the second probe's package did not come from the tree, its errors are no reference."""
        self.write('engine.py', f'import {EXTRA}\n')
        python, package = self.venv('reference')
        report = installed_package.probe(python, list(installed_package.modules(self.source)))
        self.assertEqual(installed_package.problems(self.source, report, report),
                         (package, [('An installed module did not import', f'pcapkit.engine: {MISSING}')], []))


@unittest.skipIf(os.name == 'nt', 'needs a POSIX shell')
class TestTheProbe(unittest.TestCase):
    """:func:`probe` on stand-in interpreters that run no probe, and :func:`problems` on a report no venv gives."""

    #: A report :func:`probe` would take, as the stand-ins print it.
    REPORT = "print('{\"modules\": {}, \"typed\": true}')\n"

    def setUp(self) -> 'None':
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3921-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)

    def assertRefused(self, source: 'str', reason: 'str', **options: 'Any') -> 'None':
        """:func:`probe` raises :exc:`ProbeError`, naming ``reason``, on an interpreter running ``source``."""
        write_launcher(self.root, 'python', source)
        with self.assertRaises(installed_package.ProbeError) as caught:
            installed_package.probe(str(self.root / 'python'), ['pcapkit'], **options)
        self.assertIn(reason, str(caught.exception))

    def test_an_interpreter_outliving_its_timeout_is_refused(self) -> 'None':
        self.assertRefused('import time\ntime.sleep(60)\n', 'timed out after 0.2 seconds', timeout=0.2)

    def test_a_last_line_that_is_not_json_is_refused(self) -> 'None':
        self.assertRefused(self.REPORT + "print('not JSON')\n", 'the probe exited 0 with no report: ')

    def test_json_that_is_not_an_object_is_refused(self) -> 'None':
        self.assertRefused("print('[]')\n", 'the probe exited 0 with no report: []')

    def test_a_report_from_a_run_that_failed_is_refused(self) -> 'None':
        self.assertRefused(self.REPORT + 'raise SystemExit(1)\n', 'the probe exited 1 with no report: ')

    def test_a_namespace_package_did_not_import(self) -> 'None':
        title, message = 'pcapkit did not import', 'it imported as a namespace package, with no __init__.py'
        self.assertEqual(installed_package.problems(self.root, {'modules': {'pcapkit': {'file': None}}}),
                         (None, [(title, message)], []))

    def test_a_source_tree_probe_that_does_not_run_warns_and_fails(self) -> 'None':
        """The install's failure stands, named, when the probe of the tree cannot run to hold it against."""
        source = self.root / 'src' / 'pcapkit'
        source.mkdir(parents=True)
        (source / '__init__.py').write_text('', encoding='utf-8')
        (source / 'engine.py').write_text('', encoding='utf-8')
        install = self.root / 'site' / 'pcapkit'
        report = {'modules': {'pcapkit': {'file': str(install / '__init__.py')}, 'pcapkit.engine': {'error': MISSING}},
                  'typed': True}
        # argv: -I -c PROBE marker path package names...; a path names the probe of the tree.
        write_launcher(self.root, 'python', f'import sys\nif sys.argv[5]:\n    raise SystemExit(3)\n'
                                            f'print({json.dumps(json.dumps(report))})\n')
        python = str(self.root / 'python')
        done = subprocess.run([sys.executable, str(SCRIPT), '--source', str(source), python],  # nosec: B603
                              capture_output=True, text=True, check=False, timeout=scale_timeout(120))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertEqual(done.stdout.splitlines(), [
            f'::warning title=The probe of the source tree did not run::{python}: the probe exited 3 with no report: '
            'no output',
            f'::error title=An installed module did not import::{python}: pcapkit.engine: {MISSING}',
        ])


class TestTheJob(unittest.TestCase):
    """Where ``installed-package`` runs, what it runs, and what it gates."""

    def setUp(self) -> 'None':
        self.job = job()
        self.steps = {entry.get('name'): entry for entry in self.job['steps']}

    def test_it_runs_where_a_dist_can_change_and_gates(self) -> 'None':
        """Not under ``gate-only``, nor on a docs-only or test-only diff, as ``engine-tests`` skips them."""
        self.assertEqual(self.job['if'], _workflows.job(WORKFLOW, 'engine-tests')['if'])
        self.assertEqual(self.job['needs'], ['changes', 'python-versions'])
        self.assertIn(JOB, _workflows.job(WORKFLOW, 'required-checks')['needs'])

    def test_it_runs_once_on_latest(self) -> 'None':
        self.assertNotIn('strategy', self.job)
        (step,) = setups(self.job)
        self.assertEqual(resolve(WORKFLOW, JOB, step['with']['python-version']), live_outputs()['latest'])
        entries = self.job['steps']
        self.assertEqual(entries[entries.index(step) - 1]['run'].strip(), SCRIPT_STEP)
        self.assertEqual(tuple(entry.get('name') for entry in entries[entries.index(step) + 1:]), STEPS)

    def test_it_builds_as_create_release_does(self) -> 'None':
        """``python -m build`` with no ``--sdist`` or ``--wheel`` builds the wheel from the sdist."""
        release = _workflows.job('create-release.yml', 'pypi')
        (build,) = [entry['run'] for entry in release['steps'] if entry.get('name') == 'Build Package']
        self.assertEqual(shlex.split(build.splitlines()[0]), ['python', '-m', 'build'])
        lines = self.steps[STEPS[0]]['run'].splitlines()
        self.assertEqual([shlex.split(line) for line in lines], [
            ['python', '-m', 'pip', 'install', 'build'],
            ['python', '-m', 'build', '--outdir', '$RUNNER_TEMP/dist'],
        ])

    def test_it_installs_each_into_its_own_venv_and_imports_both(self) -> 'None':
        lines = self.steps[STEPS[1]]['run'].splitlines()
        self.assertEqual([shlex.split(line) for line in lines], [
            ['python', '-m', 'venv', '$RUNNER_TEMP/wheel'],
            ['$RUNNER_TEMP/wheel/bin/python', '-m', 'pip', 'install', '$RUNNER_TEMP/dist/*.whl'],
            ['python', '-m', 'venv', '$RUNNER_TEMP/sdist'],
            ['$RUNNER_TEMP/sdist/bin/python', '-m', 'pip', 'install', '$RUNNER_TEMP/dist/*.tar.gz'],
        ])
        self.assertEqual(shlex.split(self.steps[STEPS[2]]['run']), [
            'python', 'util/installed_package.py', '$RUNNER_TEMP/wheel/bin/python', '$RUNNER_TEMP/sdist/bin/python'])


if __name__ == '__main__':
    unittest.main()
