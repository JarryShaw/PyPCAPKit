# -*- coding: utf-8 -*-
"""#1967: :file:`util/pip_install.py`, the install step of most test jobs, run as the steps run it.

* :class:`TestPipInstall` runs the script against a stand-in ``pip``: a clean
  install, a failed one with and without an ``ERROR:`` line, a failed upgrade,
  and the arguments and levels it refuses.
* :class:`TestTheStepsRunTheScript` pins each covered step to the script, with
  its guards and environment, and every other ``pip install`` in
  ``unit-tests.yml`` to a listed step that keeps its shell.
* :class:`TestTheOtherWorkflowsRunTheScript` does the same for the install of
  ``experimental.yml``'s ``experimental`` and ``windows`` (#2060) and
  ``python-compatibility.yml``'s ``compatibility``.

"""

from __future__ import annotations

import json
import os
import pathlib
import re
import signal
import subprocess  # nosec: B404
import sys
import tempfile
import textwrap
import unittest

from tests._dependency_gates import EDITABLE_INSTALL
from tests._support import scale_timeout
from tests._workflows import WORKFLOWS, job, load, steps
from tests.project.test_python_versions_1660 import legs, matrix

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'util' / 'pip_install.py'
WORKFLOW = WORKFLOWS / 'unit-tests.yml'
LOG = 'pip-install.log'
SPEC = '.[test,DPKT]'

#: A leg's name holding a comma, which the title must escape, and a ``%``, which it must not.
LEG = 'Python 3.7 (KTLO, non-blocking) 100%'
TITLE = 'pcapkit did not install on Python 3.7 (KTLO%2C non-blocking) 100%'
SKIPPED = '. The rest of this leg is skipped.'
NO_REASON = "pip failed without an ERROR line; see this step's log"

#: The KTLO-capable sites' ``LEG``, and their jobs' ``ANNOTATION_LEVEL``.
MATRIX_LEG = "Python ${{ matrix.python-version }}${{ matrix.ktlo && ' (KTLO, non-blocking)' || '' }}"
MATRIX_LEVEL = "${{ matrix.ktlo && 'warning' || 'error' }}"
#: Each covered step, as ``(job, step name)``, and the extras it installs.
MATRIX_SITES = {
    ('test', 'Install package and test dependencies'): 'test,DPKT,crypto,asn1',
    ('integration', 'Install package, test and generator dependencies'): 'test,Scapy,DPKT,cli',
    ('pypcap-parity', 'Install package, test and generator dependencies'):
        'test,Scapy,DPKT,cli,PyShark,PyPCAP,PyPCAPFile',
}
#: The guard of an install on a matrix Python, which also waits on #3699's floor check
#: (tests/project/test_python_floor_3699.py); a ``latest``-only install waits on setup-python alone.
MATRIX_IF = "${{ steps.python.outcome == 'success' && steps.floor.outputs.below != 'true' }}"
#: The matrix sites' caps: ``test``'s is less on a KTLO leg alone (#3480).
MATRIX_CAPS = {'test': '${{ matrix.ktlo && 3 || 45 }}'}
#: The jobs on ``latest`` alone, which have no KTLO leg; each step sets ``error``.
LATEST_SITES = {
    ('unittest-ordering', 'Install package and test dependencies'): 'test,DPKT,crypto,asn1',
    ('project-tests', 'Install package and test dependencies'): 'test,Scapy,DPKT,crypto,cli,asn1,vendor,docs,PyShark',
    ('gate', 'Install package, test and generator dependencies'): 'test,Scapy,DPKT,crypto,cli,asn1,vendor,docs,PyShark',
}
#: The ``pip install`` steps that keep their shell: the ``latest`` leg's addition, which
#: upgrades nothing and annotates nothing, coverage, which is not the package,
#: ``engine-tests``' cells, whose installs run in a venv and may fail by design, and
#: ``installed-package``'s, which install the built distributions, not the tree (#3921).
LEFT_INLINE = frozenset({
    ('test', "Install the whole suite's dependencies on latest"),
    ('integration', "Install the whole suite's dependencies on latest"),
    ('test', 'Install coverage'),
    ('coverage', 'Install coverage'),
    ('engine-tests', 'Write the per-cell script'),
    ('installed-package', 'Build the sdist and the wheel'),
    ('installed-package', 'Install each into a venv of its own'),
})
#: The KTLO jobs, which run their twin's steps by alias (#1738), and #2751's
#: ``test-latest-tier``, which runs ``test``'s.
TWINS = {'test-ktlo': 'test', 'test-latest-tier': 'test', 'integration-ktlo': 'integration',
         'pypcap-parity-ktlo': 'pypcap-parity'}
#: Text only the inline install holds.
INLINE = ('pip-install.log', 'did not install on', "s/^ERROR: //p")
#: The covered steps outside ``unit-tests.yml``, as ``(workflow, job)``, each step whole,
#: and its job's ``ANNOTATION_LEVEL``. The experimental legs are never blocking, so
#: always ``warning``; Compat's KTLO legs take ``warning`` as ``test``'s do. Compat
#: installs no extra, its step keeps the default shell, and its cap is less on a KTLO
#: leg alone (#3480).
ELSEWHERE = {
    ('experimental.yml', 'experimental'): ({
        'name': 'Install package and test dependencies',
        'id': 'install',
        'if': MATRIX_IF,
        'continue-on-error': True,
        'timeout-minutes': 10,
        'shell': 'bash',
        'env': {'LEG': 'Python ${{ matrix.python-version }} (experimental, non-blocking)'},
        'run': "python util/pip_install.py -e '.[test,DPKT,crypto,asn1]'",
    }, 'warning'),
    # #2060: the Windows leg's, the same install on `latest`.
    ('experimental.yml', 'windows'): ({
        'name': 'Install package and test dependencies',
        'id': 'install',
        'if': "${{ steps.python.outcome == 'success' }}",
        'continue-on-error': True,
        'timeout-minutes': 10,
        'shell': 'bash',
        'env': {'LEG': 'Python ${{ needs.python-versions.outputs.latest }} on Windows (experimental, non-blocking)'},
        'run': "python util/pip_install.py -e '.[test,DPKT,crypto,asn1]'",
    }, 'warning'),
    # #3995: the macOS leg's, the Windows leg's install.
    ('experimental.yml', 'macos'): ({
        'name': 'Install package and test dependencies',
        'id': 'install',
        'if': "${{ steps.python.outcome == 'success' }}",
        'continue-on-error': True,
        'timeout-minutes': 10,
        'shell': 'bash',
        'env': {'LEG': 'Python ${{ needs.python-versions.outputs.latest }} on macOS (experimental, non-blocking)'},
        'run': "python util/pip_install.py -e '.[test,DPKT,crypto,asn1]'",
    }, 'warning'),
    ('python-compatibility.yml', 'compatibility'): ({
        'name': 'Install package',
        'id': 'install',
        'if': MATRIX_IF,
        'continue-on-error': '${{ matrix.ktlo == true }}',
        'timeout-minutes': '${{ matrix.ktlo && 2 || 10 }}',
        'env': {'LEG': MATRIX_LEG},
        'run': 'python util/pip_install.py -e .',
    }, MATRIX_LEVEL),
}
#: The other ``pip install`` steps of those workflows, which install ``requests`` for
#: util/superseded.py on an interpreter of their own, never the package.
ELSEWHERE_INLINE = frozenset({
    ('experimental.yml', 'current', 'Install requests'),
    ('experimental.yml', 'experimental', "Install the watcher's requests"),
})
#: The steps that name the script only to compile it: each compat leg's compile of
#: every :file:`util/` script (#4309).
ELSEWHERE_COMPILED = frozenset({
    ('python-compatibility.yml', 'compatibility', 'Compile the util scripts'),
})

#: A stand-in ``pip``: it appends its arguments to ``calls``, then does what
#: ``PIP_<STEP>`` says, ``STEP`` ``UPGRADE`` or ``INSTALL``: ``OUTPUT`` lines, each
#: ``out:`` or ``err:``, flushed in turn, then exit ``STATUS``, or a signal as ``-N``.
PIP = textwrap.dedent('''\
    import json, os, signal, sys
    with open('calls', 'a', encoding='utf-8') as calls:
        calls.write(json.dumps(sys.argv[1:]) + '\\n')
    step = 'UPGRADE' if sys.argv[1:3] == ['install', '-U'] else 'INSTALL'
    for line in json.loads(os.environ.get('PIP_' + step + '_OUTPUT', '[]')):
        stream = sys.stderr if line.startswith('err:') else sys.stdout
        stream.write(line[4:] + '\\n')
        stream.flush()
    status = int(os.environ.get('PIP_' + step + '_STATUS', '0'))
    if status < 0:
        os.kill(os.getpid(), -status)
    sys.exit(status)
''')

CLEAN = ['out:Obtaining file:///checkout', 'err:a deprecation warning', 'out:Successfully installed pypcapkit-1.5.0']
FAILED = ['out:Collecting pytest>=8', 'err:ERROR: Ignored the following versions: 8.0.0 Requires-Python >=3.8',
          'out:INFO: pip is looking at multiple versions', 'err:ERROR: No matching distribution found for pytest>=8']
#: The tail of a failed wheel build, as pip printed it on ``Python pypy3.10 (KTLO)``:
#: its one ``ERROR:`` line is indented (#2041).
WHEEL_FAILED = ['out:  note: This error originates from a subprocess, and is likely not a problem with pip.',
                'out:  ERROR: Failed building wheel for cryptography', 'out:Successfully built pypcapkit',
                'out:Failed to build cryptography', 'out:',
                'err:[notice] A new release of pip is available: 26.2.1 -> 26.2.2',
                'err:[notice] To update, run: pip install --upgrade pip',
                'err:error: failed-wheel-build-for-install', 'err:',
                'err:× Failed to build installable wheels for some pyproject.toml based projects',
                'err:╰─> cryptography']


def text(lines: 'list[str]') -> 'str':
    """What the stand-in writes for ``lines``, its two streams merged."""
    return ''.join(line[4:] + '\n' for line in lines)


class _Scratch(unittest.TestCase):
    """A scratch checkout root, a stand-in ``pip`` on ``PYTHONPATH`` and a ``RUNNER_TEMP``."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-1967-pip-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        (self.tmp / 'stub' / 'pip').mkdir(parents=True)
        (self.tmp / 'stub' / 'pip' / '__init__.py').write_text('', encoding='utf-8')
        (self.tmp / 'stub' / 'pip' / '__main__.py').write_text(PIP, encoding='utf-8')
        self.runner_temp = self.tmp / 'runner-temp'
        self.runner_temp.mkdir()
        self.log = self.runner_temp / LOG

    def env(self, level: 'str' = 'warning', **pip: 'object') -> 'dict[str, str]':
        env = {key: value for key, value in os.environ.items()
               if key not in ('ANNOTATION_LEVEL', 'LEG', 'RUNNER_TEMP', 'PYTHONPATH', 'PYTHONSAFEPATH')
               and not key.startswith('PIP_')}
        env.update(ANNOTATION_LEVEL=level, LEG=LEG, RUNNER_TEMP=str(self.runner_temp),
                   PYTHONPATH=str(self.tmp / 'stub'), PYTHONIOENCODING='utf-8')
        for key, value in pip.items():
            env[f'PIP_{key.upper()}'] = json.dumps(value) if isinstance(value, list) else str(value)
        return env

    def calls(self) -> 'list[list[str]]':
        path = self.tmp / 'calls'
        if not path.exists():
            return []
        calls = [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]
        path.unlink()
        return calls

    def script(self, *args: 'str', env: 'dict[str, str]') -> 'subprocess.CompletedProcess[str]':
        """``python util/pip_install.py ARGS`` from the scratch root, as the step runs it."""
        return subprocess.run([sys.executable, '-B', str(SCRIPT), *args], cwd=self.tmp, env=env,  # nosec: B603
                              capture_output=True, text=True, check=False, timeout=scale_timeout(120))


class TestPipInstall(_Scratch):
    """The upgrade, then the install on standard output and in the log, then one verdict."""

    def test_a_clean_install_writes_no_annotation(self) -> None:
        result = self.script('-e', SPEC, env=self.env(install_output=CLEAN, upgrade_output=['out:upgraded']))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((result.stdout, result.stderr), ('upgraded\n' + text(CLEAN), ''))
        self.assertEqual(self.log.read_text(encoding='utf-8'), text(CLEAN))
        self.assertEqual(self.calls(), [['install', '-U', 'pip', 'setuptools', 'wheel'], ['install', '-e', SPEC]])

    def test_a_failed_install_names_pips_last_error_at_the_level(self) -> None:
        for level in ('error', 'warning'):
            with self.subTest(level=level):
                result = self.script('-e', SPEC, env=self.env(level, install_output=FAILED, install_status=1))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, text(FAILED) + f'::{level} title={TITLE}::No matching '
                                 f'distribution found for pytest>=8{SKIPPED}\n')
                self.assertEqual(result.stderr, '')
                self.assertEqual(self.log.read_text(encoding='utf-8'), text(FAILED))

    def test_a_failure_without_a_reason_is_still_named(self) -> None:
        """No ``ERROR:`` line, or an empty last one, falls back; a ``%`` in the reason is escaped."""
        for output, reason in ((['out:Killed'], NO_REASON), (['err:ERROR: first', 'err:ERROR: '], NO_REASON),
                               (['err:ERROR: 100% of the index timed out'], '100%25 of the index timed out')):
            with self.subTest(output=output):
                result = self.script('-e', SPEC, env=self.env(install_output=output, install_status=1))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(result.stdout.endswith(f'::warning title={TITLE}::{reason}{SKIPPED}\n'),
                                result.stdout)

    def test_an_indented_error_line_is_the_reason(self) -> None:
        """Pip indents a failed wheel build's ``ERROR:`` line; the reason drops the indent and the prefix (#2041)."""
        result = self.script('-e', SPEC, env=self.env(install_output=WHEEL_FAILED, install_status=1))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, text(WHEEL_FAILED) + f'::warning title={TITLE}::Failed building wheel '
                         f'for cryptography{SKIPPED}\n')
        for output, reason in ((['out:\tERROR: a tab', 'out:  INFO: later'], 'a tab'),
                               (['err:ERROR: first', 'out:    ERROR: last'], 'last'),
                               (['out:ERROR: first', 'out:  ERROR: '], NO_REASON)):
            with self.subTest(output=output):
                result = self.script('-e', SPEC, env=self.env(install_output=output, install_status=1))
                self.assertTrue(result.stdout.endswith(f'::warning title={TITLE}::{reason}{SKIPPED}\n'),
                                result.stdout)

    def test_a_signal_is_a_failed_install(self) -> None:
        result = self.script('-e', SPEC, env=self.env(install_output=FAILED, install_status=-signal.SIGTERM))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len([line for line in result.stdout.splitlines() if line.startswith('::')]), 1)

    def test_a_failed_upgrade_ends_with_pips_status_and_no_annotation(self) -> None:
        for status, expected in ((3, 3), (-signal.SIGTERM, 128 + signal.SIGTERM)):
            with self.subTest(status=status):
                result = self.script('-e', SPEC, env=self.env(upgrade_output=['err:no index'], upgrade_status=status))
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, 'no index\n')
                self.assertFalse(self.log.exists())
                self.assertEqual(self.calls(), [['install', '-U', 'pip', 'setuptools', 'wheel']])

    def test_a_bad_level_fails_before_pip_runs(self) -> None:
        for level in ('', 'notice', 'ERROR'):
            with self.subTest(level=level):
                result = self.script('-e', SPEC, env=self.env(level))
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertIn('ANNOTATION_LEVEL', result.stderr)
                self.assertEqual(self.calls(), [])

    def test_it_takes_one_editable_spec_and_nothing_else(self) -> None:
        for args in ((), ('-e',), (SPEC,), ('-e', SPEC, 'extra'), ('-r', 'requirements.txt')):
            with self.subTest(args=args):
                result = self.script(*args, env=self.env())
                self.assertEqual(result.returncode, 2)
                self.assertEqual(self.calls(), [])

    def test_a_missing_variable_fails_before_pip_runs(self) -> None:
        for name in ('ANNOTATION_LEVEL', 'LEG', 'RUNNER_TEMP'):
            with self.subTest(variable=name):
                env = self.env()
                del env[name]
                result = self.script('-e', SPEC, env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                self.assertEqual(self.calls(), [])


class TestTheStepsRunTheScript(unittest.TestCase):
    """Each covered step is one call of the script, with its guards; no other keeps the shell."""

    def step(self, job_id: 'str', name: 'str') -> 'dict[str, object]':
        found = [entry for entry in steps(WORKFLOW, job_id) if entry.get('name') == name]
        self.assertEqual(len(found), 1, f'{job_id} {name!r}')
        return found[0]

    def test_each_site_runs_the_script(self) -> None:
        for (job_id, name), extras in {**MATRIX_SITES, **LATEST_SITES}.items():
            with self.subTest(job=job_id):
                run = self.step(job_id, name)['run']
                self.assertEqual(run, f"python util/pip_install.py -e '.[{extras}]'")
                self.assertEqual(EDITABLE_INSTALL.findall(str(run)), [extras])

    def test_the_matrix_sites_keep_their_guards_and_level(self) -> None:
        for job_id, name in MATRIX_SITES:
            with self.subTest(job=job_id):
                step = self.step(job_id, name)
                self.assertEqual(step['id'], 'install')
                self.assertEqual(step['if'], MATRIX_IF)
                self.assertEqual(step['continue-on-error'], '${{ matrix.ktlo == true }}')
                self.assertEqual(step['env'], {'LEG': MATRIX_LEG})
                self.assertEqual(step.get('shell'), None if job_id == 'pypcap-parity' else 'bash')
                self.assertEqual(step.get('timeout-minutes'), MATRIX_CAPS.get(job_id))
                self.assertEqual(job(WORKFLOW, job_id)['env']['ANNOTATION_LEVEL'], MATRIX_LEVEL)

    def test_the_latest_sites_annotate_at_error_on_their_own_version(self) -> None:
        for job_id, name in LATEST_SITES:
            with self.subTest(job=job_id):
                step = self.step(job_id, name)
                setup = next(entry for entry in steps(WORKFLOW, job_id)
                             if str(entry.get('uses', '')).startswith('actions/setup-python@'))
                self.assertEqual(step['env'], {'ANNOTATION_LEVEL': 'error',
                                               'LEG': f"Python {setup['with']['python-version']}"})
                self.assertFalse({'id', 'if', 'continue-on-error', 'shell', 'timeout-minutes'} & set(step))
                self.assertNotIn('ANNOTATION_LEVEL', job(WORKFLOW, job_id).get('env') or {})
                # #2916: `project-tests`' matrix is an expression, so it is expanded rather than read.
                cells = legs(matrix(WORKFLOW.name, job_id)) if 'strategy' in job(WORKFLOW, job_id) else []
                self.assertFalse([leg for leg in cells if leg.get('ktlo')])

    def test_the_ktlo_twins_run_the_same_step(self) -> None:
        for twin, job_id in TWINS.items():
            name = next(name for site, name in MATRIX_SITES if site == job_id)
            with self.subTest(job=twin):
                self.assertEqual(self.step(twin, name), self.step(job_id, name))

    def test_every_other_pip_install_is_a_listed_one(self) -> None:
        sites = {*MATRIX_SITES, *LATEST_SITES}
        found = []
        for job_id, body in load(WORKFLOW)['jobs'].items():
            for step in body.get('steps', []):
                where = (TWINS.get(job_id, job_id), step.get('name'))
                run = str(step.get('run', ''))
                if re.search(r'pip install|pip_install\.py', run) and where not in sites | LEFT_INLINE:
                    found.append(f'{job_id} {step.get("name")!r}')
                if where not in LEFT_INLINE:
                    found.extend(f'{job_id} {step.get("name")!r}: {piece}' for piece in INLINE if piece in run)
        self.assertEqual(found, [])

    def test_the_listed_steps_still_install(self) -> None:
        """So :data:`LEFT_INLINE` names nothing stale."""
        for job_id, name in LEFT_INLINE:
            with self.subTest(job=job_id, step=name):
                self.assertIn('pip install', str(self.step(job_id, name)['run']))


class TestTheOtherWorkflowsRunTheScript(unittest.TestCase):
    """The experimental and Compat installs run the script, with their guards; nothing else there keeps the shell."""

    def test_each_site_is_the_script_with_its_guards(self) -> None:
        for (name, job_id), (expected, _) in ELSEWHERE.items():
            with self.subTest(workflow=name, job=job_id):
                found = [entry for entry in steps(WORKFLOWS / name, job_id) if entry.get('name') == expected['name']]
                self.assertEqual(found, [expected])

    def test_each_job_sets_the_level(self) -> None:
        for (name, job_id), (_, level) in ELSEWHERE.items():
            with self.subTest(workflow=name, job=job_id):
                self.assertEqual(job(WORKFLOWS / name, job_id)['env']['ANNOTATION_LEVEL'], level)

    def test_every_other_pip_install_is_a_listed_one(self) -> None:
        sites = {(name, job_id, expected['name']) for (name, job_id), (expected, _) in ELSEWHERE.items()}
        found = []
        for name in sorted({name for name, _ in ELSEWHERE}):
            for job_id, body in load(WORKFLOWS / name)['jobs'].items():
                for step in body.get('steps', []):
                    where = (name, job_id, step.get('name'))
                    run = str(step.get('run', ''))
                    listed = sites | ELSEWHERE_INLINE | ELSEWHERE_COMPILED
                    if re.search(r'pip install|pip_install\.py', run) and where not in listed:
                        found.append(f'{name} {job_id} {step.get("name")!r}')
                    found.extend(f'{name} {job_id} {step.get("name")!r}: {piece}' for piece in INLINE if piece in run)
        self.assertEqual(found, [])

    def test_the_listed_steps_still_install(self) -> None:
        """So :data:`ELSEWHERE_INLINE` and :data:`ELSEWHERE_COMPILED` name nothing stale."""
        for name, job_id, step_name in ELSEWHERE_INLINE:
            with self.subTest(workflow=name, job=job_id, step=step_name):
                found = [entry for entry in steps(WORKFLOWS / name, job_id) if entry.get('name') == step_name]
                self.assertEqual(len(found), 1)
                self.assertIn('pip install', str(found[0]['run']))
        for name, job_id, step_name in ELSEWHERE_COMPILED:
            with self.subTest(workflow=name, job=job_id, step=step_name):
                found = [entry for entry in steps(WORKFLOWS / name, job_id) if entry.get('name') == step_name]
                self.assertEqual(len(found), 1)
                run = str(found[0]['run'])
                self.assertIn('python -m compileall -q', run)
                self.assertIn('util/pip_install.py', run)
                self.assertNotIn('pip install', run)


if __name__ == '__main__':
    unittest.main()
