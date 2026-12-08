# -*- coding: utf-8 -*-
"""#3479: a KTLO leg's test step ends before its job's cap, so a hung one passes with a warning.

A job past its ``timeout-minutes`` is cancelled, which no ``continue-on-error``
contains, so a KTLO leg that hung read red: job 146764480150, ``Python pypy3.10
(part 1) (KTLO)``, on #3473. A step past its own cap fails instead, and its guard
holds, as on the experimental legs
(:class:`~tests.project.test_ktlo_legs_stay_green_1672.TestASlowExperimentalLegTimesOutAStepNotTheJob`).
That cap signals the step's shell alone, so on a KTLO leg GNU's ``timeout`` sends the
tests' process group SIGINT first, and pytest still writes its JUnit file.

Each of :data:`TEST_STEPS` has one cap on every KTLO leg, which leaves the job's other
steps their :data:`OUTSIDE` minutes; a supported leg keeps its job's cap.
:class:`TestAHungStepEndsOnItsTimeout` runs the steps' own scripts against tests that hang.

"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._support import bash_argv, scale_timeout
from tests.project.test_ktlo_legs_stay_green_1672 import KTLO_JOBS, continue_on_error, is_engine_ktlo, label
from tests.project.test_python_matrix_tiers_1633 import is_ktlo, job, legs, workflow_commands
from tests.project.test_python_versions_1660 import ROOT, live_outputs, prose
from tests.project.test_release_gates import evaluate_expression
from tests.project.test_sweeps_on_latest_only_1732 import INTEGRATION, JOB, LATEST_TIER, PARITY, step_env

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): runs the workflow's own shell.
__tier__ = 'LATEST'

WORKFLOW = 'unit-tests.yml'
#: A command that runs tests.
RUNS_TESTS = re.compile(r'-m (?:pytest|unittest)\b')
#: Each step that runs tests on a KTLO leg, as ``(job, step)``: the KTLO jobs' pytest
#: steps, and ``engine-tests``' KTLO cells, whose cell script runs pytest.
TEST_STEPS = (('test-ktlo', 'Run unit tests'), ('integration-ktlo', 'Run full test suite'),
              ('pypcap-parity-ktlo', 'Run full test suite'), ('engine-tests', 'Run the KTLO cells (non-blocking)'))
#: The most minutes each job spent outside its KTLO test step, rounded up, over the Unit
#: Tests runs created 2026-12-02 to 12-07: 2.7, 1.3, 2.4 and 8.2, in jobs 143996526719,
#: 143411569772, 143972165292 and 143664583319, ``engine-tests``' mostly its supported
#: cells. Their tests took at most 25.4, 2.2, 0.9 and 0.8 minutes, in jobs 146807974717,
#: 143998343604, 144330346403 and 143998343468, though a 3.10 leg's took 36.7 on a runner
#: about 4 times slow (job 143996526719, against a median of 9.1): past the SIGINT at 35,
#: such a leg ends as a warning with a partial run.
OUTSIDE = {'test-ktlo': 3, 'integration-ktlo': 2, 'pypcap-parity-ktlo': 3, 'engine-tests': 9}
#: Each KTLO job's gating twin and the job sharing its steps, whose supported legs keep the job's cap.
TWINS = {'test-ktlo': (JOB, LATEST_TIER), 'integration-ktlo': (INTEGRATION,), 'pypcap-parity-ktlo': (PARITY,)}
#: How a step finds GNU's ``timeout``, ``gnutimeout`` where it exists (#2020).
GNU_TIMEOUT = 'gnu_timeout=$(command -v gnutimeout || command -v timeout)'
#: A matrix step's ``timeout``, which ``KTLO_TIMEOUT`` sets on a KTLO leg alone.
DEADLINE = re.compile(r'deadline=\("\$gnu_timeout" --signal=INT --kill-after=(\d+)m "\$KTLO_TIMEOUT"\)')
#: The KTLO cells' ``timeout``, a cell's.
CELL_DEADLINE = re.compile(r'"\$gnu_timeout" --signal=INT --kill-after=(\d+)m (\d+)m '
                           r'bash "\$RUNNER_TEMP/engine-cell\.sh"')
#: Each matrix step's pytest command, under ``timeout`` where ``KTLO_TIMEOUT`` sets one.
CAPPED = re.compile(r'(?m)^(.*)python util/cap_file_size\.py python (?:-m pytest|util/pytest_shards\.py)')
#: The KTLO legs' ``timeout`` in :class:`TestAHungStepEndsOnItsTimeout`, and how long its tests hang.
SHORT, HANG = '1s', '15'
#: A ``python`` for those runs: a ``-c`` and util/pytest_shards.py go to the real one, and
#: util/cap_file_size.py's command is exec'd, as the script does. pytest logs its run and
#: hangs; on SIGINT it writes its ``--junitxml`` and exits 2, as pytest does.
PYTHON_STUB = '''#!/bin/sh
case "$1" in -c|util/pytest_shards.py) exec "$REAL_PYTHON" "$@";; util/cap_file_size.py) shift; exec "$@";; esac
echo run >> "$RUNNER_TEMP/runs"
junit=
for arg in "$@"; do case "$arg" in --junitxml=*) junit=${arg#--junitxml=};; esac; done
trap 'kill "$sleeper" 2>/dev/null; if [ -n "$junit" ]; then echo interrupted > "$junit"; fi; exit 2' INT
sleep "$HANG" > /dev/null 2>&1 &
sleeper=$!
wait "$sleeper"
'''


def step(job_id: 'str', name: 'str') -> 'dict[str, Any]':
    found = [entry for entry in job(WORKFLOW, job_id)['steps'] if label(entry) == name]
    if len(found) != 1:
        raise AssertionError(f'expected one {name!r} step in {job_id}, found {len(found)}')
    return found[0]


def cap(entry: 'dict[str, Any]', leg: 'dict[str, Any]') -> 'Any':
    """``entry``'s ``timeout-minutes`` on ``leg``, or ``None``."""
    value = entry.get('timeout-minutes')
    return evaluate_expression(value, {'matrix': leg}) if isinstance(value, str) else value


def ktlo_legs(job_id: 'str') -> 'list[dict[str, Any]]':
    """The legs that run the job's KTLO test step: every ``engine-tests`` leg runs its KTLO cells."""
    found = [leg for leg in legs(WORKFLOW, job_id) if job_id == 'engine-tests' or is_ktlo(leg)]
    if not found:
        raise AssertionError(f'no KTLO leg in {job_id}')
    return found


def ktlo_caps(job_id: 'str') -> 'tuple[Any, int, int]':
    """The job's KTLO test step's cap, then its ``timeout``'s SIGINT and the SIGKILL after it,
    in minutes, as the workflow writes them; ``engine-tests``' ``timeout`` is a cell's."""
    entry, leg = step(job_id, dict(TEST_STEPS)[job_id]), ktlo_legs(job_id)[0]
    if job_id == 'engine-tests':
        match = CELL_DEADLINE.search(entry['run'])
        if match is None:
            raise AssertionError(f"no cell's timeout in {job_id}")
        return cap(entry, leg), int(match.group(2)), int(match.group(1))
    match = DEADLINE.search(entry['run'])
    if match is None or 'KTLO_TIMEOUT' not in (entry.get('env') or {}):
        raise AssertionError(f'no KTLO timeout in {job_id}')
    sigint = re.fullmatch(r'(\d+)m', str(evaluate_expression(entry['env']['KTLO_TIMEOUT'], {'matrix': leg})))
    if sigint is None:
        raise AssertionError(f"{job_id}'s KTLO_TIMEOUT is no whole minutes on {leg}")
    return cap(entry, leg), int(sigint.group(1)), int(match.group(1))


def headroom(job_id: 'str', leg: 'dict[str, Any]') -> 'int':
    """The job's minutes on ``leg`` that its KTLO test step's cap leaves its other steps."""
    return job(WORKFLOW, job_id)['timeout-minutes'] - cap(step(job_id, dict(TEST_STEPS)[job_id]), leg)


def gnu_timeout() -> 'Optional[str]':
    """The ``timeout`` the steps find, if it is GNU's: uutils' sends SIGKILL with the SIGINT (#2020)."""
    found = shutil.which('gnutimeout') or shutil.which('timeout')
    if found is None or os.name == 'nt':
        return None
    version = subprocess.run([found, '--version'], capture_output=True, text=True, check=False,
                             timeout=scale_timeout(30))
    return found if 'GNU coreutils' in version.stdout else None


def flags(entry: 'dict[str, Any]') -> 'tuple[str, ...]':
    """The options the step's shell runs under: ``shell: bash``'s, or a ``run:``'s default."""
    return ('-eo', 'pipefail') if entry.get('shell') == 'bash' else ('-e',)


class TestEveryKTLOTestStepEndsBeforeItsJob(unittest.TestCase):

    def test_the_steps_are_every_one_that_runs_tests_on_a_ktlo_leg(self) -> None:
        found = {(name, job_id, label(entry)) for name, job_id in KTLO_JOBS
                 for entry in job(name, job_id)['steps'] if RUNS_TESTS.search(str(entry.get('run', '')))}
        engine = [label(entry) for entry in job(WORKFLOW, 'engine-tests')['steps']
                  if is_engine_ktlo(entry) and 'run' in entry]
        cell = step('engine-tests', 'Write the per-cell script')['run']
        self.assertRegex(cell, RUNS_TESTS)
        self.assertEqual(found | {(WORKFLOW, 'engine-tests', name) for name in engine},
                         {(WORKFLOW, job_id, name) for job_id, name in TEST_STEPS})

    def test_each_ends_inside_its_job_on_every_ktlo_leg(self) -> None:
        """One cap, leaving the job's other steps their measured time; the job's caps sum under its own."""
        for job_id, name in TEST_STEPS:
            spec, entry = job(WORKFLOW, job_id), step(job_id, name)
            for leg in ktlo_legs(job_id):
                caps = [cap(other, leg) for other in spec['steps'] if 'timeout-minutes' in other]
                with self.subTest(job=job_id, leg=leg):
                    self.assertIsInstance(cap(entry, leg), int)
                    self.assertEqual(cap(entry, leg), ktlo_caps(job_id)[0])
                    self.assertGreaterEqual(headroom(job_id, leg), OUTSIDE[job_id])
                    self.assertTrue(all(isinstance(value, int) for value in caps), caps)
                    self.assertLess(sum(caps), spec['timeout-minutes'])
                    self.assertTrue(continue_on_error(entry, {'matrix': leg}))

    def test_its_timeout_ends_the_tests_under_its_cap(self) -> None:
        """SIGINT, then SIGKILL, from GNU's ``timeout``, before the step's cap."""
        for job_id, name in TEST_STEPS:
            entry = step(job_id, name)
            with self.subTest(job=job_id):
                limit, sigint, sigkill = ktlo_caps(job_id)
                self.assertIn(GNU_TIMEOUT, entry['run'])
                if job_id == 'engine-tests':
                    cells = live_outputs()['engine-ktlo'].split()
                    self.assertTrue(cells)
                    self.assertLess(len(cells) * (sigint + sigkill), limit)
                    continue
                self.assertLess(sigint + sigkill, limit)
                for leg in ktlo_legs(job_id):
                    self.assertEqual(evaluate_expression(entry['env']['KTLO_TIMEOUT'], {'matrix': leg}), f'{sigint}m')
                    self.assertFalse(leg.get('coverage'), leg)
                # Every pytest command a KTLO leg reaches: no KTLO leg runs `test`'s coverage branch.
                prefixes = [prefix.strip() for prefix in CAPPED.findall(entry['run'])]
                self.assertTrue(prefixes)
                self.assertEqual(set(prefixes), {'"${deadline[@]}"'})

    def test_a_supported_leg_keeps_its_jobs_cap(self) -> None:
        for job_id, name in TEST_STEPS:
            for workflow, twin in TWINS.get(job_id, ()):
                spec, entry = job(workflow, twin), step(twin, name)
                for leg in legs(workflow, twin):
                    with self.subTest(job=twin, leg=leg):
                        self.assertFalse(is_ktlo(leg))
                        self.assertEqual(cap(entry, leg), spec['timeout-minutes'])
                        self.assertEqual(evaluate_expression(entry['env']['KTLO_TIMEOUT'], {'matrix': leg}), '')

    def test_the_workflows_page_states_the_caps(self) -> None:
        """As the workflow writes them, so a retune is an edit there and on the page alone."""
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        unit, suite, parity, cell = (ktlo_caps(job_id) for job_id, _ in TEST_STEPS)
        self.assertEqual(suite, parity)
        self.assertEqual(unit[2], suite[2])
        least = min(headroom(job_id, leg) for job_id, _ in TEST_STEPS for leg in ktlo_legs(job_id))
        for phrase in (':issue:`3479`', f'at {unit[1]} minutes in ``Run unit tests``, {suite[1]} in',
                       f'and {cell[1]} a cell', f'SIGKILL {unit[2]} minutes on, {cell[2]} for a cell',
                       f'of {unit[0]}, {suite[0]} or {cell[0]} minutes',
                       f"leaves at least {least} of its job's minutes",
                       f"of ``engine-tests``' {headroom('engine-tests', ktlo_legs('engine-tests')[0])}"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)


@unittest.skipIf(shutil.which('bash') is None or gnu_timeout() is None, "the steps run bash and GNU's timeout")
class TestAHungStepEndsOnItsTimeout(unittest.TestCase):
    """The steps' own scripts, run with a ``timeout`` of :data:`SHORT` against tests that hang."""

    def run_step(self, where: 'tuple[str, str]', leg: 'dict[str, Any]', timeout: 'str',
                 fake_timeout: 'bool' = False, hang: 'str' = HANG) -> 'tuple[int, int, list[str]]':
        """The step's status, the pytest runs it started, and the JUnit files they wrote."""
        entry = step(where[1], 'Run unit tests' if where in (JOB, LATEST_TIER) else 'Run full test suite')
        env = step_env(leg, where)
        self.assertEqual(env['KTLO_TIMEOUT'], f'{ktlo_caps(where[1] + "-ktlo")[1]}m' if is_ktlo(leg) else '')
        with tempfile.TemporaryDirectory(prefix='pcapkit-3479-') as temp:
            stub = pathlib.Path(temp, 'python')
            stub.write_text(PYTHON_STUB, encoding='utf-8')
            stub.chmod(0o755)
            if fake_timeout:
                # Found first, so a leg that runs any `timeout` fails.
                fake = pathlib.Path(temp, 'gnutimeout')
                fake.write_text('#!/bin/sh\nexit 99\n', encoding='utf-8')
                fake.chmod(0o755)
            full = dict(os.environ, **env)
            full.update(KTLO_TIMEOUT=timeout, ANNOTATION_LEVEL='warning', RUNNER_TEMP=temp, REAL_PYTHON=sys.executable,
                        HANG=hang, PATH=temp + os.pathsep + os.environ.get('PATH', ''))
            full.pop('PYTHONSAFEPATH', None)  # the runner sets none, and it would hide tests/ from `-c`
            result = subprocess.run(bash_argv(*flags(entry), '-c', entry['run'], executable=str(shutil.which('bash'))),
                                    env=full, cwd=ROOT, capture_output=True, text=True, check=False,  # nosec B603
                                    timeout=scale_timeout(120))
            runs = pathlib.Path(temp, 'runs')
            started = runs.read_text(encoding='utf-8').count('run') if runs.exists() else 0
            return result.returncode, started, sorted(path.name for path in pathlib.Path(temp).glob('junit*.xml'))

    def test_a_hung_ktlo_leg_writes_its_junit_file_and_fails(self) -> None:
        """Exit 124 under ``continue-on-error``, which ``KTLO summary`` warns of; no later shard starts."""
        for where in (JOB, INTEGRATION, PARITY):
            found = ktlo_legs(where[1] + '-ktlo')
            # A CPython leg, and a PyPy part, which runs util/pytest_shards.py.
            chosen = [found[0]] + [leg for leg in found if leg.get('part') == 1][:1]
            for leg in chosen:
                with self.subTest(job=where[1] + '-ktlo', leg=leg):
                    status, started, junit = self.run_step(where, leg, SHORT)
                    self.assertEqual((status, started), (124, 1))
                    self.assertEqual(bool(junit), where != PARITY, junit)

    def test_a_supported_leg_runs_no_timeout(self) -> None:
        for where in (JOB, INTEGRATION, PARITY):
            leg = legs(*where)[0]
            with self.subTest(job=where[1], leg=leg):
                self.assertEqual(self.run_step(where, leg, '', fake_timeout=True, hang='0')[:2], (0, 1))

    def test_a_hung_ktlo_cell_fails_as_any_cell(self) -> None:
        """The cell's ``timeout`` ends it, and the step warns of it and writes its row."""
        entry = step('engine-tests', 'Run the KTLO cells (non-blocking)')
        sigint = f' {ktlo_caps("engine-tests")[1]}m bash '
        self.assertIn(sigint, entry['run'])
        python = live_outputs()['engine-ktlo'].split()[0]
        with tempfile.TemporaryDirectory(prefix='pcapkit-3479-') as temp:
            pathlib.Path(temp, 'engine-cell.sh').write_text(f'sleep {HANG}\n', encoding='utf-8')
            page = pathlib.Path(temp, 'cells.md')
            env = dict(os.environ, RUNNER_TEMP=temp, ENGINE='Scapy', PYTHONS=python, GITHUB_STEP_SUMMARY=str(page))
            result = subprocess.run(bash_argv(*flags(entry), '-c', entry['run'].replace(sigint, f' {SHORT} bash '),
                                              executable=str(shutil.which('bash'))),
                                    env=env, cwd=ROOT, capture_output=True, text=True, check=False,  # nosec B603
                                    timeout=scale_timeout(120))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(workflow_commands(result.stdout)[-1],
                             f'::warning title=Scapy failed on Python {python} (KTLO%2C non-blocking)::{python} is '
                             'end-of-life and KTLO per #1633; this does not fail the job.')
            self.assertIn(f'| {python} | Scapy | | FAILED (KTLO, non-blocking) |', page.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
