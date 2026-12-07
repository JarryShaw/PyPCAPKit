# -*- coding: utf-8 -*-
"""#3480: the Compat KTLO legs, the KTLO install steps and the Windows tests end before their caps.

#3479 ended a KTLO leg's tests before its job's cap
(:mod:`tests.project.test_ktlo_test_steps_end_first_3479`), since a job past its
``timeout-minutes`` is cancelled, which no ``continue-on-error`` contains, and a step
past its own fails instead. Other non-blocking steps could still hang into a cap:

* :class:`TestTheCompatKTLOLegsEndInsideTheirJob`: ``python-compatibility.yml``'s
  ``compatibility`` job has a cap, where GitHub's default is 360 minutes, and on a
  KTLO leg every step past the checkout that can fail has one under it.
* :class:`TestTheKTLOInstallEndsInsideItsJob`: ``test-ktlo``'s setup-python and
  install are capped on a KTLO leg, with room left for the job's other steps.
* :class:`TestTheWindowsTestsEndOnTheirTimeout`: the ``windows`` job's ``Run unit
  tests`` runs pytest under Git Bash's ``timeout``, SIGINT then SIGKILL, under its cap,
  where ``Check Git Bash's timeout`` found ``timeout`` to be GNU's and its SIGINT to
  reach Python. :class:`TestTheWindowsStepsRun` runs both steps' own scripts.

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

from tests._support import bash_argv
from tests.project.test_ktlo_legs_stay_green_1672 import DOCUMENTED_MAXIMUM, continue_on_error, label
from tests.project.test_ktlo_test_steps_end_first_3479 import PYTHON_STUB, gnu_timeout, ktlo_caps
from tests.project.test_python_matrix_tiers_1633 import is_ktlo, job, legs
from tests.project.test_python_versions_1660 import ROOT, prose
from tests.project.test_release_gates import evaluate_condition, evaluate_expression

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflows and docs, and runs their shell.
__tier__ = 'LATEST'

COMPAT = ('python-compatibility.yml', 'compatibility')
UNIT = ('unit-tests.yml', 'test-ktlo')
#: The jobs that run ``test-ktlo``'s steps by alias, with no KTLO leg.
SUPPORTED_TWINS = (('unit-tests.yml', 'test'), ('unit-tests.yml', 'test-latest-tier'))
WINDOWS = ('experimental.yml', 'windows')
#: ``compatibility``'s cap, and its capped steps' on a KTLO leg, by ``id``: 10 times or more
#: the slowest of each, near enough, over the Python Compatibility runs created 2026-12-02 to 12-07,
#: 1.05 minutes for a leg (job 146785337665), and 0.20, 0.18, 0.05 and 0.02 for
#: setup-python, the install and the two checks (jobs 143962616236, 143964192637,
#: 146785337665 and 145522297343).
COMPAT_JOB_CAP = 10
COMPAT_CAPS = {'python': 2, 'install': 2, 'verify': 1, 'compile-util': 1}
#: The most minutes a KTLO leg spent outside those steps, rounded up: 0.73 (job 146785337665).
COMPAT_OUTSIDE = 1
#: ``test-ktlo``'s caps on setup-python and the install, under the job's 45 with the tests'
#: 40 (#3479): they took at most 0.57 and 1.93 minutes over the Unit Tests runs created
#: 2026-12-02 to 12-07 (jobs 144428852674 and 143996526719).
SETUP_CAPS = {'python': 1, 'install': 3}
#: The most minutes a KTLO leg spent outside those steps and the tests, rounded up: 0.37
#: (job 146783065690).
UNIT_OUTSIDE = 1
#: The Windows tests' SIGINT, under the step's 60: they took at most 12.8 minutes over the
#: Experimental Tests runs created 2026-12-02 to 12-07 (job 146650744174).
WINDOWS_SIGINT = '55m'
#: The Windows tests' ``timeout``, which ``TESTS_TIMEOUT`` sets where the probe passed.
DEADLINE = re.compile(r'deadline=\("\$gnu_timeout" --signal=INT --kill-after=(\d+)m "\$TESTS_TIMEOUT"\)')
#: The probe's ``timeout``: SIGINT after the first, SIGKILL the second later, in seconds.
PROBE_DEADLINE = re.compile(r'"\$gnu_timeout" --signal=INT --kill-after=(\d+)s (\d+)s python -c "\$PROBE"')
#: A ``timeout`` that is GNU's in all but its name and version line.
OTHER_TIMEOUT = '''#!/bin/sh
if [ "$1" = --version ]; then echo 'timeout (uutils coreutils) 0.10.0'; exit 0; fi
exec "$GNU_TIMEOUT" "$@"
'''
#: A GNU ``timeout`` that sends SIGKILL where asked for SIGINT, as a runtime that cannot
#: deliver a native process SIGINT would.
KILLING_TIMEOUT = '''#!/bin/sh
first=$1
shift
case "$first" in --signal=INT) exec "$GNU_TIMEOUT" --signal=KILL "$@";; esac
exec "$GNU_TIMEOUT" "$first" "$@"
'''


def caps(where: 'tuple[str, str]', leg: 'dict[str, Any]') -> 'dict[str, Any]':
    """Each capped step's ``timeout-minutes`` on ``leg``, by ``id``."""
    return {entry.get('id', label(entry)): evaluate_expression(entry['timeout-minutes'], {'matrix': leg})
            if isinstance(entry['timeout-minutes'], str) else entry['timeout-minutes']
            for entry in job(*where)['steps'] if 'timeout-minutes' in entry}


def step(where: 'tuple[str, str]', key: 'str') -> 'dict[str, Any]':
    """The step of job ``where`` whose ``id`` or name is ``key``."""
    [found] = [entry for entry in job(*where)['steps'] if key in (entry.get('id'), entry.get('name'))]
    return found


def ktlo_legs(where: 'tuple[str, str]') -> 'list[dict[str, Any]]':
    found = [leg for leg in legs(*where) if is_ktlo(leg)]
    if not found:
        raise AssertionError(f'no KTLO leg in {where}')
    return found


class TestTheCompatKTLOLegsEndInsideTheirJob(unittest.TestCase):

    def test_the_job_has_a_cap(self) -> None:
        self.assertEqual(job(*COMPAT)['timeout-minutes'], COMPAT_JOB_CAP)
        self.assertLess(COMPAT_JOB_CAP, DOCUMENTED_MAXIMUM)

    def test_every_step_past_the_checkout_that_can_fail_is_capped(self) -> None:
        """Each step with an ``id``, which ``KTLO summary`` reports, but the checkout."""
        ids = [entry['id'] for entry in job(*COMPAT)['steps'] if 'id' in entry]
        self.assertEqual(ids[0], 'checkout')
        self.assertEqual(ids[1:], list(COMPAT_CAPS))

    def test_a_ktlo_legs_steps_end_inside_its_job(self) -> None:
        """Each cap whole minutes, under ``continue-on-error``, all of them with the rest's time left."""
        for leg in ktlo_legs(COMPAT):
            found = caps(COMPAT, leg)
            with self.subTest(leg=leg):
                self.assertEqual(found, COMPAT_CAPS)
                self.assertTrue(all(isinstance(value, int) for value in found.values()), found)
                self.assertLessEqual(sum(found.values()) + COMPAT_OUTSIDE, COMPAT_JOB_CAP)
                for key in found:
                    self.assertTrue(continue_on_error(step(COMPAT, key), {'matrix': leg}), key)

    def test_a_supported_leg_keeps_the_jobs_cap(self) -> None:
        supported = [leg for leg in legs(*COMPAT) if not is_ktlo(leg)]
        self.assertTrue(supported)
        for leg in supported:
            with self.subTest(leg=leg):
                self.assertEqual(caps(COMPAT, leg), dict.fromkeys(COMPAT_CAPS, COMPAT_JOB_CAP))


class TestTheKTLOInstallEndsInsideItsJob(unittest.TestCase):

    def test_setup_and_install_are_capped_on_a_ktlo_leg(self) -> None:
        """With the tests' cap, under the job's, leaving the rest of the job its measured time."""
        spec, tests = job(*UNIT), ktlo_caps(UNIT[1])[0]
        for leg in ktlo_legs(UNIT):
            found = caps(UNIT, leg)
            with self.subTest(leg=leg):
                self.assertEqual(found, dict(SETUP_CAPS, tests=tests))
                self.assertTrue(all(isinstance(value, int) for value in found.values()), found)
                self.assertLessEqual(sum(found.values()) + UNIT_OUTSIDE, spec['timeout-minutes'])
                for key in SETUP_CAPS:
                    self.assertTrue(continue_on_error(step(UNIT, key), {'matrix': leg}), key)

    def test_a_supported_leg_keeps_the_jobs_cap(self) -> None:
        for where in SUPPORTED_TWINS:
            cap = job(*where)['timeout-minutes']
            for leg in legs(*where):
                with self.subTest(job=where[1], leg=leg):
                    self.assertFalse(is_ktlo(leg))
                    self.assertEqual(caps(where, leg), dict.fromkeys((*SETUP_CAPS, 'tests'), cap))


class TestTheWindowsTestsEndOnTheirTimeout(unittest.TestCase):

    def setUp(self) -> None:
        self.steps = job(*WINDOWS)['steps']
        self.probe, self.tests = step(WINDOWS, 'timeout'), step(WINDOWS, 'tests')

    def test_the_probe_runs_before_the_tests_and_never_blocks(self) -> None:
        self.assertEqual(self.probe['name'], "Check Git Bash's timeout")
        self.assertEqual(self.steps.index(self.probe) + 1, self.steps.index(self.tests))
        self.assertEqual(self.probe['if'], self.tests['if'])
        self.assertIs(self.probe['continue-on-error'], True)

    def test_the_probe_ends_itself(self) -> None:
        """Bounded by its own ``timeout``, the one #2020's resolution finds, it needs no cap."""
        self.assertNotIn('timeout-minutes', self.probe)
        match = PROBE_DEADLINE.search(self.probe['run'])
        self.assertIsNotNone(match)
        assert match is not None
        self.assertLess(int(match.group(1)) + int(match.group(2)), 60)
        self.assertIn("[[ $version == *'GNU coreutils'* ]]", self.probe['run'])

    def test_the_tests_timeout_ends_them_under_the_cap(self) -> None:
        """SIGINT, then SIGKILL, before the step's cap, where the probe passed alone."""
        value = self.tests['env']['TESTS_TIMEOUT']
        for outcome, expected in (('success', WINDOWS_SIGINT), ('failure', ''), ('skipped', '')):
            with self.subTest(outcome=outcome):
                self.assertEqual(evaluate_expression(value, {'steps': {'timeout': {'outcome': outcome}}}), expected)
        match = DEADLINE.search(self.tests['run'])
        self.assertIsNotNone(match)
        assert match is not None
        sigint = re.fullmatch(r'(\d+)m', WINDOWS_SIGINT)
        assert sigint is not None
        self.assertLess(int(sigint.group(1)) + int(match.group(1)), self.tests['timeout-minutes'])
        self.assertEqual(re.findall(r'(?m)^(.*)python -m pytest\b', self.tests['run']), ['"${deadline[@]}" '])

    def test_the_probe_guards_the_tests_alone(self) -> None:
        """Nothing else waits on it, so a failed probe costs the tests nothing."""
        others = [entry for entry in self.steps if entry.get('id') != 'tests']
        self.assertFalse([label(entry) for entry in others if 'steps.timeout.' in str(entry)])
        failed = {'install': {'outcome': 'success'}, 'timeout': {'outcome': 'failure'}}
        self.assertTrue(evaluate_condition(self.tests['if'], {'steps': failed}))

    def test_the_workflows_page_states_the_caps(self) -> None:
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        sigint = WINDOWS_SIGINT[:-1]
        kill = DEADLINE.search(self.tests['run'])
        assert kill is not None
        unit, compat = dict(SETUP_CAPS), list(COMPAT_CAPS.values())
        unit_job = job(*UNIT)['timeout-minutes']
        for phrase in (':issue:`3480`',
                       f"In ``test-ktlo`` their caps are {unit['python']} and {unit['install']} minutes",
                       f"leave the job's other steps {unit_job - sum(caps(UNIT, ktlo_legs(UNIT)[0]).values())}"
                       f' of its {unit_job}',
                       f"``compatibility`` job is capped at {COMPAT_JOB_CAP} minutes",
                       f"at {', '.join(map(str, compat[:-1]))} and {compat[-1]}, which leave the "
                       f'rest {COMPAT_JOB_CAP - sum(compat)}',
                       f'sending SIGINT at {sigint} minutes and SIGKILL {kill.group(1)} on, under the step\'s '
                       f"{self.tests['timeout-minutes']}",
                       "``Check Git Bash's timeout``"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)


@unittest.skipIf(shutil.which('bash') is None or gnu_timeout() is None, "the steps run bash and GNU's timeout")
class TestTheWindowsStepsRun(unittest.TestCase):
    """The ``windows`` job's probe and tests step, where a ``timeout`` on ``PATH`` stands in for Git Bash's."""

    def run_script(self, script: 'str', timeout: 'str', env: 'dict[str, str]',
                   hang: 'str' = '15') -> 'tuple[subprocess.CompletedProcess[str], pathlib.Path]':
        """``script`` as ``shell: bash`` runs it, with ``timeout`` as Git Bash's ``timeout``.

        Found under either name, so #2020's resolution finds it where a ``gnutimeout`` exists too.

        """
        temp = pathlib.Path(tempfile.mkdtemp(prefix='pcapkit-3480-'))
        self.addCleanup(shutil.rmtree, temp, True)
        for name, body in (('python', PYTHON_STUB), ('timeout', timeout), ('gnutimeout', timeout)):
            path = temp / name
            path.write_text(body, encoding='utf-8')
            path.chmod(0o755)
        full = dict(os.environ, **env)
        full.update(ANNOTATION_LEVEL='warning', RUNNER_TEMP=str(temp), REAL_PYTHON=sys.executable, HANG=hang,
                    GNU_TIMEOUT=str(gnu_timeout()), PATH=str(temp) + os.pathsep + os.environ.get('PATH', ''))
        full.pop('PYTHONSAFEPATH', None)  # the runner sets none, and it would hide tests/ from `-c`
        result = subprocess.run(bash_argv('-eo', 'pipefail', '-c', script, executable=str(shutil.which('bash'))),
                                env=full, cwd=ROOT, capture_output=True, text=True, check=False,  # nosec B603
                                timeout=120)
        return result, temp

    def gnu(self) -> 'str':
        return f'#!/bin/sh\nexec "{gnu_timeout()}" "$@"\n'

    def probe(self, timeout: 'str') -> 'subprocess.CompletedProcess[str]':
        """The probe, its SIGINT at 1 s, against the real Python, as ``-c`` reaches it through the stub."""
        entry = step(WINDOWS, 'timeout')
        match = PROBE_DEADLINE.search(entry['run'])
        assert match is not None
        script = entry['run'].replace(match.group(0), match.group(0).replace(f' {match.group(2)}s ', ' 1s '))
        return self.run_script(script, timeout, entry['env'])[0]

    def test_the_probe_passes_where_sigint_reaches_python(self) -> None:
        result = self.probe(self.gnu())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('GNU coreutils', result.stdout.splitlines()[0])
        self.assertIn('timeout exited 124', result.stdout)

    def test_the_probe_fails_where_it_does_not(self) -> None:
        result = self.probe(KILLING_TIMEOUT)
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_the_probe_fails_on_another_timeout(self) -> None:
        result = self.probe(OTHER_TIMEOUT)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn('timeout exited', result.stdout)

    def test_a_hung_run_writes_its_junit_file_and_fails(self) -> None:
        """Exit 124 under ``continue-on-error``, which ``Experimental summary`` warns of."""
        result, temp = self.run_script(step(WINDOWS, 'tests')['run'], self.gnu(), {'TESTS_TIMEOUT': '1s'})
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertEqual((temp / 'runs').read_text(encoding='utf-8').count('run'), 1)
        self.assertEqual((temp / 'junit.xml').read_text(encoding='utf-8').strip(), 'interrupted')

    def test_a_failed_probe_runs_the_tests_with_no_timeout(self) -> None:
        result, temp = self.run_script(step(WINDOWS, 'tests')['run'], '#!/bin/sh\nexit 99\n', {'TESTS_TIMEOUT': ''},
                                       hang='0')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((temp / 'runs').read_text(encoding='utf-8').count('run'), 1)


if __name__ == '__main__':
    unittest.main()
