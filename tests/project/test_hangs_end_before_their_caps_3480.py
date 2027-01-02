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
* :class:`TestTheWindowsTestsEndOnTheirStepCap`: the ``windows`` job's ``Run unit
  tests`` ends on its own cap, under the job's, with no ``timeout``: Git Bash's is
  GNU's, but its SIGINT does not reach the native Python.
* :class:`TestTheWorkflowsPageStatesTheCaps`: the page states each cap.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests.project.test_ktlo_legs_stay_green_1672 import DOCUMENTED_MAXIMUM, continue_on_error, label
from tests.project.test_ktlo_test_steps_end_first_3479 import ktlo_caps
from tests.project.test_python_matrix_tiers_1633 import is_ktlo, job, legs
from tests.project.test_python_versions_1660 import ROOT, prose
from tests.project.test_release_gates import evaluate_expression

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflows and docs, a question about the tree.
__tier__ = 'LATEST'

COMPAT = ('python-compatibility.yml', 'compatibility')
UNIT = ('unit-tests.yml', 'test-ktlo')
#: The jobs that run ``test-ktlo``'s steps by alias, with no KTLO leg.
SUPPORTED_TWINS = (('unit-tests.yml', 'test'), ('unit-tests.yml', 'test-latest-tier'))
WINDOWS = ('experimental.yml', 'windows')
#: ``compatibility``'s cap, and its capped steps' on a KTLO leg, by ``id``: near 10 times
#: or more the slowest of each over the Python Compatibility runs created 2026-12-02 to
#: 12-07, 1.05 minutes for a leg (job 146785337665), and 0.20, 0.18, 0.05 and 0.05 for
#: setup-python, the install and the two checks (jobs 143962616236, 143964192637,
#: 146785337665 and, with ``tests/`` compiled too, 164787024251 of run 53212700232, #4495);
#: #3699's floor check, which reads one file, the checks' 1.
COMPAT_JOB_CAP = 10
COMPAT_CAPS = {'python': 2, 'floor': 1, 'install': 2, 'verify': 1, 'compile-outside': 1}
#: The most minutes a KTLO leg spent outside those steps, rounded up: 0.73 (job 146785337665).
COMPAT_OUTSIDE = 1
#: ``test-ktlo``'s caps on setup-python and the install, under the job's 45 with the tests'
#: 40 (#3479): they took at most 0.57 and 1.93 minutes over the Unit Tests runs created
#: 2026-12-02 to 12-07 (jobs 144428852674 and 143996526719).
SETUP_CAPS = {'python': 1, 'install': 3}
#: The most minutes a KTLO leg spent outside those steps and the tests, rounded up: 0.37
#: (job 146783065690).
UNIT_OUTSIDE = 1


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


class TestTheWindowsTestsEndOnTheirStepCap(unittest.TestCase):
    """GNU ``timeout`` 8.32 on ``windows-latest`` sent SIGINT that the native Python never saw (job 147014706584)."""

    def setUp(self) -> None:
        self.spec, self.tests = job(*WINDOWS), step(WINDOWS, 'tests')

    def test_the_tests_cap_sits_under_the_jobs(self) -> None:
        """So a hang fails the step, a warning under ``continue-on-error``, before the job is cancelled."""
        self.assertIs(self.tests['continue-on-error'], True)
        self.assertIsInstance(self.tests['timeout-minutes'], int)
        self.assertLess(self.tests['timeout-minutes'], self.spec['timeout-minutes'])

    def test_no_timeout_wraps_the_tests(self) -> None:
        """Its SIGKILL alone would end them, and pytest writes no JUnit file on SIGKILL."""
        self.assertNotIn('timeout', self.tests['run'])
        self.assertNotIn('env', self.tests)


class TestTheWorkflowsPageStatesTheCaps(unittest.TestCase):

    def test_the_page_states_them(self) -> None:
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        unit, compat = dict(SETUP_CAPS), list(COMPAT_CAPS.values())
        unit_job = job(*UNIT)['timeout-minutes']
        for phrase in (':issue:`3480`',
                       f"In ``test-ktlo`` their caps are {unit['python']} and {unit['install']} minutes",
                       f"leave the job's other steps {unit_job - sum(caps(UNIT, ktlo_legs(UNIT)[0]).values())}"
                       f' of its {unit_job}',
                       f"``compatibility`` job is capped at {COMPAT_JOB_CAP} minutes",
                       f"at {', '.join(map(str, compat[:-1]))} and {compat[-1]}, which leave the "
                       f'rest {COMPAT_JOB_CAP - sum(compat)}',
                       'its SIGINT does not reach the native Python',
                       'job 147014706584'):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)


if __name__ == '__main__':
    unittest.main()
