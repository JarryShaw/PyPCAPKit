# -*- coding: utf-8 -*-
"""#3303: GraalPy's leg ends well inside its ``timeout`` on the slowest runner measured.

Of the GraalPy legs that ran to their end from job 138188486962 to 142489341260,
``Run unit tests`` took 10501 s at most, in job 141604136308, and #3297's split
adds three runs of up to 93 s each. A run past the ``timeout`` is cut short, and a
non-blocking leg must still end green (#1963), so the ``timeout`` keeps that leg
under 80% of it, and the job's cap stays under the 6 hours a hosted runner's job
may run, past which it fails rather than our caps ending it.

"""

from __future__ import annotations

import re
import unittest

from tests.project.test_python_matrix_tiers_1633 import job
from tests.project.test_python_versions_1660 import ROOT, prose
from tests.project.test_resource_monitor_1740 import EXPERIMENTAL, SUMMARY, TESTS, step

#: Test tier (#1958): reads the workflow and the docs, the same on every interpreter.
__tier__ = 'LATEST'

#: The slowest ``Run unit tests`` of those legs, in seconds (job 141604136308, ``07f7bc8ff``).
SLOWEST = 10501
#: #3297's three extra runs, at the most start-up any run of its jobs took, in seconds.
SPLIT = 3 * 93
#: The share of the ``timeout`` the issue asked that leg to stay under.
MARGIN = 0.8
#: The minutes a job on a GitHub-hosted runner may run (docs.github.com, Actions limits).
HOSTED_LIMIT = 360
#: The ``timeout`` the tests step runs pytest under: its ``--kill-after`` and duration.
TIMEOUT = re.compile(r'"\$gnu_timeout" --signal=INT --kill-after=(\d+)m (\d+)m "\$@"\n')


def timeout() -> 'tuple[int, int]':
    """The tests step's ``timeout``, as ``(duration, kill_after)`` in minutes."""
    match = TIMEOUT.search(step(TESTS)['run'])
    if match is None:
        raise AssertionError('no "$gnu_timeout" --signal=INT --kill-after=Nm Nm line in the tests step')
    kill_after, duration = map(int, match.groups())
    return duration, kill_after


class TestTheTimeoutMargin(unittest.TestCase):

    def test_the_slowest_leg_measured_ends_under_80_percent_of_it(self) -> None:
        duration, _ = timeout()
        self.assertLessEqual(SLOWEST + SPLIT, MARGIN * duration * 60, duration)

    def test_the_caps_nest_under_the_hosted_runners_limit(self) -> None:
        duration, kill_after = timeout()
        spec = job(*EXPERIMENTAL)
        self.assertLess(duration + kill_after, step(TESTS)['timeout-minutes'])
        self.assertLess(step(TESTS)['timeout-minutes'], spec['timeout-minutes'])
        self.assertLess(spec['timeout-minutes'], HOSTED_LIMIT)

    def test_the_containment_summary_names_the_same_timeout(self) -> None:
        """Its warning and its SIGKILL test read the step's own duration, not another."""
        duration, _ = timeout()
        script = step(SUMMARY)['run']
        self.assertEqual(set(re.findall(r'tests timed out at (\d+) minutes', script)), {str(duration)})
        self.assertEqual(re.findall(r'\[ "\$elapsed" -ge (\d+) \]', script), [str(duration * 60)])

    def test_the_docs_say_it(self) -> None:
        duration, _ = timeout()
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        for phrase in (':issue:`3303`', f'took {SLOWEST} s, in job 141604136308',
                       f'the ``timeout`` is {duration} minutes', f"The job's {job(*EXPERIMENTAL)['timeout-minutes']} "
                       'minutes stay under the 6 hours'):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)


if __name__ == '__main__':
    unittest.main()
