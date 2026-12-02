# -*- coding: utf-8 -*-
"""#3320: GraalPy's leg runs as a job per part, each well inside its ``timeout``.

Run as one job, the leg's ``Run unit tests`` took up to 10501 s of its 180-minute
``timeout`` (#3303). So :file:`util/python_versions.py` writes a GraalPy leg of
experimental.yml's ``experimental`` as a leg per ``GRAALPY_PARTS`` entry, as #2899
did for a PyPy leg of unit-tests.yml's ``test``, a ``|`` among GraalPy's ``SHARDS``
ends a part of its runs, and each part has a check name and artifacts of its own.
The ``timeout`` is about 1.5 times the slowest part measured, and the job's cap stays
under the 6 hours a hosted runner's job may run.

"""

from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING

from tests.project.test_graalpy_shards_1963 import SHARDS, shard_list
from tests.project.test_ktlo_legs_stay_green_1672 import interpolate
from tests.project.test_python_matrix_tiers_1633 import job, legs
from tests.project.test_python_versions_1660 import ROOT, live_outputs, prose, script
from tests.project.test_resource_monitor_1740 import EXPERIMENTAL, TESTS, UPLOAD, by_impl, step
from util import pytest_shards

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflow, the script and the docs, the same on every interpreter.
__tier__ = 'LATEST'

#: The parts a GraalPy leg runs as.
PARTS = (1, 2)
#: The run that ends part 1: the cut the measurement below puts nearest half the leg.
CUT = 'tests/protocols/application/test_[o-s]*'
#: Each part's slowest runs, start to start, in seconds, of the GraalPy legs that ran to
#: their end from job 140618765905 to 142489341260, on #3146's shards: part 1's in job
#: 141973529065 (``235142b0f``), part 2's in job 141637651418 (``b0beb238b``).
SLOWEST = {1: 5335, 2: 5245}
#: The share of the ``timeout`` the slowest part stays under, as #3303 asked of the leg.
MARGIN = 0.8
#: How far the ``timeout`` may sit from 1.5 times the slowest part, #2739's sizing.
SIZING = (1.4, 1.6)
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


def graalpy_legs() -> 'list[dict[str, Any]]':
    found = [leg for leg in legs(*EXPERIMENTAL) if leg['python-version'].startswith('graalpy')]
    if not found:
        raise AssertionError('no GraalPy leg in experimental.yml')
    return found


def rendered(template: 'str') -> 'list[str]':
    """``template`` on each leg of the experimental job, in order."""
    return [interpolate(template, {'matrix': leg}) for leg in legs(*EXPERIMENTAL)]


class TestTheMatrix(unittest.TestCase):

    def test_each_graalpy_version_is_a_leg_per_part(self) -> None:
        self.assertEqual(script().GRAALPY_PARTS, PARTS)
        found = legs(*EXPERIMENTAL)
        graalpy = graalpy_legs()
        self.assertEqual([leg['part'] for leg in graalpy], list(PARTS) * (len(graalpy) // len(PARTS)))
        self.assertTrue(all(leg.get('experimental') is True for leg in found), found)
        self.assertFalse([leg for leg in found if leg not in graalpy and 'part' in leg])

    def test_in_parts_splits_only_the_implementation_named(self) -> None:
        matrix = {'python-version': ['3.14t', 'pypy3.11', 'graalpy-25.4'],
                  'include': [{'python-version': 'graalpy-25.4', 'experimental': True, 'os': 'ubuntu-24.04'}]}
        self.assertEqual(script().in_parts(matrix, 'graalpy', PARTS), {
            'python-version': ['3.14t', 'pypy3.11'],
            'include': [{'python-version': 'graalpy-25.4', 'experimental': True, 'os': 'ubuntu-24.04', 'part': part}
                        for part in PARTS]})
        # PyPy's stay as #2899 split them, GraalPy's untouched.
        self.assertEqual(script().in_parts(matrix), {
            'python-version': ['3.14t', 'graalpy-25.4'],
            'include': [*matrix['include'], *({'python-version': 'pypy3.11', 'part': part}
                                              for part in script().PYPY_PARTS)]})

    def test_no_other_output_changes(self) -> None:
        """unit-tests.yml's matrices keep #2899's parts, and no other output reads GraalPy's."""
        values = live_outputs()
        for name, value in values.items():
            if name != 'experimental':
                with self.subTest(output=name):
                    self.assertNotIn('graalpy', value)


class TestTheJob(unittest.TestCase):

    def test_each_part_has_a_check_name_of_its_own(self) -> None:
        names = rendered(job(*EXPERIMENTAL)['name'])
        self.assertEqual(len(names), len(set(names)), names)
        self.assertTrue(all(name.endswith(' (experimental)') for name in names), names)
        self.assertIn('Python 3.14t (experimental)', names)
        for part in PARTS:
            with self.subTest(part=part):
                self.assertIn(f'Python graalpy-25.4 (part {part}) (experimental)', names)
        # The job summary's heading is the check's name.
        self.assertEqual(step('Name the job summary')['env']['JOB_NAME'], job(*EXPERIMENTAL)['name'])

    def test_each_part_uploads_artifacts_of_its_own(self) -> None:
        """A second upload of a name in one run fails, so each leg's names are its own."""
        for name in (UPLOAD, 'Upload test timings'):
            with self.subTest(step=name):
                found = rendered(step(name)['with']['name'])
                self.assertEqual(len(found), len(set(found)), found)
                self.assertFalse([artifact for artifact in found if artifact.endswith('-')], found)
        self.assertEqual(rendered(step('Upload test timings')['with']['name']),
                         ['junit-experimental-3.14t', 'junit-experimental-graalpy-25.4-part-1',
                          'junit-experimental-graalpy-25.4-part-2'])

    def test_the_tests_step_runs_its_part(self) -> None:
        tests = step(TESTS)
        self.assertEqual(tests['env']['PART'], '${{ matrix.part }}')
        self.assertIn('util/pytest_shards.py --part "$PART" "$SHARDS" -- "$@"\n', tests['run'])
        # Only GraalPy's leg names shards, and so passes a part.
        for leg in legs(*EXPERIMENTAL):
            with self.subTest(leg=leg):
                self.assertEqual(bool(by_impl(tests['env']['SHARDS'], leg['python-version'])), 'part' in leg)

    def test_the_parts_run_exactly_the_legs_runs(self) -> None:
        shards = by_impl(step(TESTS)['env']['SHARDS'], 'graalpy-25.4')
        self.assertEqual(shards, SHARDS)
        spec = shards.split()
        self.assertEqual(pytest_shards.parts(spec), len(PARTS))
        self.assertEqual(spec[spec.index(pytest_shards.PART_BREAK) - 1], CUT)
        command = ['python', '-m', 'pytest', '--junitxml=t/junit.xml']
        whole = pytest_shards.runs(shard_list(), command)
        self.assertEqual([run for part in PARTS for run in pytest_shards.runs(spec, command, part)], whole)
        self.assertEqual(pytest_shards.runs(spec, command, PARTS[-1])[-1][0], 'the rest')


class TestTheTimeout(unittest.TestCase):

    def test_each_part_ends_well_inside_it(self) -> None:
        duration, _ = timeout()
        for part in PARTS:
            with self.subTest(part=part):
                self.assertLessEqual(SLOWEST[part], MARGIN * duration * 60)

    def test_it_is_about_one_and_a_half_times_the_slowest_part(self) -> None:
        duration, _ = timeout()
        slowest = max(SLOWEST.values())
        low, high = SIZING
        self.assertTrue(low <= duration * 60 / slowest <= high, (duration, slowest))

    def test_the_caps_nest_under_the_hosted_runners_limit(self) -> None:
        duration, kill_after = timeout()
        self.assertLess(duration + kill_after, step(TESTS)['timeout-minutes'])
        self.assertLess(step(TESTS)['timeout-minutes'], job(*EXPERIMENTAL)['timeout-minutes'])
        self.assertLess(job(*EXPERIMENTAL)['timeout-minutes'], HOSTED_LIMIT)


class TestTheDocsSayIt(unittest.TestCase):

    def test_the_workflows_page(self) -> None:
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        duration, _ = timeout()
        for phrase in (':issue:`3320`', '``Python <version> (part 1) (experimental)``', f'``{CUT}``',
                       f"part 1's runs took {SLOWEST[1]} s at most, in job 141973529065",
                       f"part 2's {SLOWEST[2]} s, in job 141637651418",
                       '``junit-experimental-<version>-part-<part>``', '``resource-monitor-<version>-part-<part>``',
                       f'the ``timeout`` is {duration} minutes'):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)
        self.assertFalse(re.search(r'``(?:junit-experimental|resource-monitor)-<version>-part-\d', page))


if __name__ == '__main__':
    unittest.main()
