# -*- coding: utf-8 -*-
"""#1954: the project pins run once per push, in ``project-tests``.

The owner's option 3, paraphrased: run the :file:`tests/project` modules whose run
does not vary by interpreter once per push, on pull requests and on pushes to
``main`` alike, and leave them out of every matrix leg; the modules that import
``pcapkit`` stay on every leg. :func:`tests._tiers.is_project_pin` decides which,
:file:`tests/test_tier_guard.py` checks that rule, and
:file:`tests/project/test_tier_steps_1958.py` runs the steps that use it. This module
pins the rest: the job runs on every diff, on ``latest``, and blocks; the release gate
and the ``unittest-ordering`` ``project`` cells keep every pin; the workflows page
says so. That its cells halve the pins between them is
:file:`tests/project/test_unittest_ordering_shards.py`'s to check (#3148).

"""

from __future__ import annotations

import pathlib
import sys
import unittest

from tests import _tiers, _workflows
from tests.project.test_python_matrix_tiers_1633 import job

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOC = ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst'
#: The job, and its step that runs the pins.
JOB = ('unit-tests.yml', 'project-tests')
STEP = 'Run the project pins'

if str(ROOT / 'util') not in sys.path:
    sys.path.insert(0, str(ROOT / 'util'))

import run_unittest_leg  # noqa: E402  pylint: disable=wrong-import-position


def step(where: 'tuple[str, str]', name: 'str') -> 'dict[str, object]':
    found = [entry for entry in job(*where)['steps'] if entry.get('name') == name]
    if len(found) != 1:
        raise AssertionError(f'expected one {name!r} step in {where}, found {len(found)}')
    return found[0]


class TestThePinsJob(unittest.TestCase):
    """``project-tests`` runs on every diff but ``gate-only``'s, on ``latest``, and gates.

    Its pins step skips a docs-only diff.

    """

    def test_it_runs_on_every_diff_but_not_under_gate_only(self) -> None:
        spec = job(*JOB)
        self.assertEqual(spec['if'], '${{ inputs.gate-only != true }}')
        self.assertEqual(spec['needs'], ['changes'])
        self.assertEqual(step(JOB, STEP)['if'], "${{ needs.changes.outputs.code != 'false' }}")
        self.assertIn('project-tests', job('unit-tests.yml', 'required-checks')['needs'])

    def test_it_runs_on_latest_with_what_test_installs(self) -> None:
        setup = next(entry for entry in job(*JOB)['steps'] if 'setup-python' in entry.get('uses', ''))
        self.assertEqual(setup['with']['python-version'], '${{ steps.python-versions.outputs.latest }}')
        install = step(JOB, 'Install package and test dependencies')['run']
        # #1958: what `test` installs on `latest`, the leg the pins would run on.
        self.assertIn(step(('unit-tests.yml', 'test'), "Install the whole suite's dependencies on latest")['run']
                      .split("pip install -e '", 1)[1].split("'", 1)[0], install)

    def test_it_runs_under_the_caps(self) -> None:
        """xdist as ``test`` runs it, a 2 GiB file cap, and a step cap under the job's."""
        run = str(step(JOB, STEP)['run'])
        self.assertIn('python util/cap_file_size.py python -m pytest -q -n logical --dist load', run)
        self.assertLess(step(JOB, STEP)['timeout-minutes'], job(*JOB)['timeout-minutes'])

    def test_it_keeps_a_cap_of_twenty_minutes_or_more(self) -> None:
        """The cap JarryShaw/DictDumper@d858747 takes from here and pins there (#4241)."""
        cap = _workflows.job(*JOB)['timeout-minutes']
        self.assertIsInstance(cap, int)
        self.assertGreaterEqual(cap, 20)


class TestEveryPinStillRunsWhereTheMatrixDoesNot(unittest.TestCase):
    """The release gate's full suite and ``unittest-ordering``'s ``project`` cells keep every pin."""

    def test_the_gate_runs_the_whole_suite(self) -> None:
        self.assertEqual(step(('unit-tests.yml', 'gate'), 'Run full test suite')['run'],
                         'python util/cap_file_size.py python -m pytest -q -n logical --dist load')

    def test_the_ordering_cell_runs_every_pin(self) -> None:
        """#2254, #2913: the ``project`` cells between them, as they cut ``tests/project`` in parts."""
        matrix = job('unit-tests.yml', 'unittest-ordering')['strategy']['matrix']
        cells = [{'leg': name} for name in matrix['leg']] + list(matrix.get('include') or [])
        modules = set()
        for cell in cells:
            if cell['leg'] == 'project':
                words = str(cell.get('shard', '')).split()
                flags = dict(zip(words[::2], words[1::2]))
                cut = run_unittest_leg.part_bounds('project', int(flags['--part'])) if '--part' in flags else {}
                modules.update(run_unittest_leg.leg_modules('project', **cut))
        self.assertTrue(modules, 'no unittest-ordering cell runs tests/project')
        pins = {pin[:-len('.py')].replace('/', '.') for pin in _tiers.project_pin_paths()}
        self.assertTrue(pins)
        self.assertEqual(pins - modules, set())

    def test_every_pin_is_in_the_latest_tier(self) -> None:
        """#1958: the pins are ``LATEST`` modules, so every ``test`` leg leaves them out with the rest of
        the tier, and #2751: the ``LATEST`` tier's halves leave out the pins alone."""
        pins = set(_tiers.project_pin_paths())
        self.assertTrue(pins)
        self.assertEqual({_tiers.module_tier(pin) for pin in pins}, {_tiers.TIER_LATEST})
        self.assertLess(pins, set(_tiers.latest_tier_paths()))
        halves = {path for half in _tiers.LATEST_TIER_HALVES for path in _tiers.latest_tier_half(half)}
        self.assertEqual(halves & pins, set())
        self.assertEqual(halves | pins, {path for path in _tiers.latest_tier_paths() if _tiers.is_unit_tier(path)})
        run = str(step(('unit-tests.yml', 'test'), 'Run unit tests')['run'])
        self.assertIn(_tiers.LATEST_HALF_SELECTOR, run)
        self.assertIn(_tiers.LATEST_TIER_SELECTOR, run)


class TestTheDocsSayIt(unittest.TestCase):
    """The workflows page's *Project Pins* section, phrase by phrase."""

    def setUp(self) -> None:
        text = DOC.read_text(encoding='utf-8')
        self.section = ' '.join(text.split('\nProject Pins\n------------\n', 1)[1].split('\n----', 1)[0]
                                .replace('`', '').split())

    def assert_says(self, phrase: 'str') -> None:
        """Fail naming ``phrase`` unless the section says it, both flattened and with backticks dropped."""
        if ' '.join(phrase.replace('`', '').split()) not in self.section:
            self.fail(f'the Project Pins section does not say {phrase!r}')

    def test_the_workflows_page_has_the_rule_and_the_job(self) -> None:
        """#4349: where the pins run, what decides, and which jobs run them."""
        for phrase in ('The *project pins* run on ``latest`` alone, in ``project-tests`` rather than on each leg',
                       '#1954', '``is_project_pin()`` in :file:`tests/_tiers.py` decides',
                       "``project-tests`` runs the pins under pytest, with ``test``'s flags, on ``latest``",
                       '``required-checks`` needs it',
                       'Every ``test``, ``test-ktlo`` and ``experimental`` leg passes each pin as an ``--ignore``',
                       'what ``project_pin_paths()`` prints',
                       "Under ``gate-only``, ``gate``'s full suite runs the pins with everything else",
                       "``unittest-ordering``'s ``project`` cells keep them"):
            with self.subTest(phrase=phrase):
                self.assert_says(phrase)

    def test_the_workflows_page_says_which_computed_targets_import(self) -> None:
        """As ``_COMPUTED_IMPORTS`` in :file:`tests/_tiers.py` holds (#4340)."""
        self.assertEqual(_tiers._COMPUTED_IMPORTS, frozenset({'import_module', '__import__', 'run_module'}))
        for phrase in ('A computed ``importlib.import_module``, ``__import__`` or ``runpy.run_module`` argument',
                       'a computed ``patch`` or ``find_spec`` target does not'):
            with self.subTest(phrase=phrase):
                self.assert_says(phrase)


if __name__ == '__main__':
    unittest.main()
