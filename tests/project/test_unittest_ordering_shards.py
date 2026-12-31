# -*- coding: utf-8 -*-
"""Tests that the ``unittest-ordering`` matrix shards ``protocols`` and ``project`` without losing a module.

#1029: unsharded, the ``protocols`` cell of ``unittest-ordering`` measured 30.4
minutes against the job's ``timeout-minutes: 45`` while every sibling leg stayed
under about 6.2 minutes, so the cell is split into sub-legs. Splitting has one way
to go quietly wrong, which is what this module pins: a module that falls between
two shards is never run by that job again, and nothing fails to say so -- the
job stays green while covering less. The assertions are therefore over the
*union*, not over the current list of names:

* the shards' module sets are disjoint and together equal the unsharded
  ``protocols`` leg, so a new ``tests/protocols/<dir>/`` is either inside a
  shard or fails here;
* #2254: the ``project`` cells cut that flat directory at module names, a
  ``--part`` per cell, all read from :data:`run_unittest_leg.SHARD_BOUNDARIES`,
  so they too are disjoint and together equal the unsharded leg, a module added
  later included; ``project-tests``' docs-only cells run the same parts (#2916),
  and its code-diff cells halve the pins at :data:`tests._tiers.PROJECT_BOUNDARY`
  (#2798), and no two of :data:`HEAVY_PROJECT_MODULES` share a part (#4415). The
  rest of ``protocols``, everything but ``protocols/internet``, is cut at its own
  entry there (#2913), every part leaving out the same subdirectory, and
  ``protocols/internet`` at another (#3464);
* every other matrix cell is a bare direct child of ``tests/`` with no
  ``--exclude`` or boundary, i.e. runs that whole directory;
* every ``tests/`` subdirectory holding a test module is a leg, except the
  :data:`NOT_LEGS` names, each left out for the reason the workflow comment
  gives (#2115: a directory such as ``corekit`` left out, with nothing to say so);
* #981, #3148: a root module that reads the module table runs in every cell, and
  every other root module in one cell of each job.

The workflow is read with a small hand-rolled scan rather than :mod:`yaml`,
which comes only with the ``test`` extra of :file:`pyproject.toml`; the same split
:file:`tests/project/test_workflow_apt_timeouts.py` uses.

"""

from __future__ import annotations

import io
import json
import pathlib
import re
import sys
import tempfile
import unittest
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'unit-tests.yml'

if str(ROOT / 'util') not in sys.path:
    sys.path.insert(0, str(ROOT / 'util'))

import run_unittest_leg as leg  # noqa: E402  pylint: disable=wrong-import-position

from tests import _tiers  # noqa: E402  pylint: disable=wrong-import-position

#: ``tests/`` subdirectories deliberately not in the matrix, each for the reason
#: the ``unittest-ordering`` comment in the workflow records (#2115).
NOT_LEGS = {
    # fixture-dependent tier only, run under pytest by ``integration``
    'integration',
}

#: The legs the matrix shards, each into cells that must partition it.
SHARDED = ('protocols', 'project')
#: The legs cut at their :data:`run_unittest_leg.SHARD_BOUNDARIES` names, a ``--part`` per
#: cell (#2254, #2913, #3464).
CUT = ('protocols', 'protocols/internet', 'project')
#: The slowest module of each ``project`` part but the first, on the ``--verbose`` logs
#: the cuts were chosen from (#4245, #4415), so no two may share a part: a name dropped
#: from :data:`run_unittest_leg.SHARD_BOUNDARIES`, or moved past one, puts two back in one
#: cell, as #4415 found part 2 to be the one gates module these three were, and part 4
#: to hold the pypy and sweeps modules together.
HEAVY_PROJECT_MODULES = (
    'tests.project.test_dependency_gates_745_a_coverage',
    'tests.project.test_dependency_gates_745_b_scan',
    'tests.project.test_dependency_gates_745_c_selection',
    'tests.project.test_pypy_worker_memory_2005',
    'tests.project.test_sweeps_on_latest_only_1732',
    'tests.project.test_graalpy_shards_1963',
    'tests.project.test_whole_suite_on_latest_1958',
)


def _test_directories() -> 'set[str]':
    """Every direct child of ``tests/`` that holds a ``test_*.py`` module."""
    return {path.name for path in leg.TESTS_ROOT.iterdir()
            if path.is_dir() and next(path.rglob('test_*.py'), None) is not None}


def _top(name: 'str') -> 'str':
    """The direct child of ``tests/`` a leg name lies in."""
    return name.split('/', 1)[0]


def _job(name: 'str') -> 'str':
    """The comment-stripped text of workflow job ``name``."""
    lines = []
    inside = False
    for raw in WORKFLOW.read_text(encoding='utf-8').splitlines():
        code = raw.split('#', 1)[0].rstrip()
        if re.match(rf'  {re.escape(name)}:\s*$', code):
            inside = True
        elif inside and re.match(r'  \S', code):
            break
        elif inside:
            lines.append(code)
    return '\n'.join(lines)


def _boundary(name: 'str', flags: 'str') -> 'dict[str, str]':
    """:func:`run_unittest_leg.leg_modules`'s ``before``/``start`` for a cell's or step's flags."""
    boundary = {'before' if flag == 'before' else 'start': value
                for flag, value in re.findall(r'--(before|from)\s+(\S+)', flags)}
    for part in _parts(flags):
        boundary.update(leg.part_bounds(name, int(part)))
    return boundary


def _parts(flags: 'str') -> 'list[str]':
    return re.findall(r'--part\s+(\S+)', flags)


def _matrix() -> 'list[tuple[str, list[str], dict[str, str]]]':
    """``(leg, exclude, boundary)`` for every cell of the ``unittest-ordering`` matrix.

    ``boundary`` maps the cell's ``--part``, ``--before`` and ``--from`` to
    :func:`run_unittest_leg.leg_modules`'s ``before`` and ``start``.

    """
    text = _job('unittest-ordering')

    matrix = text.split('matrix:', 1)[1].split('steps:', 1)[0]
    plain, _, extra = matrix.partition('include:')
    cells = [(name, [], {}) for name in re.findall(r'^\s+- (\S+)\s*$', plain.split('leg:', 1)[1], re.M)]
    for block in re.split(r'^\s+- (?=leg:)', extra, flags=re.M)[1:]:
        name = re.search(r'leg:\s*(\S+)', block).group(1)
        flags = re.search(r'exclude:\s*"?([^"\n]*)"?', block)
        shard = re.search(r'shard:\s*"?([^"\n]*)"?', block)
        boundary = _boundary(name, shard.group(1) if shard else '')
        cells.append((name, re.findall(r'--exclude\s+(\S+)', flags.group(1)) if flags else [], boundary))
    return cells


def _project_tests_matrix(docs_only: 'bool') -> 'dict[str, list[int]]':
    """The ``project-tests`` matrix on a docs-only diff or on any other (#2798, #2916).

    Read off the job's one ``fromJSON`` of the two literals;
    :mod:`tests.project.test_light_pull_requests_2243` evaluates it as GitHub does.

    """
    found = re.findall(r"^\s+matrix:\s*\$\{\{ fromJSON\(needs\.changes\.outputs\.code == 'false' && "
                       r"'([^']*)' \|\| '([^']*)'\) \}\}\s*$", _job('project-tests'), re.M)
    if len(found) != 1:
        raise AssertionError(f'expected one fromJSON matrix in project-tests, found {len(found)}')
    return json.loads(found[0][0 if docs_only else 1])


def _modules(name: 'str', exclude: 'list[str]', boundary: 'dict[str, str]') -> 'tuple[str, ...]':
    """What the cell ``(name, exclude, boundary)`` runs from its own directory."""
    return leg.leg_modules(name, exclude, **boundary)


class TestShardedProtocolsLeg(unittest.TestCase):

    def test_shards_partition_the_unsharded_leg(self):
        """#1029 for ``protocols``, #2254 for ``project``."""
        for top in SHARDED:
            with self.subTest(leg=top):
                shards = [_modules(*cell) for cell in _matrix() if _top(cell[0]) == top]
                self.assertGreater(len(shards), 1, f'{top} runs as a single cell')

                flat = [module for shard in shards for module in shard]
                self.assertEqual(len(flat), len(set(flat)), 'a module runs in two shards')
                self.assertEqual(set(flat), set(leg.leg_modules(top)),
                                 f'a tests/{top} module falls between shards')

    def test_each_sharded_leg_cuts_at_its_names(self):
        """#2254, #2913: a ``--part`` per cell, each of the leg's parts once, cut at its
        ascending :data:`SHARD_BOUNDARIES` names, so any module name, one added later
        included, sorts into exactly one cell. The rest of ``protocols`` is cut the same
        way, every part leaving out ``protocols/internet``, and #3464 ``protocols/internet``
        at an entry of its own."""
        text = _job('unittest-ordering')
        self.assertEqual(sorted(leg.SHARD_BOUNDARIES), sorted(CUT))
        self.assertEqual(sorted(part for flags in re.findall(r'shard:\s*([^\n]*)', text)
                                for part in _parts(flags)),
                         sorted(str(part) for top in CUT
                                for part in range(1, len(leg.SHARD_BOUNDARIES[top]) + 2)))
        for top in CUT:
            with self.subTest(leg=top):
                edges = leg.SHARD_BOUNDARIES[top]
                self.assertEqual(list(edges), sorted(set(edges)), f'the {top} names are not ascending')
                cells = [(exclude, boundary) for name, exclude, boundary in _matrix()
                         if name == top and boundary]
                boundaries = [boundary for _, boundary in cells]
                self.assertEqual(len(boundaries), len(edges) + 1, f'{top} runs a cell per part')
                self.assertEqual({value for b in boundaries for value in b.values()}, set(edges),
                                 f'the {top} cells cut at {boundaries}, not all at '
                                 f"SHARD_BOUNDARIES' {edges!r}")
                self.assertEqual(len({tuple(exclude) for exclude, _ in cells}), 1,
                                 f'the {top} parts leave out different subdirectories')
                keys = ['aaa/test_new.py', 'test_aaa_new.py', 'test_zzz_new.py', 'zzz/test_new.py']
                keys += [key for edge in edges for key in (edge, f'{edge}.py')]
                for key in keys:
                    with self.subTest(key=key):
                        hits = [b for b in boundaries
                                if ('before' not in b or key < b['before']) and key >= b.get('start', '')]
                        self.assertEqual(len(hits), 1)

    def test_the_heaviest_project_modules_run_in_different_parts(self):
        """#4245, #4415: each :data:`HEAVY_PROJECT_MODULES` module runs in a ``project``
        part none of the others runs in, so a cut that kept two apart cannot be lost."""
        parts = {module: part for part in range(1, len(leg.SHARD_BOUNDARIES['project']) + 2)
                 for module in leg.leg_modules('project', **leg.part_bounds('project', part))}
        for module in HEAVY_PROJECT_MODULES:
            with self.subTest(module=module):
                self.assertTrue(module in parts, f'stale HEAVY_PROJECT_MODULES entry: {module}')
        held: 'dict[int, list[str]]' = {}
        for module in HEAVY_PROJECT_MODULES:
            if module in parts:
                held.setdefault(parts[module], []).append(module)
        self.assertEqual({part: names for part, names in held.items() if len(names) > 1}, {},
                         'two heavy tests/project modules share a part')

    def test_project_tests_cuts_the_leg_where_the_ordering_cells_do(self):
        """#2916: on a docs-only diff each ``project-tests`` cell runs a ``--part`` of the
        leg, so its cells run the ``unittest-ordering`` ``project`` cells' parts, cut at
        the same :data:`SHARD_BOUNDARIES` names, and between them the whole leg, once."""
        runs = re.findall(r'run_unittest_leg\.py\s+project\b([^\n]*)', _job('project-tests'))
        self.assertEqual(len(runs), 1, 'one step runs the leg, a part per cell')
        self.assertIn('--part "$PART"', runs[0])
        self.assertIn('PART: ${{ matrix.part }}', _job('project-tests'))
        self.assertNotRegex(runs[0], r'--(?:half|before|from)\b')
        cells = _project_tests_matrix(docs_only=True)
        self.assertEqual(cells, {'part': list(range(1, len(leg.SHARD_BOUNDARIES['project']) + 2))})
        steps = [leg.leg_modules('project', **_boundary('project', runs[0].replace('"$PART"', str(part))))
                 for part in cells['part']]
        self.assertTrue(all(steps), 'a cell runs no tests/project module')
        self.assertEqual(sorted(steps), sorted(_modules(*cell) for cell in _matrix() if cell[0] == 'project'),
                         'project-tests and unittest-ordering cut tests/project in different places')
        flat = [module for part in steps for module in part]
        self.assertEqual(len(flat), len(set(flat)), 'a module runs in two cells')
        self.assertEqual(sorted(flat), sorted(leg.leg_modules('project')))

    def test_project_tests_cells_partition_the_pins(self):
        """#2798: on any other diff each cell runs the pins on its side of
        :data:`tests._tiers.PROJECT_BOUNDARY`, and between them every pin, once, a pin
        added later included. The one home of that check (#3148)."""
        self.assertIn(f'{_tiers.PROJECT_PIN_HALF_SELECTOR} "$HALF"', _job('project-tests'))
        self.assertIn('HALF: ${{ matrix.half }}', _job('project-tests'))
        cells = _project_tests_matrix(docs_only=False)
        self.assertEqual(cells, {'half': list(_tiers.PROJECT_HALVES)})
        pins = [_tiers.project_pin_half(half) for half in cells['half']]
        self.assertTrue(all(pins), 'a cell runs no pin')
        flat = [pin for half in pins for pin in half]
        self.assertEqual(len(flat), len(set(flat)), 'a pin runs in two cells')
        self.assertEqual(sorted(flat), list(_tiers.project_pin_paths()), 'a pin falls between cells')
        sides = [{'before': _tiers.PROJECT_BOUNDARY}, {'start': _tiers.PROJECT_BOUNDARY}]
        for half, chosen, side in zip(cells['half'], pins, sides):
            with self.subTest(half=half):
                self.assertLessEqual({pin[:-len('.py')].replace('/', '.') for pin in chosen},
                                     set(leg.leg_modules('project', **side)))
        with self.assertRaises(ValueError):
            _tiers.project_pin_half(3)

    def test_every_other_cell_is_a_plain_direct_child(self):
        others = [cell for cell in _matrix() if _top(cell[0]) not in SHARDED]
        self.assertEqual(sorted(name for name, _, _ in others),
                         sorted(_test_directories() - NOT_LEGS - set(SHARDED)))
        for name, exclude, boundary in others:
            self.assertEqual(exclude, [], name)
            self.assertEqual(boundary, {}, name)
            self.assertEqual(leg.leg_modules(name),
                             leg.leg_modules(name, ()), name)

    def test_every_tests_subdirectory_is_a_leg(self):
        """#2115: a ``tests/`` subdirectory left out of the matrix is never run
        under plain unittest, and the job stays green while covering less."""
        covered = {_top(name) for name, _, _ in _matrix()}
        self.assertEqual(sorted(_test_directories() - NOT_LEGS - covered), [],
                         'a tests/ subdirectory is missing from unittest-ordering')

    def test_every_exception_is_real_and_still_left_out(self):
        covered = {_top(name) for name, _, _ in _matrix()}
        for name in sorted(NOT_LEGS):
            with self.subTest(name=name):
                self.assertIn(name, _test_directories(), 'stale NOT_LEGS entry')
                self.assertNotIn(name, covered, 'a leg now, so drop it from NOT_LEGS')

    def test_integration_has_no_unit_tier_module(self):
        """The reason ``integration`` is not a leg: the leg would run only the
        root-level modules."""
        self.assertEqual(leg.leg_modules('integration'), ())

    def test_no_shard_is_empty(self):
        for cell in _matrix():
            self.assertTrue(_modules(*cell), cell[0])


class TestTheRootModules(unittest.TestCase):
    """#981, #3148: which root modules each cell runs after its own."""

    def test_each_runs_in_every_cell_or_in_one(self):
        """A root module :func:`run_unittest_leg.reads_module_table` accepts runs in every
        cell of ``unittest-ordering``, and of ``project-tests``' docs-only matrix; any
        other runs in one of each, as the owner ruled on #3148."""
        every = set(leg.ordering_root_modules())
        self.assertIn('tests.test_base_class_contract', every)  # #981's reproduction
        self.assertLess(every, set(leg.root_modules()))
        runs = re.findall(r'run_unittest_leg\.py\s+project\b([^\n]*)', _job('project-tests'))
        self.assertEqual(len(runs), 1)
        jobs = {
            'unittest-ordering': [leg.cell_root_modules(name, boundary.get('start'))
                                  for name, _, boundary in _matrix()],
            'project-tests': [leg.cell_root_modules('project', _boundary(
                'project', runs[0].replace('"$PART"', str(part))).get('start'))
                for part in _project_tests_matrix(docs_only=True)['part']],
        }
        for job, cells in jobs.items():
            for module in leg.root_modules():
                with self.subTest(job=job, module=module):
                    self.assertEqual(sum(module in cell for cell in cells),
                                     len(cells) if module in every else 1)
        self.assertEqual(leg.cell_root_modules('cli'), leg.ordering_root_modules())
        self.assertEqual(leg.cell_root_modules(leg.ROOT_LEG), leg.root_modules())

    def test_a_module_that_can_be_desynced_is_seen(self):
        cases = {
            'pcapkit at the top level': ('from pcapkit.foundation.extraction import Extractor\n', True),
            'import pcapkit': ('import pcapkit.protocols\n', True),
            'the module table': ('import sys\nNAMES = sorted(sys.modules)\n', True),
            'import_module': ('import importlib\ndef test():\n    importlib.import_module("pcapkit")\n', True),
            'reload, bare': ('from importlib import reload\ndef test(module):\n    reload(module)\n', True),
            'unparsable': ('def broken(:\n', True),
            # Aliases, and a top-level import under `try:` or `if:`.
            'sys under an alias': ('import sys as _sys\nNAMES = sorted(_sys.modules)\n', True),
            'the table taken from sys': ('from sys import modules\n', True),
            'import_module under an alias': ('from importlib import import_module as im\ndef test():\n    im("x")\n', True),
            'reload under an alias': ('from importlib import reload as rl\ndef test(module):\n    rl(module)\n', True),
            '__import__': ('def test():\n    __import__("pcapkit")\n', True),
            'pcapkit in a top-level try': ('try:\n    import pcapkit\nexcept ImportError:\n    pcapkit = None\n', True),
            'pcapkit in a top-level if': ('import os\nif os.name != "nt":\n    from pcapkit.protocols import Raw\n', True),
            'pcapkit for the type checker': ('from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n'
                                             '    from pcapkit.protocols import Raw\n', False),
            'pcapkit inside a test': ('def test():\n    from pcapkit.corekit.infoclass import Info\n', False),
            'named in a string': ('SOURCE = "import pcapkit; sys.modules"\n', False),
            'text alone': ('import ast\nTREE = ast.parse("x")\n', False),
        }
        for label, (source, expected) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix='pcapkit-root-module-') as temp:
                path = pathlib.Path(temp, 'test_probe.py')
                path.write_text(source, encoding='utf-8')
                self.assertIs(leg.reads_module_table(path), expected)


class TestLegModulesSubpath(unittest.TestCase):

    def test_subpath_is_a_subset_of_its_parent(self):
        sub = leg.leg_modules('protocols/internet')
        self.assertTrue(sub)
        self.assertTrue(set(sub) <= set(leg.leg_modules('protocols')))
        self.assertTrue(all(m.startswith('tests.protocols.internet.') for m in sub))

    def test_exclude_removes_only_that_subtree(self):
        full = leg.leg_modules('protocols')
        rest = leg.leg_modules('protocols', ['protocols/internet'])
        self.assertEqual(set(full) - set(rest), set(leg.leg_modules('protocols/internet')))
        self.assertEqual([m for m in full if m in rest], list(rest), 'order changed')

    def test_before_and_from_split_at_one_name(self):
        """#2254: the two sides of a cut are the leg, in order, with the boundary module in the second."""
        full = leg.leg_modules('project')
        edge = full[len(full) // 2].rsplit('.', 1)[1]
        low = leg.leg_modules('project', before=edge)
        high = leg.leg_modules('project', start=edge)
        self.assertTrue(low and high)
        self.assertEqual(low + high, full)
        self.assertEqual(high[0], f'tests.project.{edge}')
        self.assertEqual(leg.leg_modules('project', before=edge, start=edge), ())

    def test_a_part_is_cut_at_shard_boundaries(self):
        """#2913: part 1 runs before the first name, each later part from its
        predecessor's name to its own, and the last from the last name on."""
        for directory, edges in leg.SHARD_BOUNDARIES.items():
            with self.subTest(directory=directory):
                parts = [leg.part_bounds(directory, part) for part in range(1, len(edges) + 2)]
                self.assertEqual(parts[0], {'before': edges[0]})
                for index in range(1, len(edges)):
                    self.assertEqual(parts[index], {'start': edges[index - 1], 'before': edges[index]})
                self.assertEqual(parts[-1], {'start': edges[-1]})
                for part in (0, len(edges) + 2):
                    with self.subTest(part=part), self.assertRaises(SystemExit):
                        leg.part_bounds(directory, part)
        with self.assertRaises(SystemExit):
            leg.part_bounds('cli', 1)

    def test_a_named_cut_and_another_cut_are_refused_together(self):
        for argv, message in ((['project', '--part', '2', '--before', 'test_z'], '--part sets the boundary'),
                              (['project', '--part', '1', '--from', 'test_a'], '--part sets the boundary'),
                              (['project', '--part', str(len(leg.SHARD_BOUNDARIES['project']) + 2)], 'has parts 1 to')):
            with self.subTest(argv=argv), \
                    unittest.mock.patch('sys.stderr', new_callable=io.StringIO) as err, \
                    self.assertRaises(SystemExit) as caught:
                leg.main(argv)
            self.assertIn(message, err.getvalue() + str(caught.exception.code))

    def test_the_tally_names_the_cut(self):
        """The leg's closing line says which side ran, as it does for ``--exclude``."""
        first, second = leg.SHARD_BOUNDARIES['project'][:2]
        for argv, expected in ((['project', '--part', '1'], f'(before {first}) + '),
                               (['project', '--part', '2'], f'(from {first}) (before {second}) + ')):
            with self.subTest(argv=argv), \
                    unittest.mock.patch.object(leg, 'build_suite', return_value=unittest.TestSuite()), \
                    unittest.mock.patch('sys.stdout', new_callable=io.StringIO) as out, \
                    unittest.mock.patch('sys.stderr', new_callable=io.StringIO):
                self.assertEqual(leg.main([*argv, '--stall-dump', '0']), 0)
            self.assertIn(f'tests/project {expected}', out.getvalue())

    def test_exclude_must_be_inside_the_leg(self):
        with self.assertRaises(SystemExit):
            leg.leg_modules('protocols', ['const'])
        with self.assertRaises(SystemExit):
            leg.leg_modules('protocols', ['protocols/no_such_dir'])

    def test_leg_must_stay_inside_tests(self):
        for bad in ('no_such_dir', '..', '../pcapkit', '.'):
            with self.assertRaises(SystemExit, msg=bad):
                leg.leg_modules(bad)


if __name__ == '__main__':
    unittest.main()
