# -*- coding: utf-8 -*-
"""#1732 and #1958: the ``LATEST`` test tier runs on ``latest`` alone.

The owner ruled on #1732 that a subset will do, and that the round-trip sweeps need
run only on the latest version. #1958 makes that subset a test tier rather than a
name glob: :func:`tests._tiers.module_tier` puts each module in ``ALL`` or
``LATEST``, by its own ``__tier__`` or by the rule, and the owner's rulings there
keep the hand-picked round trips on every leg and send only the real sweeps, with
the modules whose answer no interpreter changes, to ``latest``.

So ``test``'s ``Run unit tests`` step passes each module
:func:`~tests._tiers.latest_tier_paths` prints as an ``--ignore`` on every leg,
``latest``'s too, as ``experimental``'s does on each of its legs. ``test-latest-tier``
runs the tier by the same step on ``latest``, each cell the half
:func:`~tests._tiers.latest_tier_half` prints, less the project pins (#1954, #2751);
the coverage legs together measure the whole unit tier less the pins.
``integration`` does the same with the fixture tier: off ``latest``, its
``Run full test suite`` asks for :func:`~tests._tiers.fixture_tier_paths`'s ``ALL``
part, and ``pypcap-parity``, none of whose legs is ``latest``, asks for it on each
(:class:`TestTheIntegrationSubset`).

:class:`TestTheStepSelectsByLeg` runs the step's script on each leg the tier file
gives each job, with a ``python`` on ``PATH`` that records its arguments, so what is
checked is the selection bash builds, not what the text appears to say.
:mod:`tests.project.test_latest_ignores_by_pytest_1732` asks pytest itself what those
ignores leave out, in a module of its own: its child pytest imports :mod:`pcapkit`,
and this module imports nothing that does, so it is a project pin (#1954).
:class:`TestEveryXdistRunCountsLogicalCPUs` holds every xdist run in the
workflows but GraalPy's to ``-n logical`` (#2573).

The owner's second ruling on #1732, option 2: nothing waits on the experimental
legs, which with the caps GraalPy needs run for up to two hours. A job of
unit-tests.yml would hold its run in progress, and with it every ``workflow_run``
consumer of "Unit Tests", so they are a workflow of their own, experimental.yml
(:class:`TestTheExperimentalLegsAreAWorkflowOfTheirOwn`).

"""

from __future__ import annotations

import copy
import os
import pathlib
import re
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests import _tiers
from tests._support import bash_argv, scale_timeout
from tests.project.test_graalpy_shards_1963 import rest_ignores
from tests.project.test_python_matrix_tiers_1633 import REQUIRED, is_experimental, job, legs, workflow
from tests.project.test_python_versions_1660 import EXPERIMENTAL_TEMPLATE, ROOT, live_outputs, prose, render, workflows
from tests.project.test_release_gates import NULL, evaluate_expression

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): checks the workflows' tier selections.
__tier__ = 'LATEST'

#: The jobs and step that run the unit tier: ``test``, and the experimental legs' own (#1732).
JOB = ('unit-tests.yml', 'test')
EXPERIMENTAL = ('experimental.yml', 'experimental')
#: #2751: the ``LATEST`` tier's own job, which runs ``test``'s steps by YAML alias.
LATEST_TIER = ('unit-tests.yml', 'test-latest-tier')
STEP = 'Run unit tests'
#: The jobs and step that run the fixture tier, which the tiers cover too (#1732, #1958).
INTEGRATION = ('unit-tests.yml', 'integration')
PARITY = ('unit-tests.yml', 'pypcap-parity')
INTEGRATION_STEP = 'Run full test suite'
#: Every workflow that waits on "Unit Tests" completing, with ``workflow_run``.
CONSUMERS = ('coverage-comment.yml', 'deploy-pages.yml', 'cron-vendor.yml', 'cron-conda.yml')
#: The workflows that wait on "Experimental Tests" completing: to post its report alone (#2030), and to
#: re-run a leg that got no runner (#4203).
REPORTERS = ('ci-reports.yml', 'experimental-rerun.yml')
#: Each job's ``timeout-minutes``, and its capped steps', by ``id``: ``test``'s are
#: main's, with a KTLO leg's tests (#3479), setup and install (#3480) capped less, ``experimental``'s
#: are sized for a part of GraalPy's leg (#3320: about 1.5 times its slowest part, in job 141973529065,
#: with #3297's extra runs estimated).
#: The watcher's interpreter and its requests are capped too (#1938).
KTLO_TESTS_CAP = '${{ matrix.ktlo && 40 || 45 }}'
KTLO_STEP_CAPS = {'python': '${{ matrix.ktlo && 1 || 45 }}', 'install': '${{ matrix.ktlo && 3 || 45 }}',
                  'tests': KTLO_TESTS_CAP}
CAPS = {JOB: (45, KTLO_STEP_CAPS), LATEST_TIER: (45, KTLO_STEP_CAPS),
        EXPERIMENTAL: (170, {'python': 5, 'install': 10, 'watcher-python': 1, 'watcher': 1, 'tests': 150})}
#: A pytest-xdist worker count on a command line: ``-n X``, ``-nX``, ``--numprocesses X`` or
#: ``--numprocesses=X``, with or without ``--dist`` after it.
WORKERS_FLAG = re.compile(r'(?<![\w-])(?:--numprocesses(?:=|\s+)|-n\s*)(?P<value>[^\s;|&]+)')
#: What ``-n auto`` and ``-n logical`` resolve to wherever it is set, as pytest-xdist's
#: ``pytest_xdist_auto_num_workers`` reads it first.
XDIST_ENV = 'PYTEST_XDIST_AUTO_NUM_WORKERS'
#: The unit tier's own flags, which every leg passes.
TIER_FLAGS = ('--ignore=tests/integration', '--ignore-glob=*_runtime.py', '--ignore-glob=*_regression.py')
#: A ``python`` that appends each argument on a line of ``$ARGS_FILE``, then an
#: :data:`END` line, and hands a ``-c`` to the real one, which is how the steps ask
#: tests/_tiers.py. util/cap_file_size.py's command it execs, as the script does, with
#: no real interpreter: under the coverage leg one would be measured, be logged as a
#: second ``coverage run --rcfile`` controller, and exec before saving, which fails the
#: #1387 guard (#1969). A PyPy leg runs pytest more than once (#2005), so each run is
#: recorded rather than the last, and util/pytest_shards.py, which starts them there,
#: runs on the real one too.
STUB = ('#!/bin/sh\ncase "$1" in -c|util/pytest_shards.py) exec "$REAL_PYTHON" "$@";; '
        'util/cap_file_size.py) shift; exec "$@";; esac\n'
        'printf \'%s\\n\' "$@" \'<end>\' >> "$ARGS_FILE"\n')
#: The line :data:`STUB` writes after each run's arguments.
END = '<end>'
#: ``$RUNNER_TEMP``, which only names the JUnit file here, so one value for every leg.
RUNNER_TEMP = '/home/runner/work/_temp'


def step(where: 'tuple[str, str]' = JOB) -> 'dict[str, Any]':
    name = STEP if where in (JOB, EXPERIMENTAL, LATEST_TIER) else INTEGRATION_STEP
    found = [entry for entry in job(*where)['steps'] if entry.get('name') == name]
    if len(found) != 1:
        raise AssertionError(f'expected one {name!r} step in {where}, found {len(found)}')
    return found[0]


def stringify(value: 'object') -> 'str':
    """``value`` as an ``env:`` entry holds it."""
    if value is NULL or value is None:
        return ''
    if isinstance(value, bool):
        return 'true' if value else 'false'
    return str(value)


def step_env(leg: 'dict[str, Any]', where: 'tuple[str, str]' = JOB) -> 'dict[str, str]':
    """The step's ``env:`` on ``leg``, ``needs`` read from the tier file."""
    # #1938: experimental's tests step reads the token and the watcher's interpreter, unwatched here.
    # #1958: and the LATEST tier its own step lists, as that step prints it.
    context = {'matrix': leg, 'needs': {'python-versions': {'outputs': live_outputs()}}, 'github': {'token': ''},
               'steps': {'watcher': {'outcome': 'skipped'}, 'watcher-python': {'outputs': {'python-path': ''}},
                         'tier': {'outputs': {'paths': ' '.join(_tiers.latest_tier_paths())}}}}
    return {key: re.sub(r'\$\{\{.*?\}\}', lambda match: stringify(evaluate_expression(match.group(0), context)),
                        str(value))
            for key, value in (step(where).get('env') or {}).items()}


def run_step(leg: 'dict[str, Any]', where: 'tuple[str, str]' = JOB, script: 'Optional[str]' = None) -> 'list[str]':
    """The arguments the step of job ``where`` hands ``python`` on ``leg``, which runs it once."""
    runs = run_step_each(leg, where, script)
    if len(runs) != 1:
        raise AssertionError(f'the step ran python {len(runs)} times on {leg}, not once')
    return runs[0]


def run_step_each(leg: 'dict[str, Any]', where: 'tuple[str, str]' = JOB,
                  script: 'Optional[str]' = None) -> 'list[list[str]]':
    """The arguments of each run of ``python`` by the step of job ``where`` on ``leg``, in order;
    ``script`` replaces its ``run:``."""
    with tempfile.TemporaryDirectory() as temp:
        stub = pathlib.Path(temp, 'python')
        stub.write_text(STUB, encoding='utf-8')
        stub.chmod(0o755)
        # #1740: experimental's tests step probes `sudo -n systemd-run`, which fails here, as it
        # would where no scope can start, so the tests run uncapped: no scope on this machine.
        sudo = pathlib.Path(temp, 'sudo')
        sudo.write_text('#!/bin/sh\nexit 1\n', encoding='utf-8')
        sudo.chmod(0o755)
        # A directory for the files that step writes, named RUNNER_TEMP in what is returned.
        runner_temp = pathlib.Path(temp, '_temp')
        runner_temp.mkdir()
        record = pathlib.Path(temp, 'args')
        env = dict(os.environ, **step_env(leg, where), ARGS_FILE=str(record), RUNNER_TEMP=str(runner_temp),
                   REAL_PYTHON=sys.executable, PATH=temp + os.pathsep + os.environ.get('PATH', ''))
        env.setdefault('ANNOTATION_LEVEL', 'error')
        env.pop('PYTHONSAFEPATH', None)  # the runner sets none, and it would hide tests/ from `-c`
        # From the root, as the runner runs it: the steps import tests/_tiers.py.
        result = subprocess.run(bash_argv('-e', '-c', script or step(where)['run']), env=env,  # nosec B603 B607
                                cwd=ROOT, capture_output=True, text=True, check=False, timeout=scale_timeout(120))
        if result.returncode:
            raise AssertionError(f'the step failed on {leg}: {result.stdout[-2000:]}{result.stderr[-2000:]}')
        runs, run = [], []  # type: list[list[str]], list[str]
        for arg in record.read_text(encoding='utf-8').splitlines():
            if arg == END:
                runs.append(run)
                run = []
            else:
                run.append(arg.replace(str(runner_temp), RUNNER_TEMP))
        return runs


#: #2899: what ends a part of the shards, util/pytest_shards.py's ``PART_BREAK``.
PART_BREAK = '|'


def shards(leg: 'dict[str, Any]') -> 'list[str]':
    """#2005: the directories the ``test`` step runs on their own on ``leg``, before the rest,
    with :data:`PART_BREAK` where a part ends (#2899)."""
    return step_env(leg).get('SHARDS', '').split()


def leg_shards(leg: 'dict[str, Any]') -> 'tuple[list[str], list[str], bool]':
    """Every shard of ``leg``'s step, those its ``part`` runs, and whether it runs the rest (#2899)."""
    groups = [[]]  # type: list[list[str]]
    for shard in shards(leg):
        if shard == PART_BREAK:
            groups.append([])
        else:
            groups[-1].append(shard)
    every = [shard for group in groups for shard in group]
    part = leg.get('part')
    if not part:  # none, or test-latest-tier's empty one
        return every, every, True
    return every, groups[int(part) - 1], int(part) == len(groups)


def unsharded(leg: 'dict[str, Any]', runs: 'list[list[str]]') -> 'list[str]':
    """The arguments each of the ``test`` step's runs on ``leg`` shares, once each run's own are taken off.

    #2005: util/pytest_shards.py's run per directory :func:`shards` names adds its JUnit
    file, an ``--ignore`` of each earlier shard, and the directory, and the last run an
    ``--ignore`` of each. #2899: a leg's ``part`` makes only its part's runs, each as
    the whole leg would.

    """
    every, mine, rest_run = leg_shards(leg)
    if len(runs) != len(mine) + rest_run or not runs:
        raise AssertionError(f'{len(runs)} runs on {leg} for the shards {mine}, the rest {rest_run}')
    rest = [f'--ignore={shard}' for shard in every]
    owns = [[f'--junitxml={RUNNER_TEMP}/junit-{shard.replace("/", "-")}.xml', *rest[:every.index(shard)], shard]
            for shard in mine]
    if rest_run:
        common = runs[-1][:len(runs[-1]) - len(rest)]
        if runs[-1][len(common):] != rest:
            raise AssertionError(f'the last run on {leg} does not end by ignoring {every}: {runs[-1]}')
    else:
        common = runs[0][:len(runs[0]) - len(owns[0])]
    for shard, own, run in zip(mine, owns, runs):
        if run != common + own:
            raise AssertionError(f'the {shard} run on {leg} is not the others\' arguments and {own}: {run}')
    return common


def leg_name(leg: 'dict[str, Any]') -> 'str':
    """``leg``'s version, and its part where it has one (#2899)."""
    return str(leg['python-version']) + (f' (part {leg["part"]})' if leg.get('part') else '')


def pytest_args(argv: 'list[str]') -> 'list[str]':
    """The arguments after ``-m pytest``, under ``coverage run`` or not."""
    for index in range(len(argv) - 1):
        if argv[index:index + 2] == ['-m', 'pytest']:
            return argv[index + 2:]
    raise AssertionError(f'no `-m pytest` in {argv}')


@unittest.skipIf(shutil.which('sh') is None, 'the stub is a sh script')
class TestTheStubRunsNoRealInterpreterForTheCap(unittest.TestCase):
    """#1969: :data:`STUB` records the command util/cap_file_size.py caps without a real ``python``."""

    def test_the_coverage_command_is_recorded_without_the_real_interpreter(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            for name, text in (('python', STUB), ('real', '#!/bin/sh\necho "$@" >> "$REAL_LOG"\n')):
                path = pathlib.Path(temp, name)
                path.write_text(text, encoding='utf-8')
                path.chmod(0o755)
            record, real = pathlib.Path(temp, 'args'), pathlib.Path(temp, 'real.log')
            env = dict(os.environ, ARGS_FILE=str(record), REAL_PYTHON=str(pathlib.Path(temp, 'real')),
                       REAL_LOG=str(real), PATH=temp + os.pathsep + os.environ.get('PATH', ''))
            command = ['-m', 'coverage', 'run', '--rcfile=.github/coverage.toml', '-m', 'pytest', '-q']
            result = subprocess.run(['python', 'util/cap_file_size.py', 'python', *command], env=env,  # nosec B603 B607
                                    capture_output=True, text=True, check=False, timeout=scale_timeout(60))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(real.exists(), 'the real interpreter ran the capped coverage command')
            self.assertEqual(record.read_text(encoding='utf-8').splitlines(), [*command, END])


def rest_unsharded(leg: 'dict[str, Any]', where: 'tuple[str, str]', argv: 'list[str]') -> 'list[str]':
    """``argv`` less what util/pytest_shards.py's last run adds on a sharded leg (#1963), which it must end with.

    #3320: a GraalPy leg's part ends with its own last run, before the last part a shard's.

    """
    shards = step_env(leg, where).get('SHARDS', '')
    if not shards:
        return argv
    rest = rest_ignores(shards, leg.get('part'), f'--junitxml={RUNNER_TEMP}/junit.xml')
    if not rest or argv[-len(rest):] != rest:
        raise AssertionError(f'the last run on {leg} does not end with the ignores of {shards!r}: {argv[-60:]}')
    return argv[:-len(rest)]


def ignored(argv: 'list[str]') -> 'list[str]':
    """The modules the arguments ``--ignore``, less the unit tier's own flags."""
    return [arg.split('=', 1)[1] for arg in pytest_args(argv) if arg.startswith('--ignore=') and arg not in TIER_FLAGS]


def selected(argv: 'list[str]') -> 'list[str]':
    """The modules the arguments name for pytest to run, a ``test-latest-tier`` cell's half (#2751)."""
    return [arg for arg in pytest_args(argv) if not arg.startswith('-') and arg.endswith('.py')]


@unittest.skipIf(shutil.which('bash') is None, 'the step is a bash script')
class TestTheStepSelectsByLeg(unittest.TestCase):
    """Each leg of ``test``, ``test-latest-tier`` and ``experimental``, from the tier file, through the step's own script."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.latest = live_outputs()['latest']
        # #2005: a PyPy leg of `test` runs pytest once a shard, each with the arguments the others share;
        # #1963: GraalPy's `experimental` leg through util/pytest_shards.py, whose last run is the rest.
        # #2899: and each part of a PyPy leg is a leg of its own.
        cls.runs = {leg_name(leg): (leg, unsharded(leg, run_step_each(leg, where)) if where == JOB
                                    else rest_unsharded(leg, where, run_step_each(leg, where)[-1]))
                    for where in (JOB, EXPERIMENTAL) for leg in legs(*where)}
        assert len(cls.runs) == len(legs(*JOB)) + len(legs(*EXPERIMENTAL)), 'a version runs in both jobs'
        # #2751: each half of the LATEST tier, on `latest`, by the same step.
        cls.halves = {leg['half']: (leg, unsharded(leg, run_step_each(leg, LATEST_TIER))) for leg in legs(*LATEST_TIER)}

    #: The checks :meth:`test_each_leg_selects_by_tier` runs, each a subtest named
    #: after the test it was.
    CHECKS = ('only_latest_runs_the_latest_tier', 'latest_keeps_the_unit_tier_less_the_pins_under_coverage',
              'every_other_leg_runs_the_rest', 'every_test_leg_runs_a_worker_per_logical_cpu',
              'only_the_latest_tier_steals_work', 'a_step_that_ignores_the_pins_alone_off_latest_is_caught')

    def test_each_leg_selects_by_tier(self) -> None:
        """Every check, in one test: under ``--dist load`` each test of a class may run
        on a worker of its own, and each such worker runs :meth:`setUpClass`'s steps again."""
        for name in self.CHECKS:
            with self.subTest(f'test_{name}'):
                getattr(self, f'check_{name}')()

    def check_only_latest_runs_the_latest_tier(self) -> None:
        """Every leg of ``test``, ``latest``'s too, and of ``experimental`` ignores each ``LATEST`` module.

        #2751: ``test-latest-tier``'s cells, on ``latest``, run the tier less the project pins, a half each, by name.

        """
        self.assertIn(self.latest, self.runs)
        self.assertTrue(any(is_experimental(leg) for leg, _ in self.runs.values()))
        tier, pins = list(_tiers.latest_tier_paths()), list(_tiers.project_pin_paths())
        self.assertLess(set(pins), set(tier))
        for version, (_, argv) in self.runs.items():
            with self.subTest(python=version):
                self.assertEqual(ignored(argv), tier)
                self.assertEqual(selected(argv), [])
                self.assertFalse([arg for arg in argv if 'roundtrip' in arg and arg.startswith('--ignore-glob')])
        self.assertEqual(sorted(self.halves), [str(half) for half in _tiers.LATEST_TIER_HALVES])
        for half, (leg, argv) in self.halves.items():
            with self.subTest(half=half):
                self.assertEqual(leg['python-version'], self.latest)
                self.assertEqual(ignored(argv), [])
                self.assertEqual(selected(argv), list(_tiers.latest_tier_half(int(half))))

    def check_latest_keeps_the_unit_tier_less_the_pins_under_coverage(self) -> None:
        """Coverage is measured over the whole unit tier, less the project pins, which
        import no pcapkit and run in ``project-tests`` (#1954): #2751, ``test``'s ``latest`` leg over
        the ``ALL`` tier and each half of ``test-latest-tier`` over its part of the ``LATEST`` one."""
        covered = [self.runs[self.latest]] + [self.halves[half] for half in sorted(self.halves)]
        for leg, argv in covered:
            with self.subTest(leg=leg):
                self.assertIs(leg.get('coverage'), True)
                self.assertEqual(argv[:4], ['-m', 'coverage', 'run', '--rcfile=.github/coverage.toml'])
        tier, pins = set(_tiers.latest_tier_paths()), set(_tiers.project_pin_paths())
        self.assertTrue(pins)
        unit = [module for module in _tiers.suite_modules() if _tiers.is_unit_tier(module)]
        # The `latest` leg collects the unit tier less the LATEST one; each half names its modules.
        ran = [module for module in unit if module not in tier]
        for _, argv in covered[1:]:
            self.assertEqual([arg for arg in pytest_args(argv) if arg.startswith('--ignore')], list(TIER_FLAGS))
            ran.extend(selected(argv))
        self.assertEqual(len(ran), len(set(ran)))
        self.assertEqual(sorted(ran), sorted(module for module in unit if module not in pins))

    def check_every_other_leg_runs_the_rest(self) -> None:
        """The same selection as ``latest``, the ``LATEST`` tier ignored, and no coverage."""
        expected = pytest_args(self.runs[self.latest][1])
        for version, (leg, argv) in self.runs.items():
            if version == self.latest:
                continue
            want = list(expected)
            if is_experimental(leg):
                # #1740: the experimental step's own worker count, 3 on GraalPy and `logical` on the rest.
                want[want.index('-n') + 1] = step_env(leg, EXPERIMENTAL)['WORKERS']
                # #1753: and its replacements for crashed workers, after `--dist load`.
                want.insert(want.index('--dist') + 2, '--max-worker-restart=30')
            with self.subTest(python=version):
                self.assertNotIn('coverage', argv)
                self.assertEqual(argv[:2], ['-m', 'pytest'])
                self.assertEqual(pytest_args(argv), want)

    def check_every_test_leg_runs_a_worker_per_logical_cpu(self) -> None:
        """#2571: ``-n logical``, as ``auto`` counts physical cores wherever psutil is installed.

        PyPy's legs share the flag, and with no psutil there resolve it as ``auto`` would.
        GraalPy's leg runs 3 workers (#1740).

        """
        for version, (_, argv) in self.runs.items():
            if version.startswith('graalpy'):
                continue
            with self.subTest(python=version):
                args = pytest_args(argv)
                self.assertEqual(args[args.index('-n') + 1], 'logical')

    def check_only_the_latest_tier_steals_work(self) -> None:
        """#3716: each half of ``test-latest-tier`` runs ``--dist worksteal``, so an idle worker
        takes a busy one's tests; every other leg keeps ``--dist load``."""
        for name, legs_argv, dist in (('half', self.halves, 'worksteal'), ('python', self.runs, 'load')):
            for key, (_, argv) in legs_argv.items():
                with self.subTest(**{name: key}):
                    args = pytest_args(argv)
                    self.assertEqual(args.count('--dist'), 1)
                    self.assertEqual(args[args.index('--dist') + 1], dist)

    def check_a_step_that_ignores_the_pins_alone_off_latest_is_caught(self) -> None:
        """The check above fails when a leg off ``latest`` leaves out the pins rather than the tier."""
        script = step(JOB)['run']
        latest = _tiers.LATEST_TIER_SELECTOR.split('"', 1)[1]
        self.assertEqual(script.count(latest), 1)
        doctored = script.replace(latest, _tiers.PROJECT_PINS_SELECTOR.split('"', 1)[1])
        leg = next(leg for leg in legs(*JOB) if leg['python-version'] != self.latest and not shards(leg))
        self.assertNotEqual(ignored(run_step(leg, JOB, doctored)), list(_tiers.latest_tier_paths()))


@unittest.skipIf(shutil.which('bash') is None, 'the step is a bash script')
class TestTheIntegrationSubset(unittest.TestCase):
    """#1958: ``integration`` runs the fixture tier's ``LATEST`` modules on ``latest`` alone, and
    ``pypcap-parity``, with no ``latest`` leg, never does.

    Each leg from the tier file, through the step's own script, with
    tests/_tiers.py really asked for the selection.

    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.latest = live_outputs()['latest']
        cls.selection = list(_tiers.fixture_tier_paths())
        cls.all = list(_tiers.fixture_tier_paths(_tiers.TIER_ALL))
        cls.runs = {leg['python-version']: pytest_args(run_step(leg, INTEGRATION)) for leg in legs(*INTEGRATION)}

    @staticmethod
    def flags() -> 'list[str]':
        return ['-q', '-n', 'logical', '--dist', 'load', '--timeout', '600', '--durations=30',
                '--durations-min=1.0', f'--junitxml={RUNNER_TEMP}/junit.xml']

    def test_the_all_selection_leaves_out_the_latest_modules(self) -> None:
        """What the ``ALL`` part drops is exactly the ``LATEST`` modules the whole selection reaches."""
        def reached(entries: 'list[str]') -> 'set[str]':
            modules = set()  # type: set[str]
            for entry in entries:
                module = entry.split('::', 1)[0]
                if (_tiers.ROOT / module).is_dir():
                    modules.update(path for path in _tiers.suite_modules() if path.startswith(module.rstrip('/') + '/'))
                else:
                    modules.add(module)
            return modules
        everything, kept = reached(self.selection), reached(self.all)
        dropped = everything - kept
        self.assertTrue(dropped)
        self.assertEqual(dropped, everything & set(_tiers.latest_tier_paths()))

    def test_only_latest_runs_them(self) -> None:
        """``latest`` passes the whole selection; every other leg its ``ALL`` part."""
        self.assertIn(self.latest, self.runs)
        self.assertGreater(len(self.runs), 1)
        self.assertLess(len(self.all), len(self.selection))
        for version, args in self.runs.items():
            with self.subTest(python=version):
                self.assertEqual(args, self.flags() + (self.selection if version == self.latest else self.all))

    def test_a_leg_that_asks_for_every_tier_off_latest_is_caught(self) -> None:
        script = step(INTEGRATION)['run']
        self.assertEqual(script.count("fixture_tier_paths('ALL')"), 1)
        leg = next(leg for leg in legs(*INTEGRATION) if leg['python-version'] != self.latest)
        args = pytest_args(run_step(leg, INTEGRATION, script.replace("fixture_tier_paths('ALL')",
                                                                    'fixture_tier_paths()')))
        self.assertNotEqual(args, self.flags() + self.all)

    def test_the_parity_legs_run_the_all_tier(self) -> None:
        """None of ``pypcap-parity``'s legs is ``latest``, so each asks for the ``ALL`` part alone."""
        found = legs(*PARITY) + legs('unit-tests.yml', 'pypcap-parity-ktlo')
        self.assertTrue(found)
        self.assertNotIn(self.latest, [leg['python-version'] for leg in found])
        self.assertIn(_tiers.FIXTURE_ALL_TIER_SELECTOR, step(PARITY)['run'])
        self.assertEqual(pytest_args(run_step(legs(*PARITY)[0], PARITY)),
                         ['-q', '-n', 'logical', '--dist', 'load', '--timeout', '600'] + self.all)


def pytest_commands(run: 'str') -> 'Iterator[str]':
    """Each command of a ``run:`` script that names pytest, or sets the positional arguments a later one passes.

    A continued line is one command; a comment line is none.

    """
    for line in run.replace('\\\n', ' ').splitlines():
        if line.lstrip().startswith('#'):
            continue
        for command in re.split(r';|&&|\|', line):
            if 'pytest' in command.lower() or re.match(r'\s*set\s+--(?:\s|$)', command):
                yield command


def worker_counts(name: 'str', spec: 'dict[str, Any]') -> 'list[tuple[str, str]]':
    """Each pytest-xdist worker count workflow ``name`` sets, with where it sets it.

    A :data:`WORKERS_FLAG` in a pytest command or a ``PYTEST_ADDOPTS`` gives its value, and an
    :data:`XDIST_ENV` anywhere in a job gives that name.

    """
    found = []  # type: list[tuple[str, str]]

    def addopts(where: 'str', env: 'Any') -> None:
        value = (env or {}).get('PYTEST_ADDOPTS')
        if value is not None:
            found.extend((where, match.group('value')) for match in WORKERS_FLAG.finditer(str(value)))

    addopts(name, spec.get('env'))
    if XDIST_ENV in repr(spec.get('env')):
        found.append((name, XDIST_ENV))
    for job_id, body in spec['jobs'].items():
        if XDIST_ENV in repr(body):
            found.append((f'{name} {job_id}', XDIST_ENV))
        addopts(f'{name} {job_id}', body.get('env'))
        for entry in body.get('steps') or ():
            where = f"{name} {job_id}: {entry.get('name')}"
            addopts(where, entry.get('env'))
            for command in pytest_commands(str(entry.get('run', ''))):
                found.extend((where, match.group('value')) for match in WORKERS_FLAG.finditer(command))
    return found


class TestEveryXdistRunCountsLogicalCPUs(unittest.TestCase):
    """#2573: every pytest-xdist worker count in the workflows but ``experimental``'s is ``logical``, as ``test``'s is.

    ``experimental``'s is its ``$WORKERS``, 3 on GraalPy, which :class:`TestTheStepSelectsByLeg` checks per leg.
    Only the workflows are read, so the frozen copies under tests/project are left out.

    """

    #: ``experimental``'s count, the one that is not ``logical``.
    OWN = (f'{EXPERIMENTAL[0]} {EXPERIMENTAL[1]}: {STEP}', '"$WORKERS"')
    #: ``gate``'s step, which :meth:`test_each_spelling_of_another_count_is_caught` doctors.
    GATE = ('unit-tests.yml', 'gate', INTEGRATION_STEP)

    @classmethod
    def stray(cls, found: 'list[tuple[str, str]]') -> 'list[tuple[str, str]]':
        return [entry for entry in found if entry[1] != 'logical' and entry != cls.OWN]

    def doctored(self, **change: 'Any') -> 'list[tuple[str, str]]':
        """``gate``'s step with ``change`` applied, and what :func:`worker_counts` then finds astray."""
        name, job_id, step_name = self.GATE
        spec = copy.deepcopy(workflow(name))
        entry = next(entry for entry in spec['jobs'][job_id]['steps'] if entry.get('name') == step_name)
        self.assertIn('-n logical --dist load', entry['run'])
        if 'flags' in change:
            entry['run'] = entry['run'].replace('-n logical --dist load', change['flags'])
        if 'env' in change:
            entry['env'] = change['env']
        return self.stray(worker_counts(name, spec))

    def test_every_xdist_run_passes_n_logical(self) -> None:
        found = [entry for name, spec in workflows() for entry in worker_counts(name, spec)]
        self.assertEqual(self.stray(found), [])
        self.assertIn(self.OWN, found)
        self.assertIn((f'{self.GATE[0]} {self.GATE[1]}: {self.GATE[2]}', 'logical'), found)

    def test_each_spelling_of_another_count_is_caught(self) -> None:
        """A bare ``-n auto`` among them, with no ``--dist`` after it."""
        where = f'{self.GATE[0]} {self.GATE[1]}: {self.GATE[2]}'
        for flags, value in (('-n auto', 'auto'), ('-nauto', 'auto'), ('-n 2 --dist load', '2'),
                             ('--numprocesses auto', 'auto'), ('--numprocesses=auto', 'auto')):
            with self.subTest(flags=flags):
                self.assertEqual(self.doctored(flags=flags), [(where, value)])
        with self.subTest(env='PYTEST_ADDOPTS'):
            self.assertEqual(self.doctored(env={'PYTEST_ADDOPTS': '-n auto'}), [(where, 'auto')])
        with self.subTest(env=XDIST_ENV):
            self.assertEqual(self.doctored(env={XDIST_ENV: '2'}), [(f'{self.GATE[0]} {self.GATE[1]}', XDIST_ENV)])


def triggers(spec: 'dict[str, Any]') -> 'dict[str, Any]':
    """A workflow's ``on:``, which PyYAML reads as the key :data:`True`."""
    found = spec.get('on', spec.get(True))
    return found if isinstance(found, dict) else {}


class TestTheExperimentalLegsAreAWorkflowOfTheirOwn(unittest.TestCase):
    """#1732, option 2: nothing waits on the experimental legs, so they are not in unit-tests.yml."""

    def setUp(self) -> None:
        self.unit = workflow('unit-tests.yml')
        self.own = workflow('experimental.yml')

    def test_the_workflow_holds_every_experimental_leg_and_unit_tests_none(self) -> None:
        found = legs(*EXPERIMENTAL)
        self.assertEqual(self.own['name'], 'Experimental Tests')
        # #3320: GraalPy's leg is a job per part.
        self.assertEqual([(leg['python-version'], leg.get('part')) for leg in found],
                         [('3.14t', None), ('graalpy-25.4', 1), ('graalpy-25.4', 2)])
        self.assertTrue(all(map(is_experimental, found)))
        self.assertEqual(self.own['jobs']['experimental']['name'], EXPERIMENTAL_TEMPLATE)
        self.assertNotIn('experimental', self.unit['jobs'])
        self.assertNotIn('experimental', self.unit['jobs']['python-versions']['outputs'])
        for job_id, spec in self.unit['jobs'].items():
            if not isinstance(spec.get('strategy', {}).get('matrix'), str):
                continue
            with self.subTest(job=job_id):
                self.assertFalse([leg for leg in legs('unit-tests.yml', job_id) if is_experimental(leg)])
                self.assertNotIn('experimental', str(spec.get('name')))

    def test_the_same_events_and_no_concurrency_group(self) -> None:
        """unit-tests.yml's push and pull_request, no ``workflow_call``, read-only, sharing no group.

        No group (#1938), so a superseded run is skipped or stopped, not
        cancelled: :mod:`tests.project.test_superseded_runs_1938`.

        """
        events = triggers(self.own)
        self.assertEqual(events, {key: value for key, value in triggers(self.unit).items() if key != 'workflow_call'})
        self.assertEqual(set(events), {'push', 'pull_request'})
        # #3861: no scope at the top; each job grants its own reads.
        self.assertEqual(self.own['permissions'], {})
        for job_id, spec in self.own['jobs'].items():
            with self.subTest(job=job_id):
                self.assertEqual(set(spec['permissions'].values()), {'read'})
        self.assertNotIn('concurrency', self.own)

    def test_it_skips_a_docs_only_diff_as_test_does(self) -> None:
        """unit-tests.yml's ``changes`` script, byte for byte, gating the job as it gates ``test``.

        #2243: and skipping a test-only diff, as ``test-ktlo`` does.

        """
        def classify(spec: 'dict[str, Any]') -> 'str':
            return next(entry['run'] for entry in spec['jobs']['changes']['steps'] if entry.get('id') == 'classify')
        self.assertEqual(classify(self.own), classify(self.unit))
        spec = self.own['jobs']['experimental']
        # `current` is the gate every job needs (#1938), and `!cancelled()` drops the implicit `success()`,
        # so the two results stand in for it.
        self.assertEqual(spec['needs'], ['current', 'changes', 'python-versions'])
        self.assertEqual(spec['if'],
                         "${{ !cancelled() && needs.changes.result == 'success' && "
                         "needs.python-versions.result == 'success' && needs.current.outputs.current != 'false' && "
                         "needs.changes.outputs.code != 'false' && needs.changes.outputs.test-only != 'true' }}")
        self.assertIn("needs.changes.outputs.code != 'false'", self.unit['jobs']['test']['if'])
        self.assertIn("needs.changes.outputs.test-only != 'true'", self.unit['jobs']['test-ktlo']['if'])

    def test_nothing_waits_on_it(self) -> None:
        """No ``workflow_run`` names it but a reporter's, nothing calls it, and no ``needs:`` anywhere names its job.

        :data:`REPORTERS` take its finished runs to Discussions (#2030) or re-run them (#4203), which holds up
        nothing.

        """
        self.assertNotIn('workflow_call', triggers(self.own))
        consumers = []
        for path in sorted((ROOT / '.github' / 'workflows').glob('*.yml')):
            spec = workflow(path.name)
            waits = (triggers(spec).get('workflow_run') or {}).get('workflows', [])
            if self.unit['name'] in waits:
                consumers.append(path.name)
            text = path.read_text(encoding='utf-8')
            with self.subTest(workflow=path.name):
                self.assertIs(self.own['name'] in waits, path.name in REPORTERS)
                code = [line for line in text.splitlines() if not line.lstrip().startswith('#')]
                self.assertFalse([line for line in code if 'experimental.yml' in line])
                for job_id, job_spec in (spec.get('jobs') or {}).items():
                    needs = job_spec.get('needs', [])
                    self.assertNotIn('experimental', [needs] if isinstance(needs, str) else needs, job_id)
        self.assertEqual(sorted(consumers), sorted(CONSUMERS))
        self.assertNotIn('needs.experimental', str(self.unit['jobs']['required-checks']))
        self.assertEqual(self.unit['jobs']['unittest-ordering']['needs'], ['test'])

    def test_the_caps(self) -> None:
        """``test``'s are main's; ``experimental``'s fit GraalPy, each step's under the job's.

        #3479: a cap by leg is :mod:`tests.project.test_ktlo_test_steps_end_first_3479`'s to sum.

        """
        for where, (cap, steps) in CAPS.items():
            spec = job(*where)
            with self.subTest(job=where):
                self.assertEqual(spec['timeout-minutes'], cap)
                self.assertEqual({entry.get('id'): entry['timeout-minutes']
                                  for entry in spec['steps'] if 'timeout-minutes' in entry}, steps)
                self.assertLess(sum(value for value in steps.values() if isinstance(value, int)), cap)

    def test_a_failure_never_turns_the_run_red(self) -> None:
        """Job-level ``continue-on-error`` there and on the KTLO jobs alone: a ``test`` leg's failure must still fail its gate.

        unit-tests.yml's KTLO jobs carry it too (#1738), which nothing gating
        ``needs:`` (``tests/project/test_ktlo_jobs_gate_nothing_1738.py``).

        """
        spec = self.own['jobs']['experimental']
        self.assertIs(spec.get('continue-on-error'), True)
        self.assertEqual(spec['env'], {'ANNOTATION_LEVEL': 'warning'})
        # #2030: the last step but the steps that name and upload the job's summary.
        self.assertEqual([entry['name'] for entry in spec['steps'][-3:]],
                         ['Experimental summary', 'Name the job summary', 'Upload the job summary'])
        # #2060: the Windows leg's job, as tests/project/test_windows_test_leg_2060.py pins,
        # and #3995's macOS one, as tests/project/test_macos_test_leg_3995.py does.
        expected = {'experimental.yml': ['experimental', 'windows', 'macos'],
                    'unit-tests.yml': ['test-ktlo', 'integration-ktlo', 'pypcap-parity-ktlo']}
        for name in ('unit-tests.yml', 'experimental.yml'):
            with self.subTest(workflow=name):
                self.assertEqual([job_id for job_id, entry in workflow(name)['jobs'].items()
                                  if 'continue-on-error' in entry], expected[name])

    def test_it_installs_what_test_installs(self) -> None:
        """So tests/_dependency_gates.py, which reads unit-tests.yml alone, loses no gate by its leaving."""
        from tests import _dependency_gates  # pylint: disable=import-outside-toplevel
        self.assertEqual(_dependency_gates.WORKFLOW.name, 'unit-tests.yml')
        installs = {}
        for where in (JOB, EXPERIMENTAL):
            # #1958: less the step `test` runs on `latest` alone, which no experimental leg is.
            found = [_dependency_gates.EDITABLE_INSTALL.findall(str(entry.get('run', '')))
                     for entry in job(*where)['steps']
                     if _dependency_gates.LATEST_LEG_CONDITION not in str(entry.get('if', ''))]
            installs[where] = [extra for entries in found for extra in entries]
        self.assertEqual(installs[EXPERIMENTAL], installs[JOB])
        self.assertEqual(len(installs[JOB]), 1)
        self.assertIn('test', [found.name for found in _dependency_gates.pytest_jobs()])

    def test_ci_timing_still_reads_its_legs(self) -> None:
        """The weekly CI Timing review reads the workflow, so its long legs stay measured."""
        from util import ci_timing  # pylint: disable=import-outside-toplevel
        self.assertIn('experimental.yml', ci_timing.OTHER_WORKFLOWS)
        specs = ci_timing.parse_workflow((ROOT / '.github' / 'workflows' / 'experimental.yml').read_text(encoding='utf-8'))
        for name in ('Python 3.14t', 'Python graalpy-25.4 (part 1)', 'Python graalpy-25.4 (part 2)'):
            with self.subTest(job=name):
                spec = ci_timing.match_job(specs, f'{name} (experimental)')
                self.assertEqual((spec['id'], spec['timeout'], ci_timing.step_cap(spec, ci_timing.TESTS_STEP)),
                                 ('experimental', 170, 150))

    def test_no_required_context_names_a_leg(self) -> None:
        names = {render(EXPERIMENTAL_TEMPLATE, leg) for leg in legs(*EXPERIMENTAL)}
        self.assertEqual(len(names), len(legs(*EXPERIMENTAL)))
        self.assertFalse(names & REQUIRED)


class TestTheDocsSayIt(unittest.TestCase):

    def test_the_workflows_page_states_the_tiers(self) -> None:
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        for phrase in ('``module_tier()``', "``__tier__ = 'LATEST'``", '``latest_tier_paths()``', "``fixture_tier_paths('ALL')``",
                       '``ALL``', '``LATEST``', '#1958'):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)
        self.assertNotIn('roundtrip*', page)


if __name__ == '__main__':
    unittest.main()
