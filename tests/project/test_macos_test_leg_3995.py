# -*- coding: utf-8 -*-
"""#3995: a non-blocking macOS unit-test leg, beside #2060's Windows one.

The owner's ruling on #3995 put the unit tier on macOS as ``macos``, a job of
:file:`.github/workflows/experimental.yml` beside ``windows`` and set up the same way,
so that it gates nothing. macOS has :mod:`resource` and ``RLIMIT_FSIZE``, so the tests
run under :file:`util/cap_file_size.py`; it has no cgroup scope, ``prlimit`` or
``/proc``, so none of ``experimental``'s other containment runs there.

* :class:`TestTheLeg`: one leg on ``macos-latest``, on ``latest``, named
  ``Python <latest> on macOS (experimental)``, gated as ``experimental`` and
  ``windows`` are, on ``windows``'s pinned actions, and needed by nothing.
* :class:`TestItNeverBlocks`: every step is ``continue-on-error``, the long steps
  have ``windows``'s caps, and ``Experimental summary`` runs after any failure on the
  image's ``/usr/bin/python3``, as ``experimental``'s does.
* :class:`TestItRunsOnMacOS`: every ``run:`` is bash and none calls a Linux-only tool.
* :class:`TestTheTestsStep`: run as bash runs it, the step hands pytest ``windows``'s
  flags and ``@`` argument file under :file:`util/cap_file_size.py`.
* :class:`TestItHoldsLatestBackNowhere`: the weekly tier job does not wait for a macOS
  build before it moves ``latest``.
* :class:`TestTheReporters`: CI Reports and the CI Timing review read the job as a
  non-blocking experimental leg, and the workflows page describes it.

"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from tests.project.test_ktlo_legs_stay_green_1672 import (EXPERIMENTAL_SUMMARY_RUN, JOB_SUMMARY_STEPS, KTLO_COMMANDS,
                                                          SUMMARY_COPY, commands, interpolate, label, scenarios)
from tests.project.test_python_versions_1660 import live_outputs, prose, resolve
from tests.project.test_windows_test_leg_2060 import PYTHON_STUB, bash
from util import check_suite_report, ci_timing, python_versions

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflow and docs, and runs a step's shell, a question about the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
NAME = 'experimental.yml'
JOB = 'macos'
WHERE = (NAME, JOB)
WINDOWS = 'windows'
LATEST = '${{ needs.python-versions.outputs.latest }}'
JOB_NAME = f'Python {LATEST} on macOS (experimental)'
LEG = f'Python {LATEST} on macOS (experimental, non-blocking)'
SUMMARY = 'Experimental summary'
#: The steps with a cap of their own, by ``id``, and the job's: ``windows``'s.
CAPS = {'python': 5, 'install': 10, 'tests': 60}
JOB_CAP = 80
#: What a macOS runner lacks: Linux tools, and the scripts that need them.
LINUX_ONLY = re.compile(r'(?<![\w/.-])(?:sudo|prlimit|systemd-run|systemctl|nproc|gnutimeout|timeout|apt|apt-get|free)'
                        r'(?![\w-])|/proc/|superseded\.py')
#: The step's pytest command, under the file-size cap (#1969).
CAPPED = ['util/cap_file_size.py', 'python', '-m', 'pytest']


def spec() -> 'dict[str, Any]':
    return _workflows.job(*WHERE)


def step(name: 'str', job: 'str' = JOB) -> 'dict[str, Any]':
    [found] = [entry for entry in _workflows.job(NAME, job)['steps'] if label(entry) == name]
    return found


def pins(job: 'str') -> 'list[str]':
    """The actions the job runs, each at its pin."""
    return [str(entry['uses']) for entry in _workflows.job(NAME, job)['steps'] if 'uses' in entry]


class TestTheLeg(unittest.TestCase):
    """One leg, on ``macos-latest`` and ``latest``, set up as ``windows`` is."""

    def test_the_job_exists_on_macos(self) -> None:
        self.assertIn(JOB, _workflows.load(NAME)['jobs'])
        self.assertEqual(spec()['runs-on'], 'macos-latest')
        self.assertEqual(spec()['name'], JOB_NAME)
        self.assertNotIn('strategy', spec())

    def test_it_runs_the_newest_supported_cpython(self) -> None:
        [setup] = [entry for entry in spec()['steps'] if str(entry.get('uses', '')).startswith('actions/setup-python@')]
        self.assertEqual(setup['with'], {'python-version': LATEST, 'cache': 'pip'})
        version = resolve(NAME, JOB, LATEST)
        supported = python_versions.tier(python_versions.load(), 'cpython', 'supported')
        self.assertEqual(version, max(supported, key=python_versions.key))
        self.assertEqual(interpolate(spec()['name'], {'needs': {'python-versions': {'outputs': {'latest': version}}}}),
                         f'Python {version} on macOS (experimental)')

    def test_it_is_gated_as_experimental_and_windows_are(self) -> None:
        """``continue-on-error``, and an ``if:`` that opens with ``!cancelled()`` (#1938)."""
        for job in ('experimental', WINDOWS):
            for key in ('needs', 'if', 'continue-on-error'):
                with self.subTest(job=job, key=key):
                    self.assertEqual(spec()[key], _workflows.job(NAME, job)[key])
        self.assertIs(spec()['continue-on-error'], True)
        self.assertTrue(spec()['if'].startswith('${{ !cancelled() && '))
        for key in ('timeout-minutes', 'permissions', 'env'):
            with self.subTest(key=key):
                self.assertEqual(spec()[key], _workflows.job(NAME, WINDOWS)[key])

    def test_it_runs_windows_pinned_actions(self) -> None:
        """The same actions at the same pins, less nothing and plus nothing."""
        self.assertEqual(pins(JOB), pins(WINDOWS))
        self.assertTrue(all(re.fullmatch(r'[\w-]+/[\w-]+@[0-9a-f]{40}', pin) for pin in pins(JOB)), pins(JOB))

    def test_nothing_needs_it(self) -> None:
        for path in sorted(_workflows.WORKFLOWS.glob('*.yml')):
            for job_id, body in (_workflows.load(path.name).get('jobs') or {}).items():
                needs = body.get('needs', [])
                with self.subTest(workflow=path.name, job=job_id):
                    self.assertNotIn(JOB, [needs] if isinstance(needs, str) else needs)


class TestItNeverBlocks(unittest.TestCase):
    """The KTLO mechanics (#1672), as ``windows`` has them (#2060)."""

    def setUp(self) -> None:
        self.spec = spec()
        [self.summary] = [entry for entry in self.spec['steps'] if label(entry) == SUMMARY]
        self.position = self.spec['steps'].index(self.summary)

    def test_every_step_continues_on_error(self) -> None:
        for entry in self.spec['steps']:
            with self.subTest(step=label(entry)):
                self.assertIs(entry.get('continue-on-error'), True)

    def test_no_step_can_fail_the_leg(self) -> None:
        runs = scenarios(*WHERE, self.spec, {})
        self.assertGreater(len(runs), 3)
        self.assertEqual(len(runs), len(self.spec['steps']))
        for index, conclusion, _ in runs:
            with self.subTest(step=label(self.spec['steps'][index])):
                self.assertEqual(conclusion, 'success')

    def test_the_summary_sees_every_failure(self) -> None:
        """Last but the job summary's steps, after any failure, on ``experimental``'s command."""
        self.assertEqual([label(entry) for entry in self.spec['steps'][self.position + 1:]], list(JOB_SUMMARY_STEPS))
        self.assertEqual(self.summary['if'], '${{ !cancelled() }}')
        self.assertEqual(self.summary['env'], dict({'LEG': LEG, 'STEPS': '${{ toJSON(steps) }}'}, **SUMMARY_COPY))
        self.assertEqual(self.summary['run'], EXPERIMENTAL_SUMMARY_RUN)
        self.assertEqual(self.summary['run'], step(SUMMARY, 'experimental')['run'])
        for index, _, record in scenarios(*WHERE, self.spec, {}):
            entry = self.spec['steps'][index]
            if entry is self.summary or label(entry) in JOB_SUMMARY_STEPS:
                continue
            with self.subTest(step=label(entry)):
                self.assertNotEqual(record[self.position].outcome, 'skipped')
                if 'upload-artifact' not in str(entry.get('uses', '')):
                    self.assertIn('id', entry)

    def test_the_job_summary_carries_the_check_name(self) -> None:
        self.assertEqual(step('Name the job summary')['env'], {'JOB_NAME': JOB_NAME})
        self.assertEqual(step('Install package and test dependencies')['env'], {'LEG': LEG})

    def test_no_step_writes_an_error(self) -> None:
        for entry in self.spec['steps']:
            with self.subTest(step=label(entry)):
                self.assertLessEqual(commands(entry.get('run', '')), KTLO_COMMANDS)

    def test_each_long_step_ends_inside_the_job(self) -> None:
        caps = {entry.get('id'): entry['timeout-minutes'] for entry in self.spec['steps'] if 'timeout-minutes' in entry}
        self.assertEqual(caps, CAPS)
        self.assertEqual(self.spec['timeout-minutes'], JOB_CAP)


class TestItRunsOnMacOS(unittest.TestCase):
    """Bash for every ``run:``, and nothing Linux-only."""

    def test_every_run_is_bash(self) -> None:
        found = [entry for entry in spec()['steps'] if 'run' in entry]
        self.assertTrue(found)
        for entry in found:
            with self.subTest(step=label(entry)):
                self.assertEqual(entry.get('shell'), 'bash')

    def test_no_step_calls_a_linux_only_tool(self) -> None:
        for entry in spec()['steps']:
            with self.subTest(step=label(entry)):
                self.assertIsNone(LINUX_ONLY.search(str(entry.get('run', ''))))

    def test_the_check_sees_the_linux_legs_tools(self) -> None:
        """So the check above is not vacuous: ``experimental``'s steps use several."""
        found = {match.group(0) for entry in _workflows.steps(NAME, 'experimental')
                 for match in LINUX_ONLY.finditer(str(entry.get('run', '')))}
        self.assertLessEqual({'sudo', 'prlimit', '/proc/', 'superseded.py', 'nproc', 'timeout'}, found)

    def test_every_other_step_is_windows(self) -> None:
        """``windows``'s steps, less its line-ending one: the macOS image checks text out with LF."""
        mine = [label(entry) for entry in spec()['steps']]
        theirs = [label(entry) for entry in _workflows.job(NAME, WINDOWS)['steps']]
        self.assertEqual(mine, [name for name in theirs if name != 'Keep LF line endings'])
        for name in ('Report available parallelism', 'Upload test timings', 'Name the job summary',
                     'Upload the job summary'):
            with self.subTest(step=name):
                self.assertEqual({key: value for key, value in step(name).items() if key not in ('env', 'with')},
                                 {key: value for key, value in step(name, WINDOWS).items()
                                  if key not in ('env', 'with')})
        self.assertEqual(step('Upload test timings')['with']['name'], f'junit-experimental-macos-{LATEST}')


@unittest.skipIf(shutil.which('bash') is None or shutil.which('sh') is None, 'the step is a bash script')
class TestTheTestsStep(unittest.TestCase):
    """``Run unit tests``, run as bash runs it against a stand-in ``python``."""

    def test_it_runs_windows_selection_under_the_file_size_cap(self) -> None:
        """``windows``'s argv, after :file:`util/cap_file_size.py` (#1969)."""
        argvs = {}
        for job in (JOB, WINDOWS):
            with tempfile.TemporaryDirectory(prefix='pcapkit-3995-') as tmp:
                stub = pathlib.Path(tmp, 'python')
                stub.write_text(PYTHON_STUB, encoding='utf-8')
                stub.chmod(0o755)
                record = pathlib.Path(tmp, 'args')
                result = bash(step('Run unit tests', job)['run'], {
                    'ANNOTATION_LEVEL': 'warning', 'ARGS_FILE': str(record), 'RUNNER_TEMP': tmp,
                    'REAL_PYTHON': sys.executable, 'PATH': tmp + os.pathsep + os.environ.get('PATH', '')})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                argv = record.read_text(encoding='utf-8').splitlines()
                argvs[job] = [arg.replace(tmp, '$RUNNER_TEMP') for arg in argv]
                self.assertTrue(pathlib.Path(tmp, 'latest-tier.args').read_text(encoding='utf-8').strip())
        self.assertEqual(argvs[JOB][:len(CAPPED)], CAPPED)
        self.assertEqual(argvs[JOB][len(CAPPED) - 2:], argvs[WINDOWS])

    def test_only_the_cap_differs_from_windows(self) -> None:
        mine = step('Run unit tests')['run']
        theirs = step('Run unit tests', WINDOWS)['run']
        self.assertEqual(mine, theirs.replace('python -m pytest "$@"', 'python util/cap_file_size.py python -m pytest "$@"'))
        self.assertNotEqual(mine, theirs)


class TestItHoldsLatestBackNowhere(unittest.TestCase):
    """The weekly job moves ``latest`` without waiting on this job's runner (#2060).

    The job runs on a label of its own here, one no other job has, so the check holds
    whichever labels the blocking jobs install ``latest`` on.

    """

    PROBE = 'macos-probe-3995'

    def labels(self, drop_guard: 'bool' = False, drop_job: 'bool' = False) -> 'list[str]':
        from tests.project.test_python_versions_update_1660 import updater  # pylint: disable=import-outside-toplevel
        module = updater()
        workflows = module.load_workflows(ROOT)
        jobs = workflows[NAME]['jobs']
        jobs[JOB]['runs-on'] = self.PROBE
        if drop_guard:
            del jobs[JOB]['continue-on-error']
        if drop_job:
            del jobs[JOB]
        return module.workflow_labels(workflows)['latest']

    def test_its_runner_is_no_latest_label(self) -> None:
        self.assertNotIn(self.PROBE, self.labels())
        self.assertEqual(self.labels(), self.labels(drop_job=True))

    def test_a_blocking_job_there_would_be_one(self) -> None:
        """So the check above is the guard's doing, not a job the script cannot see."""
        self.assertIn(self.PROBE, self.labels(drop_guard=True))


class TestTheReporters(unittest.TestCase):
    """CI Reports and the CI Timing review read it as an experimental, non-blocking leg."""

    def setUp(self) -> None:
        self.name = f'Python {live_outputs()["latest"]} on macOS (experimental)'

    def test_ci_reports_reads_it_as_a_non_blocking_leg(self) -> None:
        workflow = check_suite_report.WORKFLOWS[_workflows.load(NAME)['name']]
        self.assertTrue(workflow.legs.match(self.name))
        self.assertTrue(check_suite_report.NONBLOCKING_JOB.fullmatch(self.name))
        self.assertTrue(check_suite_report.NONBLOCKING_NOTE.search(LEG))

    def test_ci_timing_finds_its_caps(self) -> None:
        specs = ci_timing.parse_workflow((_workflows.WORKFLOWS / NAME).read_text(encoding='utf-8'))
        found = ci_timing.match_job(specs, self.name)
        assert found is not None
        self.assertEqual((found['id'], found['timeout'], ci_timing.step_cap(found, ci_timing.TESTS_STEP)),
                         (JOB, JOB_CAP, CAPS['tests']))
        self.assertTrue(ci_timing.non_blocking(NAME, self.name))

    def test_the_workflows_page_describes_it(self) -> None:
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        for phrase in ("``macos`` job runs the ``ALL`` tier on ``macos-latest``",
                       '``Python <latest> on macOS (experimental)``',
                       ':file:`tests/project/test_macos_test_leg_3995.py`'):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)


if __name__ == '__main__':
    unittest.main()
