# -*- coding: utf-8 -*-
"""#4203: Experimental Re-run re-runs a push run's legs that got no runner, and nothing else.

The owner's ruling on #4203 (A): a ``workflow_run`` consumer of Experimental Tests
re-runs the failed jobs of a push run to ``main`` or ``develop``, up to three attempts
in all, only where every job that failed or was cancelled carries the check-run
annotation "The job was not acquired by Runner of type hosted even after multiple
attempts", holding ``actions: write`` and ``checks: read`` alone.

* :class:`TestTheWorkflow`: the trigger, its branch filter, the job's ``if:``
  evaluated over events, branches and conclusions, the scopes, the attempt cap, and
  that it checks nothing out.
* :class:`TestTheStep`: the step's inline shell runs under ``bash -e``, as a step with
  no ``shell:`` runs, against a stand-in ``gh`` that answers each endpoint from a reply
  file and applies the real ``--jq`` filter with ``jq``. Run 51154029077's lost macOS
  leg is re-run; a job that ran a step, a job with no such annotation, a run past the
  cap, re-run since or superseded, and a failed API call are not.

"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess  # nosec: B404
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from tests._support import bash_argv, scale_timeout
from tests.project.test_release_gates import evaluate_condition

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): reads a workflow file and runs its step, a question about the tree.
__tier__ = 'LATEST'

NAME = 'experimental-rerun.yml'
JOB = 'rerun'
STEP = 'Re-run the failed jobs if each got no runner'
REPO = 'JarryShaw/PyPCAPKit'
#: Run 51154029077, Experimental Tests on main at 66710137fe, as the API gave it.
RUN_ID = '51154029077'
WORKFLOW_ID = '384716520'
HEAD_SHA = '66710137fecd21863795e3ffaf8afaac6e04701b'
NEWER_SHA = '392bda618e' + '0' * 30
#: What the step reads from the event, as ``env:`` names it.
EVENT_ENV = {
    'GH_TOKEN': '${{ github.token }}',
    'RUN_ID': '${{ github.event.workflow_run.id }}',
    'RUN_ATTEMPT': '${{ github.event.workflow_run.run_attempt }}',
    'WORKFLOW_ID': '${{ github.event.workflow_run.workflow_id }}',
    'HEAD_SHA': '${{ github.event.workflow_run.head_sha }}',
    'HEAD_BRANCH': '${{ github.event.workflow_run.head_branch }}',
}
#: The annotations of job 158072132168, run 51154029077's lost macOS leg on attempt 3.
NO_RUNNER = ['The job was not acquired by Runner of type hosted even after multiple attempts',
             'Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.']

#: The stand-in ``gh``: logs each call's arguments as a line of ``$CALLS``, and answers
#: from ``$REPLIES/<method>-<path, '/' as '_'>.json``, filtered with the call's ``--jq``
#: as gh does, raw, or with nothing under ``--silent``. A missing reply is a 404.
FAKE_GH = '''#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
endpoint='' filter='' method=GET silent=''
while [ $# -gt 0 ]; do
  case "$1" in
    --jq) filter="$2"; shift ;;
    -X) method="$2"; shift ;;
    -f|-F) shift ;;
    --silent) silent=1 ;;
    repos/*) endpoint="$1" ;;
  esac
  shift
done
reply="$REPLIES/$method-$(printf '%s' "${endpoint%%\\?*}" | tr '/' '_').json"
[ -f "$reply" ] || { echo "HTTP 404: Not Found ($method $endpoint)" >&2; exit 1; }
[ -z "$silent" ] || exit 0
[ -n "$filter" ] || exec cat "$reply"
exec jq -r "$filter" "$reply"
'''


def job(name: 'str', conclusion: 'str', check: 'int', steps: 'int' = 0) -> 'dict[str, Any]':
    """A job as "List jobs for a workflow run attempt" returns it, trimmed to what the filter reads."""
    return {'id': check, 'name': name, 'conclusion': conclusion, 'status': 'completed',
            'steps': [{'name': f'step {index}', 'conclusion': conclusion} for index in range(steps)],
            'check_run_url': f'https://api.github.com/repos/{REPO}/check-runs/{check}'}


#: The jobs of attempt 3 of run 51154029077: its macOS leg lost, the rest passed or skipped.
PASSED = [job('Check the commit is still current', 'success', 101, 7),
          job('Classify changed files', 'success', 102, 4),
          job('Python 3.14t (experimental)', 'success', 103, 12),
          job('Python 3.15 on Windows (experimental)', 'skipped', 104)]
LOST = job('Python 3.15 on macOS (experimental)', 'cancelled', 158072132168)


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestTheWorkflow(unittest.TestCase):
    """What raises the job, what it may do, and how many attempts a run gets."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.spec = _workflows.load(NAME)
        cls.job = cls.spec['jobs'][JOB]
        (cls.step,) = cls.job['steps']

    def test_it_follows_experimental_tests_on_main_and_develop(self) -> None:
        self.assertEqual(self.spec['name'], 'Experimental Re-run')
        self.assertEqual(self.spec['on'], {'workflow_run': {'workflows': [_workflows.load('experimental.yml')['name']],
                                                            'types': ['completed'],
                                                            'branches': ['main', 'develop']}})
        self.assertEqual(self.spec['concurrency'], {'group': 'experimental-rerun-${{ github.event.workflow_run.id }}',
                                                    'cancel-in-progress': False})

    def test_the_job_runs_for_a_push_run_to_main_or_develop_that_did_not_pass(self) -> None:
        """The ``branches:`` filter passes a fork's ``main``, so the event is checked here too."""
        for event, branch, conclusion, expected in (
                ('push', 'main', 'failure', True), ('push', 'develop', 'failure', True),
                ('push', 'main', 'cancelled', True), ('push', 'main', 'success', False),
                ('push', 'main', 'skipped', False), ('push', 'feature', 'failure', False),
                ('pull_request', 'main', 'failure', False), ('pull_request', 'develop', 'cancelled', False),
                ('schedule', 'main', 'failure', False)):
            with self.subTest(event=event, branch=branch, conclusion=conclusion):
                context = {'github': {'event': {'workflow_run': {
                    'event': event, 'head_branch': branch, 'conclusion': conclusion}}}}
                self.assertIs(evaluate_condition(self.job['if'], context), expected)

    def test_it_holds_actions_write_and_checks_read_alone(self) -> None:
        self.assertEqual(self.spec['permissions'], {})
        self.assertEqual(self.job['permissions'], {'actions': 'write', 'checks': 'read'})

    def test_it_checks_nothing_out(self) -> None:
        """One step, inline shell, and no action at all, so none of the run's code reaches the token."""
        self.assertEqual(self.step['name'], STEP)
        self.assertNotIn('uses', self.step)
        self.assertNotIn('shell', self.step)
        self.assertNotIn('${{', self.step['run'])
        self.assertIsInstance(self.job['timeout-minutes'], int)

    def test_a_run_gets_three_attempts_and_a_no_runner_annotation_alone_counts(self) -> None:
        self.assertEqual({key: value for key, value in self.step['env'].items() if key in EVENT_ENV}, EVENT_ENV)
        self.assertEqual(set(self.step['env']) - set(EVENT_ENV), {'MAX_ATTEMPTS', 'NO_RUNNER'})
        self.assertEqual(self.step['env']['MAX_ATTEMPTS'], 3)
        self.assertEqual(self.step['env']['NO_RUNNER'], 'not acquired by Runner')
        self.assertIn(self.step['env']['NO_RUNNER'], NO_RUNNER[0])


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
@unittest.skipIf(shutil.which('jq') is None or shutil.which('bash') is None or os.name == 'nt',
                 'needs jq, bash and a POSIX shell')
class TestTheStep(unittest.TestCase):
    """The step against run 51154029077's shapes and the ones it must pass over."""

    @classmethod
    def setUpClass(cls) -> None:
        (step,) = _workflows.job(NAME, JOB)['steps']
        cls.script = step['run']
        cls.limits = {key: str(step['env'][key]) for key in ('MAX_ATTEMPTS', 'NO_RUNNER')}

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='pcapkit-4203-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / 'bin').mkdir()
        (self.tmp / 'bin' / 'gh').write_text(FAKE_GH, encoding='utf-8')
        (self.tmp / 'bin' / 'gh').chmod(0o755)
        (self.tmp / 'replies').mkdir()

    def reply(self, method: 'str', path: 'str', body: 'Any') -> 'None':
        name = f'{method}-repos_{REPO}_{path}'.replace('/', '_')
        (self.tmp / 'replies' / f'{name}.json').write_text(json.dumps(body), encoding='utf-8')

    def given(self, jobs: 'list[dict[str, Any]]', annotations: 'Optional[dict[int, list[str]]]' = None,
              attempt: 'int' = 1, latest: 'Optional[dict[str, Any]]' = None, newest: 'str' = HEAD_SHA,
              rerun: 'bool' = True) -> 'None':
        """The API as the step finds it after attempt ``attempt`` of the run."""
        self.reply('GET', f'actions/runs/{RUN_ID}', latest or {'run_attempt': attempt, 'status': 'completed'})
        self.reply('GET', f'actions/workflows/{WORKFLOW_ID}/runs', {'workflow_runs': [{'head_sha': newest}]})
        self.reply('GET', f'actions/runs/{RUN_ID}/attempts/{attempt}/jobs', {'total_count': len(jobs), 'jobs': jobs})
        for check, messages in (annotations or {}).items():
            self.reply('GET', f'check-runs/{check}/annotations', [{'annotation_level': 'failure', 'message': message}
                                                      for message in messages])
        if rerun:
            self.reply('POST', f'actions/runs/{RUN_ID}/rerun-failed-jobs', {})

    def run_step(self, attempt: 'int' = 1, **change: 'str') -> 'tuple[subprocess.CompletedProcess[str], list[str]]':
        calls = self.tmp / 'calls'
        calls.write_text('', encoding='utf-8')
        jq = os.path.dirname(shutil.which('jq') or '')
        env = {'PATH': f'{self.tmp / "bin"}:{jq}:/usr/bin:/bin', 'LC_ALL': 'C', 'GITHUB_REPOSITORY': REPO,
               'CALLS': str(calls), 'REPLIES': str(self.tmp / 'replies'), 'GH_TOKEN': 'token',
               'RUN_ID': RUN_ID, 'RUN_ATTEMPT': str(attempt), 'WORKFLOW_ID': WORKFLOW_ID,
               'HEAD_SHA': HEAD_SHA, 'HEAD_BRANCH': 'main', **self.limits, **change}
        done = subprocess.run(bash_argv('-e', '-c', self.script, executable=str(shutil.which('bash'))),  # nosec: B603
                              env=env, capture_output=True, text=True, check=False, timeout=scale_timeout(60))
        return done, calls.read_text(encoding='utf-8').splitlines()

    def assertReran(self, done: 'subprocess.CompletedProcess[str]', calls: 'list[str]') -> 'None':
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(calls[-1], f'api -X POST --silent repos/{REPO}/actions/runs/{RUN_ID}/rerun-failed-jobs')
        self.assertIn('::notice title=Re-run (#4203)::', done.stdout)

    def assertNotRerun(self, done: 'subprocess.CompletedProcess[str]', calls: 'list[str]',
                       why: 'str', level: 'str' = 'notice') -> 'None':
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse([call for call in calls if '-X POST' in call], calls)
        self.assertIn(f'::{level} title=Not re-run (#4203)::', done.stdout)
        self.assertIn(why, done.stdout)

    def test_the_lost_macos_leg_is_rerun_on_attempts_one_and_two(self) -> None:
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER}, attempt=attempt)
                done, calls = self.run_step(attempt)
                self.assertReran(done, calls)
                self.assertIn(f'as attempt {attempt + 1} of at most 3', done.stdout)
                self.assertIn(f'api --paginate repos/{REPO}/check-runs/{LOST["id"]}/annotations?per_page=100 '
                              '--jq .[].message', calls)

    def test_each_lost_job_is_read_and_the_run_rerun_once(self) -> None:
        windows = job('Python 3.15 on Windows (experimental)', 'cancelled', 158072132169)
        self.given([LOST, windows], {LOST['id']: NO_RUNNER, windows['id']: NO_RUNNER[:1]})
        done, calls = self.run_step()
        self.assertReran(done, calls)
        self.assertEqual(sum('rerun-failed-jobs' in call for call in calls), 1)
        self.assertIn('2 job(s) of attempt 1', done.stdout)

    def test_the_third_attempt_is_the_last(self) -> None:
        self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER}, attempt=3)
        done, calls = self.run_step(3)
        self.assertNotRerun(done, calls, 'attempt 3 of run 51154029077 is the last of 3')
        self.assertEqual(calls, [])

    def test_a_job_that_failed_for_another_reason_is_never_rerun(self) -> None:
        """Beside a lost leg too: a test that failed, a run cancelled by hand, a job with no annotation."""
        failed = job('Python graalpy-25.4 (part 1) (experimental)', 'failure', 201, 9)
        printed = job('Python 3.14t (experimental)', 'failure', 202, 9)
        cancelled = job('Python 3.15 on Windows (experimental)', 'cancelled', 203)
        bare = job('Python 3.15 on Windows (experimental)', 'cancelled', 204)
        timed_out = job('Python 3.15 on Windows (experimental)', 'timed_out', 205)
        annotations = {LOST['id']: NO_RUNNER, failed['id']: ['Process completed with exit code 1.'],
                       printed['id']: NO_RUNNER, cancelled['id']: ['The operation was canceled.'],
                       bare['id']: [], timed_out['id']: ['The job has exceeded the maximum execution time']}
        for other, why in ((failed, 'ran 9 step(s)'), (printed, 'ran 9 step(s)'),
                           (cancelled, 'carries no annotation'), (bare, 'carries no annotation'),
                           (timed_out, 'carries no annotation')):
            for jobs in ([other], [LOST, other], [other, LOST]):
                with self.subTest(job=other['id'], conclusion=other['conclusion'], beside_a_lost_leg=len(jobs) > 1):
                    self.given([*PASSED, *jobs], annotations)
                    done, calls = self.run_step()
                    self.assertNotRerun(done, calls, why)

    def test_a_neutral_job_passed(self) -> None:
        """A job concluding ``neutral`` did pass, so the steps it ran hold back no re-run."""
        neutral = job('Python 3.15 on Windows (experimental)', 'neutral', 206, 9)
        self.given([*PASSED, neutral, LOST], {LOST['id']: NO_RUNNER})
        done, calls = self.run_step()
        self.assertReran(done, calls)
        self.assertIn('1 job(s) of attempt 1', done.stdout)

    def test_a_job_naming_no_check_run_warns_before_its_annotations_are_read(self) -> None:
        """The check run's id reaches a query, so a URL not ending in a number passes the run over."""
        unnamed = {**LOST, 'check_run_url': f'https://api.github.com/repos/{REPO}/check-runs/latest'}
        self.given([*PASSED, unnamed], {LOST['id']: NO_RUNNER})
        done, calls = self.run_step()
        self.assertNotRerun(done, calls, "'Python 3.15 on macOS (experimental)' names no check run",
                            level='warning')
        self.assertFalse([call for call in calls if '/check-runs/' in call], calls)

    def test_a_run_rerun_since_is_left_alone(self) -> None:
        for latest in ({'run_attempt': 2, 'status': 'queued'}, {'run_attempt': 2, 'status': 'completed'},
                       {'run_attempt': 1, 'status': 'in_progress'}):
            with self.subTest(**latest):
                self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER}, latest=latest)
                done, calls = self.run_step()
                self.assertNotRerun(done, calls, 'has been re-run since attempt 1')

    def test_a_superseded_run_is_left_alone(self) -> None:
        """#1903: a newer push's run supersedes it, as ``current`` would have found."""
        self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER}, newest=NEWER_SHA)
        done, calls = self.run_step()
        self.assertNotRerun(done, calls, f'which {NEWER_SHA} has superseded on main')
        self.assertIn(f'api -X GET repos/{REPO}/actions/workflows/{WORKFLOW_ID}/runs -f branch=main -f event=push '
                      '-F per_page=1 --jq .workflow_runs[0].head_sha', calls)

    def test_a_run_whose_jobs_all_passed_is_left_alone(self) -> None:
        self.given(PASSED)
        done, calls = self.run_step()
        self.assertNotRerun(done, calls, 'no job of attempt 1 of run 51154029077 failed')

    def test_a_failed_call_warns_and_reruns_nothing(self) -> None:
        for missing, why in ((f'GET-repos_{REPO}_actions_runs_{RUN_ID}', 'could not read run'),
                             (f'GET-repos_{REPO}_actions_workflows_{WORKFLOW_ID}_runs', 'could not read the newest'),
                             (f'GET-repos_{REPO}_actions_runs_{RUN_ID}_attempts_1_jobs', 'could not list the jobs'),
                             (f'GET-repos_{REPO}_check-runs_{LOST["id"]}_annotations', 'could not read the annotations')):
            with self.subTest(missing=missing):
                self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER})
                (self.tmp / 'replies' / f'{missing.replace("/", "_")}.json').unlink()
                done, calls = self.run_step()
                self.assertNotRerun(done, calls, why, level='warning')

    def test_a_refused_rerun_warns(self) -> None:
        self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER}, rerun=False)
        done, _ = self.run_step()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('::warning title=Not re-run (#4203)::GitHub refused', done.stdout)

    def test_a_branch_but_main_or_develop_warns_before_any_call(self) -> None:
        """The job's ``if:`` allows the two alone, and the step holds to them as well."""
        self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER})
        for branch in ('feature', 'mainline', 'main ', 'develop/x', ''):
            with self.subTest(branch=branch):
                done, calls = self.run_step(HEAD_BRANCH=branch)
                self.assertNotRerun(done, calls, 'which is neither main nor develop', level='warning')
                self.assertEqual(calls, [])
        done, calls = self.run_step(HEAD_BRANCH='develop')
        self.assertIn(f'api -X GET repos/{REPO}/actions/workflows/{WORKFLOW_ID}/runs -f branch=develop -f event=push '
                      '-F per_page=1 --jq .workflow_runs[0].head_sha', calls)

    def test_an_id_or_sha_of_another_shape_stops_before_any_call(self) -> None:
        self.given([*PASSED, LOST], {LOST['id']: NO_RUNNER})
        for change, message in (({'RUN_ID': ''}, 'run id'), ({'RUN_ID': '7; id'}, 'run id'),
                                ({'RUN_ATTEMPT': '1x'}, 'run id'), ({'WORKFLOW_ID': '../x'}, 'run id'),
                                ({'HEAD_SHA': ''}, 'head sha'), ({'HEAD_SHA': HEAD_SHA.upper()}, 'head sha'),
                                ({'HEAD_SHA': HEAD_SHA[:-1]}, 'head sha')):
            with self.subTest(**change):
                done, calls = self.run_step(**change)
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn('::error::unexpected ', done.stdout)
                self.assertIn(message, done.stdout)
                self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
