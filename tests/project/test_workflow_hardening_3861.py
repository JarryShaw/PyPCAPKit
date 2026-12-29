# -*- coding: utf-8 -*-
"""#3861: every workflow holds the least token it needs, keeps none, and splices nothing.

* :class:`TestPermissions`: a workflow grants nothing at the top, so each job
  states the scopes it uses, but for the reusable Unit Tests and Cron Head and
  for Python Compatibility, at ``contents: read``. A caller grants what the
  called jobs use, and none of their jobs asks for a write scope.
* :class:`TestUntrustedInput`: no ``run:`` splices an expression into its shell
  text, which a branch name or a matrix value could turn into code; values reach
  scripts through ``env:``. No checkout keeps its token in the repository's git
  config for a later step to reuse: a push goes over the deploy key's ssh, or
  through ``gh auth setup-git`` with the release App's token. Coverage Comment
  stops on a head sha or run attempt of another shape before its first ``gh``
  call, and posts nothing for a run that uploaded no summary. Run against
  :data:`tests._support.FAKE_GH`, which applies its ``--jq`` with ``jq``, it
  comments on the open pull request whose head is the run's, by number, and on
  no other, editing its own earlier comment there rather than posting another.
* :class:`TestCaps`: every job that runs steps has a whole-minute
  ``timeout-minutes``. A call of a reusable workflow cannot take one, so it calls
  a workflow here, held to the same test.

"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess  # nosec: B404
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from tests._steps import BASH
from tests._support import FAKE_GH, bash_argv, scale_timeout

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): reads the workflow files, a question about the tree.
__tier__ = 'LATEST'

#: The workflows that grant a scope at the top, and the scope; every other grants none.
TOP_LEVEL = {
    'cron-head.yml': {'contents': 'read'},
    'python-compatibility.yml': {'contents': 'read'},
    'unit-tests.yml': {'contents': 'read'},
}
#: How a job-level ``uses:`` names a workflow of this repository.
LOCAL = './.github/workflows/'


def paths() -> 'list[pathlib.Path]':
    return sorted(_workflows.WORKFLOWS.glob('*.yml'))


def uncapped(jobs: 'dict[str, Any]') -> 'list[str]':
    """The jobs with no whole-minute ``timeout-minutes``, bar a call of a reusable workflow."""
    return [job_id for job_id, job in jobs.items()
            if 'uses' not in job and not isinstance(job.get('timeout-minutes'), int)]


def all_steps() -> 'Iterator[tuple[str, str, int, dict[str, Any]]]':
    """``(workflow, job, index, step)`` for every step of every workflow."""
    for path in paths():
        for job_id, job in _workflows.load(path.name)['jobs'].items():
            for index, step in enumerate(job.get('steps') or []):
                yield path.name, job_id, index, step


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestPermissions(unittest.TestCase):
    """The token each job holds."""

    def test_each_workflow_grants_its_scope_at_the_top(self) -> None:
        names = [path.name for path in paths()]
        self.assertLessEqual(set(TOP_LEVEL), set(names))
        for name in names:
            with self.subTest(workflow=name):
                self.assertEqual(_workflows.load(name)['permissions'], TOP_LEVEL.get(name, {}))

    def test_no_job_of_the_read_workflows_writes(self) -> None:
        """A called job may ask no more than its caller grants, and the callers grant ``contents: read``.

        Python Compatibility, which nothing calls, runs a pull request's code.

        """
        for name, top in TOP_LEVEL.items():
            for job_id, job in _workflows.load(name)['jobs'].items():
                scopes = job.get('permissions', top)
                with self.subTest(workflow=name, job=job_id):
                    self.assertNotIn('write', str(scopes))


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestUntrustedInput(unittest.TestCase):
    """What a pull request supplies stays data, and no checkout leaves its token behind."""

    def test_no_run_splices_an_expression(self) -> None:
        for name, job_id, index, step in all_steps():
            if 'run' in step:
                with self.subTest(workflow=name, job=job_id, step=step.get('name') or index):
                    self.assertNotIn('${{', step['run'])

    def test_no_checkout_persists_its_token(self) -> None:
        found = 0
        for name, job_id, index, step in all_steps():
            if str(step.get('uses', '')).startswith('actions/checkout@'):
                found += 1
                with self.subTest(workflow=name, job=job_id, step=index):
                    self.assertIs((step.get('with') or {}).get('persist-credentials'), False)
        self.assertTrue(found)

    def test_coverage_comment_posts_nothing_for_a_run_with_no_summary(self) -> None:
        """A run whose ``coverage`` job uploaded nothing stays green."""
        (step,) = _workflows.steps('coverage-comment.yml', 'comment')
        self.assertIn('if ! gh run download "$RUN_ID" --repo "$REPO" --pattern \'coverage-summary-*\' --dir "$dir"; '
                      'then\n  echo "::notice::Run $RUN_ID uploaded no coverage-summary artifact (the coverage job did '
                      'not get that far)."\n  exit 0\nfi\n', step['run'])

    @unittest.skipIf(not BASH or os.name == 'nt', 'needs bash and a POSIX shell')
    def test_coverage_comment_stops_on_a_head_sha_or_run_attempt_of_another_shape(self) -> None:
        """Each guard reads its own variable, before the first ``gh`` call puts either in a query."""
        (step,) = _workflows.steps('coverage-comment.yml', 'comment')
        first = re.search(r'^[^#\n]*\bgh ', step['run'], re.MULTILINE)
        assert first is not None, 'the comment step calls no gh'
        guards = step['run'][:first.start()]
        # The step's other variables are set too, as the runner sets them.
        env = {'PATH': os.environ.get('PATH', ''), 'LC_ALL': 'C', **{name: 'x' for name in step['env']},
               'RUN_ID': '7', 'RUN_ATTEMPT': '2', 'HEAD_SHA': '0123456789abcdef' * 2 + '01234567'}
        cases = [({}, 0, '')]
        cases += [({'HEAD_SHA': sha}, 1, '::error::unexpected head sha\n') for sha in ('', 'zz', 'ABCDEF', '"; id')]
        cases += [({'RUN_ATTEMPT': attempt}, 1, '::error::unexpected run attempt\n') for attempt in ('', '1x', '-1')]
        for change, status, output in cases:
            with self.subTest(**change):
                done = subprocess.run(bash_argv('-e', '-c', guards, executable=str(BASH)),  # nosec: B603
                                      env={**env, **change}, capture_output=True, text=True, check=False, timeout=30)
                self.assertEqual((done.returncode, done.stdout), (status, output), done.stderr)

    @unittest.skipIf(shutil.which('jq') is None or not BASH or os.name == 'nt', 'needs jq, bash and a POSIX shell')
    def test_coverage_comment_comments_on_the_open_pr_whose_head_is_the_runs(self) -> None:
        """The step under ``bash -e``, as a step with no ``shell:`` runs, against :data:`tests._support.FAKE_GH`.

        The API lists the open pull requests from the run's head branch, and the step takes the number of the one at
        the run's head sha. It edits the comment it posted for an earlier run rather than posting another.

        """
        (step,) = _workflows.steps('coverage-comment.yml', 'comment')
        self.assertNotIn('shell', step)
        repo, head, older = 'JarryShaw/PyPCAPKit', '0123456789abcdef' * 2 + '01234567', 'fedcba98' * 5
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3861-')
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / 'bin').mkdir()
        for name, text in (('gh', FAKE_GH), ('python3', f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B "$@"\n')):
            (root / 'bin' / name).write_text(text, encoding='utf-8')
            (root / 'bin' / name).chmod(0o755)
        summary = root / 'artifacts' / 'coverage-summary-1' / 'coverage-summary.json'
        summary.parent.mkdir(parents=True)
        summary.write_text(json.dumps({'tests': 'success', 'total': 100.0, 'python': '3.15',
                                       'packages': [['pcapkit/corekit', 10, 0, 4, 0, 100.0]]}), encoding='utf-8')
        replies, runner, calls = root / 'replies', root / 'runner', root / 'calls'
        replies.mkdir()
        runner.mkdir()
        prefix = f'repos_{repo.replace("/", "_")}'
        (replies / f'POST-{prefix}_issues_7_comments.json').write_text('{}', encoding='utf-8')
        (replies / f'PATCH-{prefix}_issues_comments_2718281828.json').write_text('{}', encoding='utf-8')
        jq = os.path.dirname(shutil.which('jq') or '')
        env = {**{name: 'x' for name in step['env']}, 'PATH': f'{root / "bin"}:{jq}:/usr/bin:/bin', 'LC_ALL': 'C',
               'REPO': repo, 'RUN_ID': '51336728506', 'RUN_ATTEMPT': '1', 'RUN_CONCLUSION': 'success',
               'HEAD_SHA': head, 'HEAD_OWNER': 'octo', 'HEAD_BRANCH': 'feature', 'RUNNER_TEMP': str(runner),
               'CALLS': str(calls), 'REPLIES': str(replies), 'ARTIFACTS': str(root / 'artifacts')}
        pull = {'number': 7, 'id': 3141592653, 'state': 'open', 'head': {'label': 'octo:feature', 'sha': head}}
        lookup = f'api -X GET repos/{repo}/pulls -f state=open -f head=octo:feature'
        read = [lookup, f'run download 51336728506 --repo {repo} --pattern coverage-summary-* --dir {runner}/coverage',
                f'api --paginate repos/{repo}/issues/7/comments']
        post = f'api -X POST repos/{repo}/issues/7/comments -F body=@{runner}/body.md'
        patch = f'api -X PATCH repos/{repo}/issues/comments/2718281828 -F body=@{runner}/body.md'
        # `None`: the comment the case before posted, beside a reader's quoting it and another of the bot's.
        for case, pulls, comments, made in (
                ('at the head', [pull], [], [*read, post]),
                ('commented before', [pull], None, [*read, patch]),
                ('at an older sha', [{**pull, 'head': {**pull['head'], 'sha': older}}], [], [lookup]),
                ('none open', [], [], [lookup])):
            with self.subTest(case=case):
                if comments is None:
                    body = (runner / 'body.md').read_text(encoding='utf-8')
                    comments = [{'id': 1, 'user': {'login': 'octo'}, 'body': f'> {body}'},
                                {'id': 2, 'user': {'login': 'github-actions[bot]'}, 'body': 'Another report'},
                                {'id': 2718281828, 'user': {'login': 'github-actions[bot]'}, 'body': body}]
                (replies / f'GET-{prefix}_issues_7_comments.json').write_text(json.dumps(comments), encoding='utf-8')
                (replies / f'GET-{prefix}_pulls.json').write_text(json.dumps(pulls), encoding='utf-8')
                calls.write_text('', encoding='utf-8')
                done = subprocess.run(bash_argv('-e', '-c', step['run'], executable=str(BASH)),  # nosec: B603
                                      env=env, capture_output=True, text=True, check=False, timeout=scale_timeout(60))
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                # Each call's --jq is the step's own, which the stand-in applies.
                lines = calls.read_text(encoding='utf-8').splitlines()
                self.assertEqual([call.partition(' --jq ')[0] for call in lines], made)
                notice = f'::notice::No open PR has {head} as its head; nothing to comment on.\n'
                self.assertEqual(done.stdout, '' if len(made) > 1 else notice)


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestCaps(unittest.TestCase):
    """No job runs to GitHub's six-hour limit."""

    def test_every_job_that_runs_steps_is_capped(self) -> None:
        for path in paths():
            with self.subTest(workflow=path.name):
                self.assertEqual(uncapped(_workflows.load(path.name)['jobs']), [])

    def test_every_call_is_of_a_workflow_here(self) -> None:
        """So the called jobs are held to :meth:`test_every_job_that_runs_steps_is_capped`."""
        calls = 0
        for path in paths():
            for job_id, job in _workflows.load(path.name)['jobs'].items():
                if 'uses' in job:
                    calls += 1
                    with self.subTest(workflow=path.name, job=job_id):
                        self.assertTrue(job['uses'].startswith(LOCAL), job['uses'])
                        self.assertTrue((_workflows.WORKFLOWS / job['uses'][len(LOCAL):]).is_file(), job['uses'])
        self.assertTrue(calls)

    def test_the_cap_check_exempts_a_call_alone(self) -> None:
        jobs = {
            'call': {'uses': f'{LOCAL}unit-tests.yml'},
            'capped': {'runs-on': 'ubuntu-latest', 'timeout-minutes': 5, 'steps': [{'run': 'true'}]},
            'uncapped': {'runs-on': 'ubuntu-latest', 'steps': [{'run': 'true'}]},
            'expression': {'runs-on': 'ubuntu-latest', 'timeout-minutes': '${{ matrix.cap }}',
                           'steps': [{'run': 'true'}]},
            'quoted-cap': {'runs-on': 'ubuntu-latest', 'timeout-minutes': '5', 'steps': [{'run': 'true'}]},
        }
        self.assertEqual(uncapped(jobs), ['uncapped', 'expression', 'quoted-cap'])


if __name__ == '__main__':
    unittest.main()
