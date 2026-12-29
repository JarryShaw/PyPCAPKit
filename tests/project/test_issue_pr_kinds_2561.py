# -*- coding: utf-8 -*-
"""#2561: Issue and PR Kinds proposes a refresh of the #1103 roles test's snapshot.

:file:`.github/workflows/cron-issue-pr-kinds.yml` runs :file:`util/issue_pr_kinds.py`
every Monday and on dispatch. ``detect`` regenerates
:file:`tests/project/issue_pr_roles_fixtures/kinds.json` with a read-only token;
``pr``, in ``release-app``, commits it on ``bot/issue-pr-kinds`` with the
release App's token and opens that branch's pull request. ``main`` is never pushed.

* :class:`TestTheWorkflow` pins the triggers, the permissions and the guard on
  ``pr``; :mod:`tests.project.test_release_app_environment_2648` pins the one
  secret's readers.
* :class:`TestDeciding` runs ``--github-output``'s decision against a stand-in
  for :program:`git` and :program:`gh`.
* :class:`TestPublishing` runs ``--publish`` against the same stand-in: the
  lease, the recreated branch and the pull request it opens or leaves.

:mod:`tests.project.test_docs_issue_pr_roles_1103_unit` checks the file's form.

"""

from __future__ import annotations

import io
import os
import pathlib
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests import _workflows
from tests.project.test_release_gates import evaluate_condition
from util import issue_pr_kinds

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): reads the workflow and runs the script against stand-ins.
__tier__ = 'LATEST'

WORKFLOW = 'cron-issue-pr-kinds.yml'
#: The kinds file a stand-in run proposes.
TEXT = issue_pr_kinds.render({2: 'issue', 3: 'pr'})


def done(returncode: 'int' = 0, stdout: 'str' = '', stderr: 'str' = '') -> 'subprocess.CompletedProcess[str]':
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


class FakeRun:
    """A stand-in for :func:`util.issue_pr_kinds.run`: each call recorded, each answered by ``reply``."""

    def __init__(self, reply: 'Callable[[tuple[str, ...]], subprocess.CompletedProcess[str]]') -> None:
        self.calls = []  # type: list[tuple[str, ...]]
        self.reply = reply
        self.printed = ''

    def __call__(self, *argv: 'str', check: 'bool' = True) -> 'subprocess.CompletedProcess[str]':
        self.calls.append(argv)
        result = self.reply(argv)
        if check and result.returncode:
            raise RuntimeError(f'{argv} failed')
        return result

    def made(self, *prefix: 'str') -> 'list[tuple[str, ...]]':
        return [call for call in self.calls if call[:len(prefix)] == prefix]


class TestTheWorkflow(unittest.TestCase):
    """``detect`` with no secret, ``pr`` with the App's token from ``release-app``."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.spec = _workflows.load(WORKFLOW)
        cls.jobs = cls.spec['jobs']

    def step(self, job: 'str', label: 'str') -> 'dict[str, Any]':
        return next(step for step in self.jobs[job]['steps'] if step.get('name') == label)

    def test_it_runs_on_a_schedule_and_on_dispatch_one_at_a_time(self) -> None:
        self.assertEqual(self.spec['name'], 'Issue and PR Kinds')
        self.assertEqual(self.spec['on'], {'schedule': [{'cron': '17 6 * * 1'}], 'workflow_dispatch': None})
        self.assertEqual(self.spec['permissions'], {})
        self.assertEqual(self.spec['concurrency'], {'group': 'issue-pr-kinds', 'cancel-in-progress': False})
        self.assertEqual(sorted(self.jobs), ['detect', 'pr'])

    def test_a_read_outside_a_step_or_not_by_name_is_caught(self) -> None:
        """Each of :data:`tests._workflows.FORMS` in ``detect``, beside a token spent as text, and what it is named."""
        for where, value, name in _workflows.FORMS:
            with self.subTest(where=where, value=value):
                spec = _workflows.load(WORKFLOW)
                job = spec['jobs']['detect']
                run = next(step for step in job['steps'] if step.get('name') == 'Regenerate the kinds')
                run['env']['GH_TOKEN'] = 'token'
                target = {'workflow': spec, 'job': job, 'step': run}[where]
                target.setdefault('env', {})['LEAKED'] = value
                self.assertEqual(_workflows.job_reads(spec, 'detect'), {name})

    def test_detect_reads_only_and_decides_with_the_script(self) -> None:
        job = self.jobs['detect']
        self.assertEqual(job['permissions'], {'contents': 'read', 'issues': 'read', 'pull-requests': 'read'})
        self.assertNotIn('environment', job)
        self.assertEqual(_workflows.job_reads(self.spec, 'detect'), {'github.token'})
        regenerate = self.step('detect', 'Regenerate the kinds')
        self.assertEqual(regenerate['run'], 'python3 util/issue_pr_kinds.py --github-output')
        self.assertEqual(regenerate['env'], {'GH_TOKEN': '${{ github.token }}'})
        self.assertEqual(job['outputs'], {'publish': '${{ steps.regenerate.outputs.publish }}'})
        upload = self.step('detect', 'Upload the kinds')
        self.assertEqual(upload['with']['path'], issue_pr_kinds.PATH)
        self.assertEqual(upload['if'], "${{ steps.regenerate.outputs.publish == 'true' }}")
        self.assertEqual(self.step('detect', 'Say why no pull request opens')['if'],
                         "${{ steps.regenerate.outputs.publish == 'true' && vars.RELEASE_APP_CLIENT_ID == '' }}")

    def test_pr_runs_only_with_something_to_propose_the_app_and_main(self) -> None:
        condition = self.jobs['pr']['if']
        for publish, client, ref, expected in (('true', 'Iv23example', 'refs/heads/main', True),
                                               ('true', '', 'refs/heads/main', False),
                                               ('false', 'Iv23example', 'refs/heads/main', False),
                                               ('true', 'Iv23example', 'refs/heads/feature', False)):
            with self.subTest(publish=publish, client=client, ref=ref):
                state = {'needs': {'detect': {'outputs': {'publish': publish}}},
                         'vars': {'RELEASE_APP_CLIENT_ID': client}, 'github': {'ref': ref}}
                self.assertIs(evaluate_condition(condition, state), expected)

    def test_pr_runs_in_release_app_and_pushes_through_the_script(self) -> None:
        """test_release_app_environment_2648.py pins the key check and the mint step, the steps reading a secret."""
        job = self.jobs['pr']
        self.assertEqual(job['environment'], 'release-app')
        self.assertEqual(job['needs'], 'detect')
        self.assertEqual(job['permissions'], {'actions': 'read'})
        push = self.step('pr', 'Push the kinds and open or update their pull request')
        # #3861: the checkout keeps no token, so gh hands git the App's.
        setup, publish = push['run'].splitlines()
        self.assertEqual(setup, 'gh auth setup-git')
        self.assertEqual(publish.split()[:4], ['python3', 'util/issue_pr_kinds.py', '--publish',
                                               '"$RUNNER_TEMP/kinds/kinds.json"'])
        self.assertEqual(push['env']['GH_TOKEN'], '${{ steps.app.outputs.token }}')
        text = (_workflows.WORKFLOWS / WORKFLOW).read_text(encoding='utf-8')
        self.assertNotIn('git push', text)
        self.assertEqual(issue_pr_kinds.BRANCH, 'bot/issue-pr-kinds')
        self.assertEqual(issue_pr_kinds.BASE, 'main')


class TestDeciding(unittest.TestCase):
    """``publish`` is true for a change the open pull request does not already hold."""

    def decide(self, changed: 'bool', open_pr: 'bool', held: 'str') -> 'tuple[bool, FakeRun]':
        def reply(argv: 'tuple[str, ...]') -> 'subprocess.CompletedProcess[str]':
            if argv[:2] == ('git', 'diff'):
                return done(1 if changed else 0)
            if argv[:3] == ('gh', 'pr', 'list'):
                return done(stdout='41\n' if open_pr else '')
            return done(stdout=held)

        fake = FakeRun(reply)
        with mock.patch.object(issue_pr_kinds, 'run', fake):
            return issue_pr_kinds.should_publish('o/r', TEXT), fake

    def test_each_case(self) -> None:
        # A branch still holding the text, its pull request closed, is proposed again.
        for changed, open_pr, held, expected in ((False, True, 'other', False), (True, False, '', True),
                                                 (True, False, TEXT, True), (True, True, TEXT, False),
                                                 (True, True, 'other', True)):
            with self.subTest(changed=changed, open_pr=open_pr, held=held[:5]):
                decided, fake = self.decide(changed, open_pr, held)
                self.assertIs(decided, expected)
                self.assertEqual(fake.calls[0], ('git', 'diff', '--quiet', '--', issue_pr_kinds.PATH))
                if open_pr and changed:
                    self.assertEqual(fake.calls[-1], ('gh', 'api', '-H', 'Accept: application/vnd.github.raw',
                                                      f'repos/o/r/contents/{issue_pr_kinds.PATH}'
                                                      f'?ref={issue_pr_kinds.BRANCH}'))
                elif changed:
                    self.assertEqual(fake.made('gh', 'api'), [])

    def test_a_branch_copy_it_cannot_read_is_proposed_again(self) -> None:
        fake = FakeRun(lambda argv: done(stdout='41\n') if argv[:3] == ('gh', 'pr', 'list') else done(1))
        with mock.patch.object(issue_pr_kinds, 'run', fake):
            self.assertIs(issue_pr_kinds.should_publish('o/r', TEXT), True)

    def test_the_open_pull_request_is_this_repositorys_into_main(self) -> None:
        """A fork's branch of that name, or another branch into ``main``, is not the bot's."""
        fake = FakeRun(lambda argv: done(stdout='41\n'))
        with mock.patch.object(issue_pr_kinds, 'run', fake):
            self.assertEqual(issue_pr_kinds.open_pull_request('o/r'), '41')
        self.assertEqual(fake.made('gh', 'pr', 'list'), [
            ('gh', 'pr', 'list', '--repo', 'o/r', '--head', 'bot/issue-pr-kinds', '--base', 'main',
             '--state', 'open', '--json', 'number,isCrossRepository',
             '--jq', '.[] | select(.isCrossRepository | not) | .number')])

    def test_main_writes_the_decision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output, kinds = pathlib.Path(tmp, 'out'), pathlib.Path(tmp, 'kinds.json')
            with mock.patch.dict(os.environ, {'GITHUB_OUTPUT': str(output)}), \
                    mock.patch.object(issue_pr_kinds, 'fetch', return_value={2: 'issue', 3: 'pr'}), \
                    mock.patch.object(issue_pr_kinds, 'should_publish', return_value=True) as decide, \
                    mock.patch('sys.stdout', new_callable=io.StringIO):
                self.assertEqual(issue_pr_kinds.main(['--github-output', '--output', str(kinds)]), 0)
            self.assertEqual(output.read_text('utf-8'), 'publish=true\n')
            self.assertEqual(decide.call_args.args[1], TEXT)

    def test_the_repo_is_github_repository_else_this_one(self) -> None:
        for env, expected in (({'GITHUB_REPOSITORY': 'o/r'}, 'o/r'), ({'GITHUB_REPOSITORY': ''}, issue_pr_kinds.REPO)):
            with self.subTest(env=env), tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env), \
                    mock.patch.object(issue_pr_kinds, 'fetch', return_value={2: 'issue'}) as fetch, \
                    mock.patch('sys.stdout', new_callable=io.StringIO):
                self.assertEqual(issue_pr_kinds.main(['--output', str(pathlib.Path(tmp, 'kinds.json'))]), 0)
                fetch.assert_called_once_with(expected)


class TestPublishing(unittest.TestCase):
    """``--publish`` moves only :data:`util.issue_pr_kinds.BRANCH` and opens its pull request once."""

    def publish(self, staged: 'bool' = True, remote: 'str' = '', pushes: 'tuple[str, ...]' = ('',),
                open_pr: 'bool' = False, bot_id: 'str' = '7') -> 'FakeRun':
        results = list(pushes)

        def reply(argv: 'tuple[str, ...]') -> 'subprocess.CompletedProcess[str]':
            if argv[:3] == ('git', 'diff', '--cached'):
                return done(1 if staged else 0)
            if argv[:2] == ('git', 'ls-remote'):
                return done(stdout=f'{remote}\trefs/heads/{issue_pr_kinds.BRANCH}\n' if remote else '')
            if argv[:2] == ('git', 'push') and argv[-1].startswith('HEAD:'):
                stderr = results.pop(0)
                return done(1 if stderr else 0, stderr=stderr)
            if argv[:3] == ('gh', 'pr', 'list'):
                return done(stdout='41\n' if open_pr else '')
            if argv[:3] == ('gh', 'pr', 'create'):
                return done(stdout='https://github.com/o/r/pull/42\n')
            return done()

        fake = FakeRun(reply)
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp, 'kinds.json')
            source.write_text(TEXT, encoding='utf-8')
            with mock.patch.object(issue_pr_kinds, 'run', fake), \
                    mock.patch.object(issue_pr_kinds, 'OUTPUT', pathlib.Path(tmp, 'out.json')), \
                    mock.patch.dict(os.environ, {'APP_SLUG': 'pcapkit-release', 'APP_BOT_ID': bot_id}), \
                    mock.patch('sys.stdout', new_callable=io.StringIO) as out:
                self.assertEqual(issue_pr_kinds.publish('o/r', source, 'https://run'), 0)
                self.assertEqual(pathlib.Path(tmp, 'out.json').read_text('utf-8'), TEXT)
            fake.printed = out.getvalue()
        return fake

    def test_nothing_staged_pushes_nothing(self) -> None:
        fake = self.publish(staged=False)
        self.assertEqual(fake.made('git', 'commit'), [])
        self.assertEqual(fake.made('git', 'push'), [])

    def test_a_new_branch_is_pushed_and_its_pull_request_opened(self) -> None:
        fake = self.publish()
        staged = fake.calls.index(('git', 'add', '--', issue_pr_kinds.PATH))
        self.assertLess(staged, fake.calls.index(('git', 'diff', '--cached', '--quiet')))
        self.assertEqual(fake.made('git', '-c'), [
            ('git', '-c', 'user.name=pcapkit-release[bot]', '-c',
             'user.email=7+pcapkit-release[bot]@users.noreply.github.com', 'commit', '--quiet', '-m',
             issue_pr_kinds.TITLE)])
        self.assertEqual(fake.made('git', 'ls-remote'),
                         [('git', 'ls-remote', '--heads', 'origin', f'refs/heads/{issue_pr_kinds.BRANCH}')])
        self.assertEqual(fake.made('git', 'push'), [
            ('git', 'push', f'--force-with-lease=refs/heads/{issue_pr_kinds.BRANCH}:', 'origin',
             f'HEAD:refs/heads/{issue_pr_kinds.BRANCH}')])
        created, = fake.made('gh', 'pr', 'create')
        self.assertEqual(created[:-1], ('gh', 'pr', 'create', '--repo', 'o/r', '--base', 'main', '--head',
                                        issue_pr_kinds.BRANCH, '--title', issue_pr_kinds.TITLE, '--body'))
        self.assertEqual(created[-1], issue_pr_kinds.body(TEXT, 'https://run'))

    def test_an_open_pull_request_is_updated_by_the_push_alone(self) -> None:
        fake = self.publish(remote='a' * 40, open_pr=True)
        self.assertEqual(fake.made('git', 'push')[0][2], f'--force-with-lease=refs/heads/{issue_pr_kinds.BRANCH}:'
                                                         f'{"a" * 40}')
        self.assertEqual(fake.made('gh', 'pr', 'create'), [])

    def test_a_workflow_change_on_main_recreates_the_branch(self) -> None:
        """The branch is deleted under its lease and pushed afresh, and one pull request opens from it."""
        fake = self.publish(remote='a' * 40, pushes=(f'refusing {issue_pr_kinds.WORKFLOWS_REFUSAL}', ''))
        ref = f'refs/heads/{issue_pr_kinds.BRANCH}'
        lease = f'--force-with-lease={ref}:'
        pushes = fake.made('git', 'push')
        self.assertEqual(pushes, [('git', 'push', lease + 'a' * 40, 'origin', f'HEAD:{ref}'),
                                  ('git', 'push', lease + 'a' * 40, 'origin', f':{ref}'),
                                  ('git', 'push', lease, 'origin', f'HEAD:{ref}')])
        created = fake.made('gh', 'pr', 'create')
        self.assertEqual(len(created), 1)
        self.assertGreater(fake.calls.index(created[0]), fake.calls.index(pushes[-1]))
        self.assertEqual(created[0][created[0].index('--head') + 1], issue_pr_kinds.BRANCH)
        self.assertEqual(created[0][created[0].index('--base') + 1], 'main')
        # The branch exists here with no pull request open, so the log promises none closing.
        self.assertIn('its open pull request, if any, closes and a new one opens', fake.printed)

    def test_the_commit_is_the_apps(self) -> None:
        """Made as the App's bot, its id in the address where the id is a number; a slug naming no App is
        refused before anything runs."""
        for bot_id, email in (('7', '7+pcapkit-release[bot]'), ('', 'pcapkit-release[bot]'),
                              ('id', 'pcapkit-release[bot]')):
            with self.subTest(bot_id=bot_id):
                commit, = self.publish(bot_id=bot_id).made('git', '-c')
                self.assertIn(f'user.email={email}@users.noreply.github.com', commit)
        for slug in ('', 'not a slug', None):
            fake = FakeRun(lambda argv: done())
            with self.subTest(slug=slug), mock.patch.object(issue_pr_kinds, 'run', fake), \
                    mock.patch.dict(os.environ, {'APP_SLUG': slug or ''}), self.assertRaises(ValueError):
                if slug is None:
                    del os.environ['APP_SLUG']
                issue_pr_kinds.publish('o/r', pathlib.Path('unread.json'), 'https://run')
            self.assertEqual(fake.calls, [])

    def test_main_publishes_and_fetches_nothing(self) -> None:
        argv = ['--repo', 'o/r', '--publish', 'kinds.json', '--run-url', 'https://run']
        with mock.patch.object(issue_pr_kinds, 'fetch', side_effect=AssertionError('fetched')), \
                mock.patch.object(issue_pr_kinds, 'publish', return_value=0) as publish:
            self.assertEqual(issue_pr_kinds.main(argv), 0)
        publish.assert_called_once_with('o/r', pathlib.Path('kinds.json'), 'https://run')
        # With no --run-url, it names no run.
        with mock.patch.object(issue_pr_kinds, 'fetch', side_effect=AssertionError('fetched')), \
                mock.patch.object(issue_pr_kinds, 'publish', return_value=0) as publish:
            self.assertEqual(issue_pr_kinds.main(argv[:-2]), 0)
        publish.assert_called_once_with('o/r', pathlib.Path('kinds.json'), '')

    def test_another_push_failure_raises(self) -> None:
        with self.assertRaises(RuntimeError):
            self.publish(remote='a' * 40, pushes=('rejected: stale info',))

    def test_a_template_with_no_placeholder_ends_with_the_description(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, 'template.md')
            path.write_text('- [ ] `test`\n\n', encoding='utf-8')
            with mock.patch.object(issue_pr_kinds, 'TEMPLATE', path):
                text = issue_pr_kinds.body(TEXT, 'https://run')
        self.assertTrue(text.startswith('- [x] `test`\n\nRegenerated `'), text)
        self.assertTrue(text.endswith(' rather than this branch.\n'), text)

    def test_the_body_fills_in_the_template(self) -> None:
        text = issue_pr_kinds.body(TEXT, 'https://run')
        self.assertIn('- [x] `test`', text)
        self.assertIn('up to #3', text)
        self.assertIn('Opened by the Issue and PR Kinds workflow (https://run); a later run', text)
        # With no run, it names none.
        self.assertIn('Opened by the Issue and PR Kinds workflow; a later run', issue_pr_kinds.body(TEXT, ''))
        # #4360: the description takes the placeholder's line, under its heading.
        self.assertIn('### Description of Your *Pull Request* and Other Information\n\nRegenerated `', text)
        self.assertTrue(text.endswith(' rather than this branch.\n'), text[-40:])
        self.assertNotIn('Explanation of your *pull request*', text)
        self.assertIn('[Searched]', text)

    def test_the_body_marks_the_templates_changelog_box_not_applicable(self) -> None:
        boxes = [line for line in issue_pr_kinds.TEMPLATE.read_text(encoding='utf-8').splitlines()
                 if line.startswith('- [ ] ') and 'changelog' in line]
        self.assertEqual(len(boxes), 1, boxes)
        text = issue_pr_kinds.body(TEXT, 'https://run')
        self.assertIn(f'{boxes[0]} — N/A — centralised in #657\n', text)
        self.assertEqual(text.count('N/A — centralised in #657'), 1)


class TestRun(unittest.TestCase):
    """:func:`util.issue_pr_kinds.run` itself, which :class:`FakeRun` stands in for everywhere else."""

    def test_a_failure_raises_unless_check_is_false(self) -> None:
        fail = (sys.executable, '-c', 'import sys; print("why", file=sys.stderr); sys.exit(3)')
        with self.assertRaises(RuntimeError) as caught:
            issue_pr_kinds.run(*fail)
        self.assertEqual(str(caught.exception), f'{sys.executable} -c failed (3): why')
        self.assertEqual(issue_pr_kinds.run(*fail, check=False).returncode, 3)
        self.assertEqual(issue_pr_kinds.run(sys.executable, '-c', 'print("out")').stdout, 'out\n')


if __name__ == '__main__':
    unittest.main()
