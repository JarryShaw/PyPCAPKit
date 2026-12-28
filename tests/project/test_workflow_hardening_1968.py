# -*- coding: utf-8 -*-
"""#1968: no third-party code after the deploy key, and permissions stated in every workflow.

* :class:`TestNoThirdPartyCodeAfterTheDeployKey`: ``webfactory/ssh-agent``
  exports the deploy key's agent socket to every later step of its job, so no
  later step may run an action from outside ``actions/``, ``github/`` or this
  repository, as ``tj-actions/verify-changed-files`` would in Vendor Update and
  Conda Update.
* :class:`TestTheChangedFilesStep` runs the ``Verify Changed files`` script that
  stands in for that action, in a throwaway repository, on paths a crawl could
  write.
* :class:`TestEveryWorkflowDeclaresPermissions`: a workflow without top-level
  ``permissions:`` hands the repository default to any job without its own.
  GitHub Pages builds a pull request's tree, so that build holds ``contents:
  read`` and the push to ``gh-pages`` is a job of its own.
* :class:`TestPublishSkipsAnOlderBuild` runs ``Check gh-pages holds no newer build``
  against :data:`tests._support.FAKE_GH`, which applies the step's ``--jq`` with
  ``jq``: only a build behind the one ``gh-pages`` holds skips the publish.

Read with :func:`yaml.safe_load`, from the test extra.

"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._support import FAKE_GH, bash_argv, disable_git_maintenance, scale_timeout
from tests._workflows import HAS_YAML, NO_YAML
from tests.project.test_release_gates import STATUS, job_blocks, job_runs

if TYPE_CHECKING:
    from typing import Any, Optional

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'

#: The action that loads the deploy key into an agent for the rest of the job.
DEPLOY_KEY_ACTION = 'webfactory/ssh-agent@'
#: Owners whose actions may run with the deploy key loaded: GitHub's own, and
#: ``./`` for an action in this repository.
FIRST_PARTY = ('actions/', 'github/', './')
#: The jobs that load the deploy key and then commit, where ``Verify Changed
#: files`` runs (#1968).
CHANGED_FILES_JOBS = (('cron-vendor.yml', 'vendor-update'), ('cron-conda.yml', 'conda-update'))
#: The step's id, which every reader of its outputs names.
STEP_ID = 'verify-changed-files'


def workflow(name: 'str') -> 'dict[Any, Any]':
    import yaml  # pylint: disable=import-outside-toplevel
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding='utf-8'))


def step(name: 'str', job: 'str') -> 'dict[str, Any]':
    found = [entry for entry in workflow(name)['jobs'][job]['steps'] if entry.get('id') == STEP_ID]
    if len(found) != 1:
        raise AssertionError(f'{name}: `{job}` has {len(found)} steps with id {STEP_ID!r}')
    return found[0]


@unittest.skipUnless(HAS_YAML, NO_YAML)
class TestNoThirdPartyCodeAfterTheDeployKey(unittest.TestCase):
    """Every step after ``webfactory/ssh-agent`` uses a first-party action, or none."""

    def test_no_job_runs_a_third_party_action_after_the_key(self) -> None:
        keyed = []  # type: list[tuple[str, str]]
        for path in sorted(WORKFLOWS.glob('*.yml')):
            for job_id, job in (workflow(path.name).get('jobs') or {}).items():
                steps = job.get('steps') or []
                loads = [index for index, entry in enumerate(steps)
                         if str(entry.get('uses', '')).startswith(DEPLOY_KEY_ACTION)]
                if not loads:
                    continue
                keyed.append((path.name, job_id))
                for entry in steps[loads[0] + 1:]:
                    uses = str(entry.get('uses', ''))
                    with self.subTest(workflow=path.name, job=job_id, step=entry.get('name') or uses):
                        self.assertTrue(not uses or uses.startswith(FIRST_PARTY),
                                        f'{uses} runs with the deploy key loaded')
        # Not vacuous: the jobs #1968 was about are among those that load the key.
        for where in CHANGED_FILES_JOBS:
            self.assertIn(where, keyed)

    def test_the_changed_files_step_is_a_script(self) -> None:
        """The same script in both jobs, so neither can drift from the other."""
        scripts = set()
        for name, job in CHANGED_FILES_JOBS:
            entry = step(name, job)
            with self.subTest(workflow=name):
                self.assertNotIn('uses', entry)
                self.assertEqual(entry['name'], 'Verify Changed files')
                scripts.add(entry['run'])
        self.assertEqual(len(scripts), 1)

    def test_the_list_reaches_a_script_only_through_env(self) -> None:
        """The list is file names; spliced into a ``run:`` it would be shell text."""
        output = f'steps.{STEP_ID}.outputs.changed_files'
        for name, job in CHANGED_FILES_JOBS:
            readers = 0
            for entry in workflow(name)['jobs'][job]['steps']:
                with self.subTest(workflow=name, step=entry.get('name')):
                    self.assertNotIn(output, str(entry.get('run', '')))
                    readers += output in str(entry.get('env', {}))
            with self.subTest(workflow=name):
                self.assertGreater(readers, 0, f'nothing in {name} reads {output}')


@unittest.skipUnless(HAS_YAML, NO_YAML)
class TestTheChangedFilesStep(unittest.TestCase):
    """``Verify Changed files``' script, in a throwaway repository, as ``bash -e`` runs it."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.repo = self.root / 'repo'
        home = self.root / 'home'
        home.mkdir()
        (home / '.gitconfig').write_text(
            '[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n'
            '[user]\n\tname = Jarry Shaw\n\temail = jarryshaw@icloud.com\n', encoding='utf-8')
        self.env = {'PATH': os.environ.get('PATH', ''), 'HOME': str(home),
                    'XDG_CONFIG_HOME': str(home / '.config'), 'GIT_CONFIG_NOSYSTEM': '1',
                    'LC_ALL': 'C'}
        self.git('init', '-q', str(self.repo), cwd=self.root)
        disable_git_maintenance(self.repo)
        for path in ('pcapkit/const/a.py', 'pcapkit/const/b.py', 'conda/requirements.txt'):
            self.write(path, 'x = 1\n')
        self.write('.gitignore', 'build/\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'base')

    def git(self, *args: 'str', cwd: 'Optional[pathlib.Path]' = None) -> 'str':
        result = subprocess.run(['git', *args], cwd=cwd or self.repo, env=self.env,
                                capture_output=True, text=True, check=False, timeout=scale_timeout(30))
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def write(self, path: 'str', text: 'str') -> None:
        file = self.repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding='utf-8')

    def run_step(self) -> 'dict[str, str]':
        """The step's outputs, each ``GITHUB_OUTPUT`` line read as ``key=value``."""
        script = self.root / 'step.sh'
        script.write_text(step(*CHANGED_FILES_JOBS[0])['run'], encoding='utf-8')
        output = self.root / 'step.output'
        output.write_text('', encoding='utf-8')
        result = subprocess.run(bash_argv('-e', str(script)), cwd=self.repo,
                                env=dict(self.env, GITHUB_OUTPUT=str(output)),
                                capture_output=True, text=True, check=False, timeout=scale_timeout(60))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        outputs = {}  # type: dict[str, str]
        for line in output.read_text(encoding='utf-8').splitlines():
            key, sep, value = line.partition('=')
            self.assertTrue(sep, f'{line!r} is not a `key=value` line')
            self.assertNotIn(key, outputs)
            outputs[key] = value
        return outputs

    def test_nothing_changed(self) -> None:
        self.write('build/out.txt', 'ignored\n')
        self.assertEqual(self.run_step(), {'files_changed': 'false'})

    def test_modified_untracked_and_deleted_files(self) -> None:
        self.write('pcapkit/const/a.py', 'x = 2\n')
        self.write('pcapkit/const/new/c.py', 'x = 3\n')
        (self.repo / 'pcapkit/const/b.py').unlink()
        self.write('build/out.txt', 'ignored\n')
        self.assertEqual(self.run_step(), {
            'files_changed': 'true',
            'changed_files': 'pcapkit/const/a.py pcapkit/const/b.py pcapkit/const/new/c.py',
        })

    def test_a_staged_change_counts(self) -> None:
        """``git commit -a`` carries it, so it is a change to commit."""
        self.write('conda/requirements.txt', 'y\n')
        self.git('add', 'conda/requirements.txt')
        self.assertEqual(self.run_step(), {'files_changed': 'true', 'changed_files': 'conda/requirements.txt'})

    def test_awkward_names_stay_one_line_and_never_run(self) -> None:
        """git C-quotes a space, a newline or a quote, so the output file stays
        ``key=value`` lines, and a name holding ``$(...)`` is data.

        """
        names = ('pcapkit/const/a b.py', 'pcapkit/const/n\nl.py', 'pcapkit/const/q"t.py',
                 'pcapkit/const/$(touch ran).py', 'pcapkit/const/`touch ran`.py')
        for name in names:
            self.write(name, 'x = 4\n')
        outputs = self.run_step()
        self.assertEqual(outputs['files_changed'], 'true')
        self.assertEqual(set(outputs), {'files_changed', 'changed_files'})
        for quoted in ('"pcapkit/const/$(touch ran).py"', '"pcapkit/const/`touch ran`.py"',
                       '"pcapkit/const/a b.py"', '"pcapkit/const/n\\nl.py"', '"pcapkit/const/q\\"t.py"'):
            self.assertIn(quoted, outputs['changed_files'])
        self.assertFalse((self.repo / 'ran').exists())
        self.assertFalse((self.repo / 'pcapkit/const/ran').exists())


@unittest.skipUnless(HAS_YAML, NO_YAML)
class TestEveryWorkflowDeclaresPermissions(unittest.TestCase):
    """A top-level ``permissions:`` in every workflow, and no write scope for a pull request's build."""

    def test_every_workflow_declares_them(self) -> None:
        paths = sorted(WORKFLOWS.glob('*.yml'))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(workflow=path.name):
                self.assertIn('permissions', workflow(path.name))

    def test_where_every_job_declares_its_own_the_default_is_nothing(self) -> None:
        """So the top-level block changes none of them."""
        for name in ('create-release.yml', 'codeql-analysis.yml'):
            spec = workflow(name)
            with self.subTest(workflow=name):
                self.assertEqual(spec['permissions'], {})
                for job_id, job in spec['jobs'].items():
                    with self.subTest(job=job_id):
                        self.assertIn('permissions', job)

    def test_a_pull_request_builds_the_docs_with_read_only_contents(self) -> None:
        spec = workflow('deploy-pages.yml')
        jobs = job_blocks((WORKFLOWS / 'deploy-pages.yml').read_text(encoding='utf-8'))
        self.assertEqual(spec['permissions'], {})
        build, publish = spec['jobs']['deploy-pages'], spec['jobs']['publish-pages']
        self.assertEqual(build['permissions'], {'contents': 'read'})
        self.assertEqual(publish['permissions'], {'actions': 'read', 'contents': 'write'})
        self.assertEqual(publish['needs'], ['deploy-pages'])

        # `(event, head, deploy-pages, whether publish-pages runs)`. A job of
        # `head` skips on every path (#1967), and a skip anywhere in the chain
        # skips a job left with the implicit `success()` (#1632), so `head` is
        # given both ways.
        rows = (
            ('workflow_run', 'success', 'success', True),
            ('workflow_run', 'skipped', 'success', True),
            ('schedule', 'success', 'success', True),
            ('pull_request', 'skipped', 'success', False),
            ('workflow_run', 'success', 'skipped', False),
            ('workflow_run', 'success', 'failure', False),
            ('schedule', 'success', 'cancelled', False),
        )
        for event, head, built, expected in rows:
            context = {STATUS: {'cancelled': False}, 'github': {'event_name': event, 'event': {}}, 'needs': {
                'head': {'result': head}, 'deploy-pages': {'result': built},
            }}  # type: dict[str, object]
            with self.subTest(event=event, built=built):
                self.assertEqual(job_runs(jobs, 'publish-pages', context), expected)

        # Only the job that runs no project code holds the write token, and
        # only it pushes. The run report's job (#2030) may write discussions
        # alone.
        self.assertEqual(spec['jobs']['discussion']['permissions'], {'contents': 'read', 'discussions': 'write'})
        for job_id, job in spec['jobs'].items():
            uses = [str(entry.get('uses', '')) for entry in job.get('steps') or []]
            with self.subTest(job=job_id):
                pushes = any(entry.startswith('JamesIves/github-pages-deploy-action@') for entry in uses)
                self.assertEqual(pushes, job_id == 'publish-pages')
                scopes = dict(job.get('permissions') or spec['permissions'])
                if job_id == 'discussion':
                    del scopes['discussions']
                self.assertEqual('write' in scopes.values(), job_id == 'publish-pages')
        self.assertFalse([entry for entry in publish['steps'] if 'pip install' in str(entry.get('run', ''))])

    def test_the_deploy_waits_on_the_freshness_check(self) -> None:
        steps = workflow('deploy-pages.yml')['jobs']['publish-pages']['steps']
        ids = [entry.get('id') for entry in steps]
        deploy = next(index for index, entry in enumerate(steps) if 'JamesIves' in str(entry.get('uses', '')))
        self.assertLess(ids.index('fresh'), deploy)
        self.assertEqual(steps[deploy]['if'], "steps.fresh.outputs.publish == 'true'")

    def test_the_built_site_reaches_the_publish_job_whole(self) -> None:
        """``.nojekyll`` is a hidden file, which upload-artifact drops by default."""
        build = workflow('deploy-pages.yml')['jobs']['deploy-pages']['steps']
        upload = [entry for entry in build if str(entry.get('uses', '')).startswith('actions/upload-artifact@')]
        self.assertEqual(len(upload), 1)
        self.assertEqual(upload[0]['if'], "${{ github.event_name != 'pull_request' }}")
        self.assertEqual(upload[0]['with']['path'], 'docs/build/html')
        self.assertIs(upload[0]['with']['include-hidden-files'], True)
        publish = workflow('deploy-pages.yml')['jobs']['publish-pages']['steps']
        download = next(entry for entry in publish if entry.get('name') == 'Download the built site')
        # #3970: named by attempt, and read by pattern; test_artifact_attempts.py runs the pick.
        name, attempt = upload[0]['with']['name'].rsplit('-', 1)
        self.assertEqual(attempt, '${{ github.run_attempt }}')
        self.assertIn(f"--pattern '{name}-*'", download['run'])
        self.assertIn('mv "$found" docs/build/html', download['run'])
        deploy = next(entry for entry in publish if 'JamesIves' in str(entry.get('uses', '')))
        self.assertEqual(deploy['with']['folder'], 'docs/build/html')


#: This run's commit, and the one ``gh-pages`` last published.
OURS = '1' * 40
THEIRS = '2' * 40
REPOSITORY = 'JarryShaw/PyPCAPKit'


@unittest.skipUnless(HAS_YAML, NO_YAML)
@unittest.skipIf(shutil.which('jq') is None or shutil.which('bash') is None or os.name == 'nt',
                 'needs jq, bash and a POSIX shell')
class TestPublishSkipsAnOlderBuild(unittest.TestCase):
    """``Check gh-pages holds no newer build``, run as ``bash -e`` runs it, against :data:`tests._support.FAKE_GH`.

    Builds finish in any order, so an older run's publish can reach ``gh-pages``
    after a newer one's; the check is what stops it replacing the newer docs.

    """

    #: The call reading the build gh-pages holds, and the one comparing it with ours.
    HEAD = f'api repos/{REPOSITORY}/commits/gh-pages --jq .commit.message'
    COMPARE = f'api repos/{REPOSITORY}/compare/{THEIRS}...{OURS} --jq .status'

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        stub = self.root / 'bin' / 'gh'
        stub.parent.mkdir()
        stub.write_text(FAKE_GH, encoding='utf-8')
        stub.chmod(0o755)
        (self.root / 'replies').mkdir()
        self.steps = workflow('deploy-pages.yml')['jobs']['publish-pages']['steps']
        self.check = next(entry for entry in self.steps if entry.get('id') == 'fresh')
        self.assertNotIn('shell', self.check)
        deploy = next(entry for entry in self.steps if 'JamesIves' in str(entry.get('uses', '')))
        #: What the deploy writes as the ``gh-pages`` commit for ``THEIRS``.
        self.ours_message = deploy['with']['commit-message'].replace('${{ github.sha }}', THEIRS)

    def run_check(self, message: 'Optional[str]',
                  status: 'Optional[str]' = '') -> 'tuple[dict[str, str], str, list[str]]':
        """The check's outputs, its stdout, and the ``gh`` calls it made.

        gh-pages' head commit says ``message`` and the compare ``status``, ``None`` for a 404.

        """
        replies = self.root / 'replies'
        for reply in replies.iterdir():
            reply.unlink()
        prefix = f'GET-repos_{REPOSITORY.replace("/", "_")}'
        if message is not None:
            (replies / f'{prefix}_commits_gh-pages.json').write_text(
                json.dumps({'sha': THEIRS, 'commit': {'message': message}}), encoding='utf-8')
        if status is not None:
            (replies / f'{prefix}_compare_{THEIRS}...{OURS}.json').write_text(
                json.dumps({'status': status, 'ahead_by': 1, 'behind_by': 1}), encoding='utf-8')
        output, calls = self.root / 'check.output', self.root / 'gh.calls'
        output.write_text('', encoding='utf-8')
        calls.write_text('', encoding='utf-8')
        jq = os.path.dirname(shutil.which('jq') or '')
        env = {'PATH': f'{self.root / "bin"}:{jq}:/usr/bin:/bin', 'LC_ALL': 'C', 'GH_TOKEN': 'token',
               'GITHUB_SHA': OURS, 'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_OUTPUT': str(output),
               'CALLS': str(calls), 'REPLIES': str(replies)}
        result = subprocess.run(bash_argv('-e', '-c', self.check['run'], executable=str(shutil.which('bash'))),
                                cwd=self.root, env=env, capture_output=True, text=True, check=False,
                                timeout=scale_timeout(30))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        outputs = dict(line.split('=', 1) for line in output.read_text(encoding='utf-8').splitlines())
        return outputs, result.stdout, calls.read_text(encoding='utf-8').splitlines()

    def test_a_newer_published_build_is_kept(self) -> None:
        self.assertEqual(self.run_check(self.ours_message, 'behind'), ({'publish': 'false'}, (
            f'::notice title=Newer documentation already published::gh-pages holds the build of {THEIRS}, '
            f'which {OURS} is behind on main, so this older build is not published\n'), [self.HEAD, self.COMPARE]))

    def test_an_older_or_unrelated_published_build_is_replaced(self) -> None:
        for status in ('ahead', 'diverged', 'identical', ''):
            with self.subTest(status=status):
                self.assertEqual(self.run_check(self.ours_message, status),
                                 ({'publish': 'true'}, '', [self.HEAD, self.COMPARE]))

    def test_a_rerun_of_the_published_commit_publishes(self) -> None:
        message = self.ours_message.replace(THEIRS, OURS)
        self.assertEqual(self.run_check(message, 'behind'), ({'publish': 'true'}, '', [self.HEAD]))

    def test_what_it_cannot_read_publishes(self) -> None:
        """A head this workflow did not write, or an API error: it publishes, as with no check at all.

        The marker is a line of its own, so one with text around it is no marker.

        """
        default = f'Deploying to gh-pages from @ {REPOSITORY}@{THEIRS} \U0001f680'
        for case, message, status, calls in (
                ('another head', default, 'behind', [self.HEAD]),
                ('no marker line', f'Update the docs\n\n{self.ours_message}.', 'behind', [self.HEAD]),
                ('text before the marker', f'Update the docs: {self.ours_message}', 'behind', [self.HEAD]),
                ('no gh-pages', None, 'behind', [self.HEAD]),
                ('compare fails', self.ours_message, None, [self.HEAD, self.COMPARE]),
        ):
            with self.subTest(case=case):
                self.assertEqual(self.run_check(message, status), ({'publish': 'true'}, '', calls))


if __name__ == '__main__':
    unittest.main()
