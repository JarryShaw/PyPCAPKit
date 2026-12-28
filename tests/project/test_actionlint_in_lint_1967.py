# -*- coding: utf-8 -*-
"""#1967: Lint runs actionlint, pinned to a checksum-verified release.

Lint's ``lint`` job has an ``actionlint`` step that downloads one release, named
by ``ACTIONLINT_VERSION``, checks it against ``ACTIONLINT_SHA256`` before unpacking
it, and runs it over every workflow. The version is 1.7.12 or newer: the
workflows use YAML anchors, which 1.7.7 cannot read.

* :class:`TestTheStep` pins the step: one of it, the version, the checksum, and
  the order download, verify, unpack, run. Run with a stand-in ``curl`` and
  ``tar``, a download failing the checksum fails the step before it unpacks.
* :class:`TestItBlocks` pins that a finding fails Lint, as the owner ruled on
  #1967 once #2023, #2037 and #2038 had fixed every finding: no
  ``continue-on-error``, actionlint's own exit status, and a place below every
  advisory step, run on ``!cancelled()``, so a finding skips none of them and a
  failed setup does not skip it.
* :class:`TestTheIgnores` pins each ``-ignore`` pattern to the false positive it
  exists for, so a blanket pattern fails here, and checks that a workflow still
  uses the key or the type, given alone or in a sequence, so the pattern goes
  when it does.

"""

from __future__ import annotations

import hashlib
import os
import pathlib
import re
import shutil
import subprocess  # nosec: B404
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from tests._steps import BASH
from tests._support import bash_argv, scale_timeout

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflow files, a question about the tree.
__tier__ = 'LATEST'

WORKFLOW = 'lint.yml'
JOB = 'lint'
STEP = 'actionlint'
#: The oldest release the step may pin.
MINIMUM = (1, 7, 12)
#: Each ``-ignore`` pattern the step may pass, with a message it must hide and
#: messages it must not. A pattern is matched against the message alone.
IGNORES = {
    # GitHub documents ``concurrency.queue``, which project-status.yml and
    # milestone.yml set; actionlint 1.7.12 does not know the key
    # (rhysd/actionlint#657; rhysd/actionlint#654 proposes a fix).
    r'^unexpected key "queue" for "concurrency" section\.': (
        'unexpected key "queue" for "concurrency" section. expected one of '
        '"cancel-in-progress", "group"',
        (
            'unexpected key "queues" for "concurrency" section. expected one of '
            '"cancel-in-progress", "group"',
            'unexpected key "queue" for "job" section. expected one of "runs-on"',
            'unexpected key "group" for "concurrency" section',
        ),
    ),
    # GitHub documents ``status_changed`` for ``issues``, which project-status.yml
    # listens for (#3558); actionlint 1.7.12 does not know the type.
    r'^invalid activity type "status_changed" for "issues" Webhook event\.': (
        'invalid activity type "status_changed" for "issues" Webhook event. available types are '
        '"assigned", "closed"',
        (
            'invalid activity type "status_changed" for "pull_request" Webhook event. available types are '
            '"assigned"',
            'invalid activity type "status_change" for "issues" Webhook event. available types are "assigned"',
            'invalid activity type "opend" for "issues" Webhook event. available types are "assigned"',
        ),
    ),
}
#: The ``if:`` values under which a step still runs after an earlier step failed.
#: The last is the run report's (#2030), which a pull request skips whatever
#: actionlint found.
RUNS_AFTER_A_FAILURE = frozenset({'${{ !cancelled() }}', '${{ always() }}', '!cancelled()', 'always()',
                                  "${{ !cancelled() && github.event_name != 'pull_request' }}"})
#: An ``-ignore`` argument in the step's script, quoted either way.
IGNORE = re.compile(r'''-ignore\s+(?P<quote>['"])(?P<pattern>.*?)(?P=quote)''')
#: Stand-ins for what the step runs, each logging its name and arguments as a line
#: of ``$CALLS``: ``curl`` writes :data:`DOWNLOAD` to its ``-o``, ``tar`` puts the
#: ``actionlint`` beside it into its ``-C`` directory, and that one finds nothing.
STAND_INS = {
    'curl': 'while [ $# -gt 1 ]; do [ "$1" != -o ] || out=$2; shift; done\nprintf %s "$DOWNLOAD" > "$out"\n',
    'tar': 'while [ $# -gt 1 ]; do [ "$1" != -C ] || dir=$2; shift; done\ncp "${0%/*}/actionlint" "$dir/actionlint"\n',
    'actionlint': '',
}
#: What the stand-in ``curl`` downloads.
DOWNLOAD = 'a stand-in for the actionlint release archive\n'


def step() -> 'dict[str, Any]':
    """The ``actionlint`` step of Lint's ``lint`` job."""
    found = [entry for entry in _workflows.steps(WORKFLOW, JOB) if entry.get('name') == STEP]
    if len(found) != 1:
        raise AssertionError(f'expected one {STEP!r} step in {WORKFLOW}:{JOB}, found {len(found)}')
    return found[0]


def issues_types(workflow: 'dict[str, Any]') -> 'list[str]':
    """The activity types of ``workflow``'s ``issues`` trigger, if it has one.

    ``types`` may be one type as a string, which actionlint checks as it does a sequence.

    """
    events = workflow.get('on', workflow.get(True)) or {}
    issues = events.get('issues') if isinstance(events, dict) else None
    types = (issues or {}).get('types') or []
    return [types] if isinstance(types, str) else list(types)


def listeners(workflows: 'dict[str, dict[str, Any]]') -> 'list[str]':
    """The names of ``workflows`` whose ``issues`` trigger listens for ``status_changed``."""
    return sorted(name for name, workflow in workflows.items() if 'status_changed' in issues_types(workflow))


def concurrency_keys(workflow: 'dict[str, Any]') -> 'set[str]':
    """Every key of every ``concurrency:`` mapping in ``workflow``, workflow and job level."""
    blocks = [workflow.get('concurrency')]
    blocks.extend(spec.get('concurrency') for spec in (workflow.get('jobs') or {}).values())
    return {key for block in blocks if isinstance(block, dict) for key in block}


class TestTheStep(unittest.TestCase):
    """The ``actionlint`` step downloads a pinned release, verifies it, then runs it."""

    def test_the_version_is_pinned_and_new_enough(self) -> None:
        version = str(step()['env']['ACTIONLINT_VERSION'])
        self.assertRegex(version, r'^\d+\.\d+\.\d+$')
        self.assertGreaterEqual(tuple(map(int, version.split('.'))), MINIMUM)

    def test_the_checksum_is_pinned(self) -> None:
        self.assertRegex(str(step()['env']['ACTIONLINT_SHA256']), r'^[0-9a-f]{64}$')

    def test_it_downloads_verifies_unpacks_then_runs(self) -> None:
        script = step()['run']
        order = [
            ('download', r'curl\b.*releases/download/v\$\{ACTIONLINT_VERSION\}/'),
            ('verify', r'\$ACTIONLINT_SHA256\b.*\|\s*sha256sum -c -'),
            ('unpack', r'tar -xzf\b'),
            ('run', r'"\$RUNNER_TEMP/actionlint" -oneline\b'),
        ]
        positions = []
        for what, pattern in order:
            match = re.search(pattern, script, re.S)
            self.assertIsNotNone(match, f'the step does not {what}: {pattern!r}')
            positions.append(match.start())  # type: ignore[union-attr]
        self.assertEqual(positions, sorted(positions), 'download, verify, unpack and run are out of order')
        # sha256sum ends its pipe, so its status is the line's, and nothing may discard it.
        self.assertNotRegex(script, r'sha256sum -c -(?:[^\n]*\\\n)*[^\n]*\|\|')

    @unittest.skipIf(not BASH or shutil.which('sha256sum') is None or os.name == 'nt',
                     'needs bash, sha256sum and a POSIX shell')
    def test_a_download_failing_its_checksum_fails_the_step_before_it_unpacks(self) -> None:
        """The step under ``bash -e``, as a step with no ``shell:`` runs, with :data:`STAND_INS` on ``PATH``.

        Given the stand-in download's own checksum, the step runs through; given the pinned one, it stops.

        """
        found = step()
        self.assertNotIn('shell', found)
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-1967-actionlint-')
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / 'bin').mkdir()
        for name, body in STAND_INS.items():
            (root / 'bin' / name).write_text(f'#!/bin/sh\nprintf \'{name} %s\\n\' "$*" >> "$CALLS"\n{body}',
                                             encoding='utf-8')
            (root / 'bin' / name).chmod(0o755)
        (root / 'runner').mkdir()
        sha256sum = os.path.dirname(shutil.which('sha256sum') or '')
        env = {'PATH': f'{root / "bin"}:{sha256sum}:/usr/bin:/bin', 'LC_ALL': 'C', 'RUNNER_TEMP': str(root / 'runner'),
               'GITHUB_STEP_SUMMARY': str(root / 'summary.md'), 'CALLS': str(root / 'calls'), 'DOWNLOAD': DOWNLOAD,
               **{name: str(value) for name, value in found['env'].items()}}
        own = hashlib.sha256(DOWNLOAD.encode('utf-8')).hexdigest()
        self.assertNotEqual(own, env['ACTIONLINT_SHA256'])
        for checksum, status, ran in ((own, 0, ['curl', 'tar', 'actionlint', 'actionlint']),
                                      (env['ACTIONLINT_SHA256'], 1, ['curl'])):
            with self.subTest(checksum=checksum):
                (root / 'calls').write_text('', encoding='utf-8')
                done = subprocess.run(bash_argv('-e', '-c', found['run'], executable=str(BASH)),  # nosec: B603
                                      cwd=root, env={**env, 'ACTIONLINT_SHA256': checksum}, capture_output=True,
                                      text=True, check=False, timeout=scale_timeout(60))
                self.assertEqual(done.returncode, status, done.stdout + done.stderr)
                calls = (root / 'calls').read_text(encoding='utf-8').splitlines()
                self.assertEqual([call.split()[0] for call in calls], ran)

    def test_it_bounds_its_time(self) -> None:
        minutes = step().get('timeout-minutes')
        self.assertIsInstance(minutes, int)
        self.assertLess(minutes, _workflows.job(WORKFLOW, JOB)['timeout-minutes'])


class TestItBlocks(unittest.TestCase):
    """An actionlint finding fails Lint, and skips none of Lint's advisory steps."""

    def test_it_is_not_continue_on_error(self) -> None:
        self.assertNotIn('continue-on-error', step())

    def test_it_exits_with_actionlints_status(self) -> None:
        script = step()['run']
        # The command with its continuation lines, up to the end of its last line.
        run = re.search(r'"\$RUNNER_TEMP/actionlint" -oneline\b(?:[^\n]*\\\n)*[^\n]*\n', script)
        self.assertIsNotNone(run, 'the step does not run actionlint')
        self.assertNotRegex(run[0], r'\|\|')  # type: ignore[index]
        after = script[run.end():].splitlines()  # type: ignore[union-attr]
        self.assertEqual(after[0].strip(), 'status=${PIPESTATUS[0]}')
        self.assertEqual([line for line in after if line.strip()][-1].strip(), 'exit "$status"')

    def test_it_runs_after_a_failed_setup(self) -> None:
        self.assertIn(step().get('if'), RUNS_AFTER_A_FAILURE)

    def test_no_step_after_it_is_skipped_by_a_finding(self) -> None:
        steps = _workflows.steps(WORKFLOW, JOB)
        index = next(i for i, entry in enumerate(steps) if entry.get('name') == STEP)
        skipped = [entry.get('name') or entry.get('uses') for entry in steps[index + 1:]
                   if entry.get('if') not in RUNS_AFTER_A_FAILURE]
        self.assertEqual(skipped, [], 'a finding would skip these steps; move actionlint below them')


class TestTheIgnores(unittest.TestCase):
    """Each ``-ignore`` hides one known false positive, and only while it can occur."""

    def test_every_pattern_is_a_known_one(self) -> None:
        patterns = [match['pattern'] for match in IGNORE.finditer(step()['run'])]
        self.assertEqual(sorted(patterns), sorted(IGNORES))

    def test_each_pattern_hides_only_its_message(self) -> None:
        for pattern, (hidden, shown) in IGNORES.items():
            with self.subTest(pattern=pattern):
                self.assertRegex(hidden, pattern)
                for message in shown:
                    self.assertNotRegex(message, pattern)

    def test_a_workflow_still_sets_concurrency_queue(self) -> None:
        users = sorted(path.name for path in _workflows.WORKFLOWS.glob('*.yml')
                       if 'queue' in concurrency_keys(_workflows.load(path)))
        self.assertTrue(users, 'no workflow sets concurrency.queue; drop its -ignore pattern from Lint')

    def test_a_workflow_still_listens_for_status_changed(self) -> None:
        users = listeners({path.name: _workflows.load(path) for path in _workflows.WORKFLOWS.glob('*.yml')})
        self.assertTrue(users, 'no workflow listens for issues status_changed; drop its -ignore pattern from Lint')

    def test_a_lone_type_is_read_whole(self) -> None:
        """A string ``types`` is one type, not a sequence of its characters."""
        for types, expected in (('status_changed', ['status_changed']),
                                ('[opened, status_changed]', ['opened', 'status_changed'])):
            workflow = _workflows.loads(f'on:\n  issues:\n    types: {types}\n')
            with self.subTest(types=types):
                self.assertEqual(issues_types(workflow), expected)
                self.assertEqual(listeners({'listener.yml': workflow}), ['listener.yml'])


if __name__ == '__main__':
    unittest.main()
