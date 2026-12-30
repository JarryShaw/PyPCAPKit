# -*- coding: utf-8 -*-
"""#3639: a pull request into ``main``, and the issues it closes, take the released line's milestone.

Ruled in review of #3637: a patch fix sits on the line it ships in, ``PyPCAPKit
v1.10`` for 1.10.x, not on the next minor's. That holds while a patch is planned,
so each class here that reads :data:`milestone.PATCH_PLANNED` runs with it on
(#4265); :mod:`tests.project.test_milestone_4265` runs it off.

* :class:`TestLine` -- the milestone ``__version__`` names, open or closed.
* :class:`TestShipsInReleasedLine` -- a pull request into ``main`` ships there,
  except ``develop``'s own or one from a copy of it, a minor or major release's
  merge (#3737).
* :class:`TestReadPull` -- the GraphQL read of a pull request's branches.
* :class:`TestOneItem` and :class:`TestBackfill` drive the script against the fake
  endpoint of :mod:`tests.project.test_milestone_2218`: the pull request and the
  issues it closes move to the line's milestone over any other, and what keeps
  the rule for ``develop``. A backfill hands nothing back, and the patch line's
  items do not raise its bound. Nothing here reaches GitHub.
* :class:`TestHandBack` and :class:`TestTwoLines` run the script once per event
  over the same fake: one closed unmerged hands the issues it moved back unless
  another open pull request into ``main`` closes them, and one into each branch
  ships the issue in the released line whichever merges first.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests.project.test_milestone_2218 import (REPO, V19_CLOSED, V110, V111, FakeRest, _Runs, branches, created,
                                               issue, milestone, pull)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): runs the tree's script, a question about the tree.
__tier__ = 'LATEST'

#: v1.10 after 1.10.0's release, while ``__version__`` names 1.10.1; it closed as #3600 was created.
V110_CLOSED = dict(V110, state='closed', closed_at=created(3600))
V112 = {'number': 24, 'title': 'PyPCAPKit v1.12', 'state': 'open', 'closed_at': None}
FOUND = (V19_CLOSED, V110_CLOSED, V111, V112)
#: What an item's event leaves it as: a pull request merged or closed unmerged,
#: an issue closed as completed.
MERGED = {'state': 'closed', 'pull_request': {'merged_at': '2026-12-12T00:00:00Z'}}
UNMERGED = {'state': 'closed', 'pull_request': {'merged_at': None}}
COMPLETED = {'state': 'closed', 'state_reason': 'completed'}
#: The copy of ``develop`` that 1.11.0's merge into ``main`` is opened from (#3737).
COPY = 'merge/develop-1.11.0'


class TestLine(unittest.TestCase):
    """The milestone ``__version__`` names, whatever its state."""

    def test_each_case(self) -> None:
        for case, version, found, want in (
                ('closed', '1.10.1', FOUND, V110_CLOSED),
                ('open', '1.10.1', (V19_CLOSED, V110, V111), V110),
                ('a post release', '1.10.1.post2', FOUND, V110_CLOSED),
                ('absent', '1.10.1', (V19_CLOSED, V111), None)):
            with self.subTest(case=case):
                self.assertEqual(milestone.line_milestone(list(found), version), want)


class _Planned(unittest.TestCase):

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(milestone, 'PATCH_PLANNED', True)
        patcher.start()
        self.addCleanup(patcher.stop)


class TestShipsInReleasedLine(_Planned):
    """A pull request into ``main`` ships in its line, except ``develop``'s own or one from a copy of it."""

    def test_each_case(self) -> None:
        for case, pull_request, want in (
                ('into main', branches('main'), True),
                ('into develop', branches('develop'), False),
                ('develop into main', branches('main', head='develop'), False),
                ("a fork's develop into main", branches('main', head='develop', repo='someone/PyPCAPKit'), True),
                ("a deleted fork's develop into main", branches('main', head='develop', repo=None), True),
                ('a copy of develop into main', branches('main', head=COPY), False),
                ("a fork's copy of develop into main", branches('main', head=COPY, repo='someone/PyPCAPKit'), True),
                ('a branch only naming develop into main', branches('main', head='fix/develop-1.11.0'), True)):
            with self.subTest(case=case):
                self.assertIs(milestone.ships_in_released_line(pull_request, REPO), want)


class TestReadPull(unittest.TestCase):
    """The pull request is read through GraphQL, and an error there stops the run."""

    def test_the_query(self) -> None:
        sent = []

        def rest(method, path, body):
            sent.append((method, path, body))
            return {'data': {'repository': {'pullRequest': branches('main')}}}
        self.assertEqual(milestone.read_pull(rest, REPO, 3637), branches('main'))
        self.assertEqual(sent, [('POST', 'graphql', {'query': milestone.PULL_QUERY,
                                                     'variables': {'owner': 'JarryShaw', 'name': 'PyPCAPKit',
                                                                   'number': 3637}})])

    def test_an_error_raises(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'GraphQL query for #3637 failed'):
            milestone.read_pull(lambda *_: {'errors': [{'message': 'Bad credentials'}]}, REPO, 3637)


class _Line(_Planned, _Runs):

    def setUp(self) -> None:
        super().setUp()
        self.write_version('1.10.1')


class TestOneItem(_Line):
    """``--item N``: a pull request into ``main`` takes v1.10, and the issues it closes with it."""

    def test_the_pull_request_and_its_issue_move(self) -> None:
        for case, item in (('opened', pull(3637, merged=False, state='open')),
                           ('reopened, holding the next line', pull(3637, merged=False, state='open', current=V111)),
                           ('merged, holding the next line', pull(3637, merged=True, current=V111))):
            with self.subTest(case=case):
                fake = FakeRest([item, issue(3634, state='open', reason=None, current=V111)], found=FOUND,
                                pulls={3637: branches('main', closes=(3634,))})
                code, out = self.run_main(['--item', '3637'], fake)
                self.assertEqual(code, 0)
                self.assertEqual(fake.patches, [(3637, 21), (3634, 21)])
                verb = 'set milestone to' if item['milestone'] is None else "move milestone from 'PyPCAPKit v1.11' to"
                self.assertEqual(out.splitlines(), [f"#3637: {verb} 'PyPCAPKit v1.10'",
                                                    "#3634: move milestone from 'PyPCAPKit v1.11' to "
                                                    "'PyPCAPKit v1.10'",
                                                    '2 of 2 item(s) changed'])

    def test_every_issue_it_closes_follows(self) -> None:
        # One with none, one set by hand to a later line, one already there, and
        # one closed as completed by the merge.
        items = [pull(3637, merged=True, current=V110_CLOSED), issue(3630, state='open', reason=None),
                 issue(3631, state='open', reason=None, current=V112), issue(3632, current=V110_CLOSED),
                 issue(3633, current=V111)]
        fake = FakeRest(items, found=FOUND, pulls={3637: branches('main', closes=(3630, 3631, 3632, 3633))})
        _, out = self.run_main(['--item', '3637'], fake)
        self.assertEqual(fake.patches, [(3630, 21), (3631, 21), (3633, 21)])
        self.assertIn("#3631: move milestone from 'PyPCAPKit v1.12' to 'PyPCAPKit v1.10'", out)
        self.assertTrue(out.endswith('3 of 5 item(s) changed\n'), out)

    def test_an_issue_the_rule_does_not_set_is_left_alone(self) -> None:
        # Not planned, closed with no reason, or in another repository, which is never read.
        items = [pull(3637, merged=True), issue(3630, reason='not_planned', current=V111),
                 issue(3631, reason=None, current=V111)]
        pulls = {3637: branches('main', closes=(3630, 3631))}
        pulls[3637]['closingIssuesReferences']['nodes'].append(
            {'number': 9, 'repository': {'nameWithOwner': 'someone/else'}})
        fake = FakeRest(items, found=FOUND, pulls=pulls)
        self.run_main(['--item', '3637'], fake)
        self.assertEqual(fake.patches, [(3637, 21)])
        self.assertNotIn(f'repos/{REPO}/issues/9', fake.gets)

    def test_a_fork_moves_its_issues_once_merged(self) -> None:
        for case, merged, want in (('open', False, [(3637, 21)]), ('merged', True, [(3637, 21), (3634, 21)])):
            with self.subTest(case=case):
                item = pull(3637, merged=merged, state='closed' if merged else 'open')
                fake = FakeRest([item, issue(3634, state='open', reason=None, current=V111)], found=FOUND,
                                pulls={3637: branches('main', repo='someone/PyPCAPKit', closes=(3634,))})
                self.run_main(['--item', '3637'], fake)
                self.assertEqual(fake.patches, want)

    def test_develop_keeps_the_lowest_open_milestone(self) -> None:
        for case, pull_request in (('into develop', branches('develop', closes=(3634,))),
                                   ('develop into main', branches('main', head='develop', closes=(3634,))),
                                   ('a copy of develop into main', branches('main', head=COPY, closes=(3634,)))):
            with self.subTest(case=case):
                fake = FakeRest([pull(3637, merged=False, state='open'),
                                 issue(3634, state='open', reason=None, current=V112)],
                                found=FOUND, pulls={3637: pull_request})
                _, out = self.run_main(['--item', '3637'], fake)
                self.assertEqual(fake.patches, [(3637, 22)])
                self.assertNotIn(f'repos/{REPO}/issues/3634', fake.gets)
                self.assertEqual(out, "#3637: set milestone to 'PyPCAPKit v1.11'\n1 of 1 item(s) changed\n")

    def test_a_minor_release_merge_settles_on_its_line(self) -> None:
        # The release pull request opened while main named 1.10.1; merged, main names 1.11.0.
        self.write_version('1.11.0')
        fake = FakeRest([pull(3700, merged=True, current=V110_CLOSED), issue(3650, current=V110_CLOSED)],
                        found=FOUND, pulls={3700: branches('main', head='release-1.11.0', closes=(3650,))})
        self.run_main(['--item', '3700'], fake)
        self.assertEqual(fake.patches, [(3700, 22), (3650, 22)])

    def test_a_missing_line_warns_and_changes_nothing(self) -> None:
        fake = FakeRest([pull(3637, merged=False, state='open'), issue(3634, state='open', reason=None,
                                                                       current=V111)],
                        found=(V19_CLOSED, V111), pulls={3637: branches('main', closes=(3634,))})
        code, out = self.run_main(['--item', '3637'], fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.patches, [])
        self.assertEqual(out, "::warning title=Milestone::no milestone is titled 'PyPCAPKit v1.10', so no pull "
                              "request into 'main' or issue it closes was given one; create it by hand.\n"
                              '0 of 2 item(s) changed\n')

    def test_a_dry_run_changes_nothing(self) -> None:
        fake = FakeRest([pull(3637, merged=False, state='open'), issue(3634, state='open', reason=None,
                                                                       current=V111)],
                        found=FOUND, pulls={3637: branches('main', closes=(3634,))})
        _, out = self.run_main(['--item', '3637', '--dry-run'], fake)
        self.assertEqual(fake.patches, [])
        self.assertIn("#3634: would move milestone from 'PyPCAPKit v1.11' to 'PyPCAPKit v1.10'", out)


class _Events(_Line):

    def event(self, fake: 'FakeRest', number: 'int', **state: 'Any') -> 'tuple[list[tuple[int, Any]], str]':
        """Item ``number`` takes ``state`` and its event's run reads it; that run's updates and output."""
        fake.items[number] = dict(fake.items[number], **state)
        before = len(fake.patches)
        _, out = self.run_main(['--item', str(number)], fake)
        return fake.patches[before:], out

    @staticmethod
    def held(fake: 'FakeRest', *numbers: 'int') -> 'list[Optional[int]]':
        """The number of the milestone each of ``numbers`` holds."""
        return [None if fake.items[number]['milestone'] is None else fake.items[number]['milestone']['number']
                for number in numbers]


class TestHandBack(_Events):
    """A pull request into ``main`` closed unmerged hands each issue it moved back to the lowest open milestone."""

    def test_an_unmerged_close_hands_its_issue_back(self) -> None:
        fake = FakeRest([issue(3634, state='open', reason=None), pull(3637, merged=False, state='open')],
                        found=FOUND, pulls={3637: branches('main', closes=(3634,))})
        self.event(fake, 3634)
        self.event(fake, 3637)
        self.assertEqual(self.held(fake, 3634, 3637), [21, 21])
        patches, out = self.event(fake, 3637, **UNMERGED)
        self.assertEqual(patches, [(3637, None), (3634, 22)])
        self.assertEqual(out.splitlines(), ["#3637: remove milestone 'PyPCAPKit v1.10'",
                                            "#3634: move milestone from 'PyPCAPKit v1.10' to 'PyPCAPKit v1.11'",
                                            '2 of 2 item(s) changed'])

    def test_only_an_open_issue_on_the_line_from_one_that_moved_it(self) -> None:
        # Set by hand to a later line, with none, closed as completed, and, after them so that none ends the
        # loop, on the line.
        closes = (3631, 3632, 3633, 3630)
        for case, read, want in (
                ('a branch here', branches('main', closes=closes), [(3637, None), (3630, 22)]),
                ("a fork's", branches('main', repo='someone/PyPCAPKit', closes=closes), [(3637, None)]),
                ("develop's own", branches('main', head='develop', closes=closes), [(3637, None)]),
                ('a copy of develop', branches('main', head=COPY, closes=closes), [(3637, None)]),
                ('into develop', branches('develop', closes=closes), [(3637, None)])):
            with self.subTest(case=case):
                fake = FakeRest([pull(3637, merged=False, current=V110_CLOSED),
                                 issue(3630, state='open', reason=None, current=V110_CLOSED),
                                 issue(3631, state='open', reason=None, current=V112),
                                 issue(3632, state='open', reason=None), issue(3633, current=V110_CLOSED)],
                                found=FOUND, pulls={3637: read})
                self.run_main(['--item', '3637'], fake)
                self.assertEqual(fake.patches, want)
                self.assertEqual(fake.queries, [('pullRequest', 3637)] + [('issue', 3630)] * (len(want) - 1))

    def test_a_missing_line_hands_nothing_back(self) -> None:
        fake = FakeRest([pull(3637, merged=False, current=V111), issue(3634, state='open', reason=None, current=V111)],
                        found=(V19_CLOSED, V111), pulls={3637: branches('main', closes=(3634,))})
        _, out = self.run_main(['--item', '3637'], fake)
        self.assertEqual((fake.patches, out), ([(3637, None)],
                                               "#3637: remove milestone 'PyPCAPKit v1.11'\n1 of 1 item(s) changed\n"))

    def test_no_open_milestone_warns_and_keeps_it(self) -> None:
        fake = FakeRest([pull(3637, merged=False, current=V110_CLOSED),
                         issue(3634, state='open', reason=None, current=V110_CLOSED)],
                        found=(V19_CLOSED, V110_CLOSED), pulls={3637: branches('main', closes=(3634,))})
        _, out = self.run_main(['--item', '3637'], fake)
        self.assertEqual(fake.patches, [(3637, None)])
        self.assertEqual(out, "::warning title=Milestone::'PyPCAPKit v1.10' is closed and no later release "
                              'milestone is open, so no item was given one; create the next one by hand.\n'
                              "#3637: remove milestone 'PyPCAPKit v1.10'\n1 of 2 item(s) changed\n")

    def test_another_open_pull_request_into_main_keeps_it(self) -> None:
        for case, other, kept in (
                ('into main', branches('main', closes=(3634,)), True),
                ("a fork's into main", branches('main', repo='someone/PyPCAPKit', closes=(3634,)), False),
                ("develop's own into main", branches('main', head='develop', closes=(3634,)), False),
                ('a copy of develop into main', branches('main', head=COPY, closes=(3634,)), False),
                ('into develop', branches('develop', closes=(3634,)), False)):
            with self.subTest(case=case):
                fake = FakeRest([issue(3634, state='open', reason=None), pull(3637, merged=False, state='open'),
                                 pull(3638, merged=False, state='open')],
                                found=FOUND, pulls={3637: branches('main', closes=(3634,)), 3638: other})
                for number in (3634, 3637, 3638):
                    self.event(fake, number)
                self.assertEqual(self.held(fake, 3634, 3637), [21, 21])
                patches, _ = self.event(fake, 3637, **UNMERGED)
                self.assertEqual(patches, [(3637, None)] if kept else [(3637, None), (3634, 22)])
                if kept:
                    patches, _ = self.event(fake, 3638, **UNMERGED)
                    self.assertEqual(patches, [(3638, None), (3634, 22)])


class TestTwoLines(_Events):
    """An issue closed by a pull request into ``main`` and one into ``develop`` ships in the released line."""

    def test_either_merge_order(self) -> None:
        for order in ((3637, 3640), (3640, 3637)):
            with self.subTest(order=order):
                fake = FakeRest([issue(3634, state='open', reason=None), pull(3637, merged=False, state='open'),
                                 pull(3640, merged=False, state='open')], found=FOUND,
                                pulls={3637: branches('main', closes=(3634,)),
                                       3640: branches('develop', closes=(3634,))})
                for number in (3634, 3637, 3640):
                    self.event(fake, number)
                self.assertEqual(self.held(fake, 3634, 3637, 3640), [21, 21, 22])
                for number in order:
                    self.event(fake, number, **MERGED)
                    if number == 3637:
                        # Merging into main, the default branch, closes the issue.
                        _, out = self.event(fake, 3634, **COMPLETED)
                        self.assertEqual(out, "#3634: keeps milestone 'PyPCAPKit v1.10'\n0 of 1 item(s) changed\n")
                self.assertEqual(self.held(fake, 3634, 3637, 3640), [21, 21, 22])


class TestBackfill(_Line):
    """``--backfill`` applies the same rule to the pull requests it lists, bounded by when v1.10 closed."""

    def test_a_pull_request_into_main_brings_its_issues(self) -> None:
        # #3639 and #3641 have no milestone and are listed themselves, below and
        # above the pull request; #3634 holds the next line and is not.
        items = [issue(3634, state='open', reason=None, current=V111), issue(3639, state='open', reason=None),
                 pull(3640, merged=True), issue(3641), pull(3642, merged=False, state='open'), issue(3643)]
        fake = FakeRest(items, found=FOUND,
                        pulls={3640: branches('main', closes=(3634, 3639, 3641)), 3642: branches('develop')})
        code, out = self.run_main(['--backfill'], fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.patches, [(3634, 21), (3639, 21), (3640, 21), (3641, 21), (3642, 22), (3643, 22)])
        self.assertEqual(out.splitlines()[0],
                         'backfilling items created after 2026-01-03T12:00:00Z without a milestone')
        self.assertEqual(out.splitlines()[-1], '6 of 6 item(s) changed')

    def test_an_unmerged_close_hands_nothing_back(self) -> None:
        # Its own run handed #3634 back, so the line's milestone on #3634 was set by hand.
        fake = FakeRest([issue(3634, state='open', reason=None, current=V110_CLOSED), pull(3637, merged=False)],
                        found=FOUND, pulls={3637: branches('main', closes=(3634,))})
        _, out = self.run_main(['--backfill'], fake)
        self.assertEqual(fake.patches, [])
        self.assertEqual(fake.queries, [])
        self.assertEqual(out.splitlines()[-1], '0 of 1 item(s) changed')

    def test_the_patch_line_does_not_raise_the_bound(self) -> None:
        # v1.10 closed as #3600 was created, and its newest item is #3642, a patch
        # pull request on the line, above #3641 into develop; #3590 is older.
        items = [issue(3590, state='open', reason=None), issue(3639, state='open', reason=None, current=V110_CLOSED),
                 pull(3641, merged=False, state='open'), pull(3642, merged=False, state='open', current=V110_CLOSED)]
        fake = FakeRest(items, found=FOUND, newest={21: 3642}, pulls={3641: branches('develop')})
        _, out = self.run_main(['--backfill'], fake)
        self.assertEqual(fake.patches, [(3641, 22)])
        self.assertEqual(out.splitlines(), ['backfilling items created after 2026-01-03T12:00:00Z without a milestone',
                                            "#3641: set milestone to 'PyPCAPKit v1.11'", '1 of 1 item(s) changed'])


if __name__ == '__main__':
    unittest.main()
