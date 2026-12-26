# -*- coding: utf-8 -*-
"""#4265: while no patch release of ``main``'s line is planned, its work takes the next open milestone.

:data:`milestone.PATCH_PLANNED` off, as every class here patches it: a pull request
into ``main`` and the issues it closes get the milestone every other item gets,
and nothing is moved onto or handed back from the line's.
:mod:`tests.project.test_milestone_3639` runs it on.

* :class:`TestShipsInReleasedLine` -- no pull request ships in the released line.
* :class:`TestOneItem` and :class:`TestBackfill` drive the script against the fake
  endpoint of :mod:`tests.project.test_milestone_2218`, with ``__version__``
  naming 1.10.1 after v1.10 closed. Nothing here reaches GitHub.

"""

from __future__ import annotations

import unittest
from unittest import mock

from tests.project.test_milestone_2218 import REPO, V111, FakeRest, _Runs, branches, issue, milestone, pull
from tests.project.test_milestone_3639 import COPY, FOUND, UNMERGED, V110_CLOSED, V112

#: Test tier (#1958): runs the tree's script, a question about the tree.
__tier__ = 'LATEST'


class _Unplanned(unittest.TestCase):

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(milestone, 'PATCH_PLANNED', False)
        patcher.start()
        self.addCleanup(patcher.stop)


class TestShipsInReleasedLine(_Unplanned):
    """No pull request ships in the released line, ``main``'s own included."""

    def test_each_case(self) -> None:
        for case, pull_request in (('into main', branches('main')),
                                   ("a fork's into main", branches('main', repo='someone/PyPCAPKit')),
                                   ('a copy of develop into main', branches('main', head=COPY)),
                                   ('into develop', branches('develop'))):
            with self.subTest(case=case):
                self.assertIs(milestone.ships_in_released_line(pull_request, REPO), False)
                self.assertIs(milestone.moves_issues(pull_request, REPO, merged=True), False)


class _Line(_Unplanned, _Runs):

    def setUp(self) -> None:
        super().setUp()
        self.write_version('1.10.1')


class TestOneItem(_Line):
    """``--item N``: a pull request into ``main`` takes v1.11, and leaves the issues it closes alone."""

    def test_it_takes_the_lowest_open_milestone(self) -> None:
        for case, item in (('opened', pull(3637, merged=False, state='open')), ('merged', pull(3637, merged=True))):
            with self.subTest(case=case):
                fake = FakeRest([item, issue(3634, state='open', reason=None, current=V112)], found=FOUND,
                                pulls={3637: branches('main', closes=(3634,))})
                code, out = self.run_main(['--item', '3637'], fake)
                self.assertEqual(code, 0)
                self.assertEqual(fake.patches, [(3637, 22)])
                self.assertNotIn(f'repos/{REPO}/issues/3634', fake.gets)
                self.assertEqual(out, "#3637: set milestone to 'PyPCAPKit v1.11'\n1 of 1 item(s) changed\n")

    def test_a_milestone_already_held_is_kept(self) -> None:
        # The line's, set while a patch was planned, or a later line's set by hand.
        for case, current in (('the line', V110_CLOSED), ('a later line', V112)):
            with self.subTest(case=case):
                fake = FakeRest([pull(3637, merged=True, current=current), issue(3634, current=V111)],
                                found=FOUND, pulls={3637: branches('main', closes=(3634,))})
                _, out = self.run_main(['--item', '3637'], fake)
                self.assertEqual(fake.patches, [])
                self.assertEqual(out, f"#3637: keeps milestone {current['title']!r}\n0 of 1 item(s) changed\n")

    def test_an_unmerged_close_hands_nothing_back(self) -> None:
        fake = FakeRest([pull(3637, merged=False, current=V111),
                         issue(3634, state='open', reason=None, current=V110_CLOSED)],
                        found=FOUND, pulls={3637: branches('main', closes=(3634,))})
        _, out = self.run_main(['--item', '3637'], fake)
        self.assertEqual(fake.patches, [(3637, None)])
        self.assertEqual(fake.queries, [('pullRequest', 3637)])
        self.assertEqual(out, "#3637: remove milestone 'PyPCAPKit v1.11'\n1 of 1 item(s) changed\n")


class TestBackfill(_Line):
    """``--backfill`` gives a pull request into ``main`` and the issues it closes each their own milestone."""

    def test_a_pull_request_into_main_brings_nothing(self) -> None:
        # #3634 holds a later line and is not listed; #3639 has none and is.
        items = [issue(3634, state='open', reason=None, current=V112), issue(3639, state='open', reason=None),
                 pull(3640, merged=True)]
        fake = FakeRest(items, found=FOUND, pulls={3640: branches('main', closes=(3634, 3639))})
        _, out = self.run_main(['--backfill'], fake)
        self.assertEqual(fake.patches, [(3639, 22), (3640, 22)])
        self.assertNotIn(f'repos/{REPO}/issues/3634', fake.gets)
        self.assertEqual(out.splitlines()[-1], '2 of 2 item(s) changed')


if __name__ == '__main__':
    unittest.main()
