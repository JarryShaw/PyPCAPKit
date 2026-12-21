# -*- coding: utf-8 -*-
"""No packet key beside the short-read record tells a capture cut. C.f. #3890.

A parse is told its data ends where the capture does by the pending record
:func:`~pcapkit.corekit.schema.short_read.carry_cut` leaves, and the fields past
such a cut by the record's ``past``. This scans every file of the package, and
every conventions page, for the two packet keys those replaced, and fails on
any line naming one, code or prose.

This module is unit-tier: it reads source text and never imports the package.

"""
from __future__ import annotations

import unittest

from tests import _sources
from tests._tiers import ROOT

#: Test tier (#1958): reads source text, a question about the tree.
__tier__ = 'LATEST'

#: The packet keys the short-read records replaced.
KEYS = ('__data_end__', '__past_cut__')

#: The package directory, and the conventions pages, that are scanned.
SCANNED = (ROOT / 'pcapkit', ROOT / 'docs' / 'source' / 'contributing' / 'conventions')


def names(text: 'str') -> 'list[tuple[int, str]]':
    """``(line, key)`` of each line of ``text`` naming a key of :data:`KEYS`."""
    return [(number, key) for number, line in enumerate(text.splitlines(), 1) for key in KEYS if key in line]


def found() -> 'list[str]':
    """``path:line: key`` of each line the scanned files name a key on, relative to the root."""
    places = []  # type: list[str]
    for top in SCANNED:
        for path in sorted(top.rglob('*')):
            if not path.is_file() or '__pycache__' in path.parts:
                continue
            try:
                text = _sources.text(path)
            except UnicodeDecodeError:
                continue
            rel = path.relative_to(ROOT).as_posix()
            places.extend(f'{rel}:{number}: {key}' for number, key in names(text))
    return places


class ShortReadKeysDroppedTests(unittest.TestCase):
    """No scanned file names a key of :data:`KEYS`."""

    def test_no_scanned_file_names_a_key(self) -> None:
        self.assertEqual(found(), [], 'read the cut through pcapkit.corekit.schema.short_read')

    def test_each_scanned_tree_holds_files(self) -> None:
        # NOTE: A scanned tree that moved would pass the scan empty.
        for top, pattern in zip(SCANNED, ('*.py', '*.rst')):
            with self.subTest(top=top.name):
                self.assertTrue(any(top.rglob(pattern)))

    def test_names_a_key_in_code_and_prose(self) -> None:
        text = "x = {'__data_end__': True}\n'''Read past ``__past_cut__``.'''\ny = 1\n"
        self.assertEqual(names(text), [(1, '__data_end__'), (2, '__past_cut__')])


if __name__ == '__main__':
    unittest.main()
