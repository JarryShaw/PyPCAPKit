# -*- coding: utf-8 -*-
"""#3820: the pages naming the release the ``wireshark`` Mimic Mode rows follow name one.

The rows move with Wireshark's releases, as the ``scapy`` rows move with Scapy's (#3404), so
the conventions page and the Mimic Mode index each name the release the rows follow, and the
same one.

"""

from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING

from tests._tiers import ROOT

if TYPE_CHECKING:
    from pathlib import Path

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

#: The pages naming the release the ``wireshark`` rows follow.
PAGES = (ROOT / 'docs' / 'source' / 'contributing' / 'conventions' / 'rfc-conformance.rst',
         ROOT / 'docs' / 'source' / 'pcapkit' / 'foundation' / 'engines' / 'index.rst')
#: A page's statement of that release.
FOLLOWS = re.compile(r'``wireshark`` rows follow Wireshark (\d+(?:\.\d+)+)')


def named(page: 'Path') -> 'list[str]':
    """The releases ``page`` says the rows follow, its bold marks and line breaks dropped."""
    return FOLLOWS.findall(re.sub(r'\s+', ' ', page.read_text(encoding='utf-8').replace('**', '')))


class TestThePagesNameOneRelease(unittest.TestCase):

    def test_each_names_the_release(self) -> None:
        for page in PAGES:
            with self.subTest(page=page.relative_to(ROOT).as_posix()):
                self.assertTrue(named(page), 'the page names no release the wireshark rows follow')

    def test_they_name_the_same_one(self) -> None:
        self.assertEqual(len({release for page in PAGES for release in named(page)}), 1)


if __name__ == '__main__':
    unittest.main()
