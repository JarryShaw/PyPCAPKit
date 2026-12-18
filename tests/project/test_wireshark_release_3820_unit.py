# -*- coding: utf-8 -*-
"""#3820: the pages naming the release the ``wireshark`` Mimic Mode rows follow name one.

The rows move with Wireshark's releases, as the ``scapy`` rows move with Scapy's (#3404), so
the conventions page and the Mimic Mode index each name the release the rows follow, and the
same one. No other page and no pcapkit module names another release or a Wireshark commit
(#3850), but the released changelogs and the PyShark toolkit, which reads the tshark
installed; a test recording a measurement is not read.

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

#: A Wireshark or TShark release, or a Wireshark commit, in any case.
NAMED = re.compile(r'\b(?:wireshark|tshark) (?:v?(\d+(?:\.\d+)+)|commit ``([0-9a-f]+)``)', re.IGNORECASE)
#: What names other releases by design: the released changelogs, and the PyShark
#: toolkit, which reads the tshark installed rather than mimicking one.
EXEMPT = (ROOT / 'docs' / 'source' / 'changelog.rst', ROOT / 'docs' / 'source' / 'changelog',
          ROOT / 'pcapkit' / 'toolkit' / 'pyshark.py')


def named(page: 'Path') -> 'list[str]':
    """The releases ``page`` says the rows follow, its bold marks and line breaks dropped."""
    return FOLLOWS.findall(re.sub(r'\s+', ' ', page.read_text(encoding='utf-8').replace('**', '')))


def mentions(path: 'Path') -> 'list[str]':
    """Each Wireshark release or commit ``path`` names, its line breaks dropped."""
    text = path.read_text(encoding='utf-8')
    if 'wireshark' not in text.lower() and 'tshark' not in text.lower():
        return []
    return [release or f'commit {commit}' for release, commit in NAMED.findall(re.sub(r'\s+', ' ', text))]


class TestThePagesNameOneRelease(unittest.TestCase):

    def test_each_names_the_release(self) -> None:
        for page in PAGES:
            with self.subTest(page=page.relative_to(ROOT).as_posix()):
                self.assertTrue(named(page), 'the page names no release the wireshark rows follow')

    def test_they_name_the_same_one(self) -> None:
        self.assertEqual(len({release for page in PAGES for release in named(page)}), 1)

    def test_no_page_or_module_names_another(self) -> None:
        followed = {release for page in PAGES for release in named(page)}
        paths = [*(ROOT / 'docs' / 'source').rglob('*.rst'), *(ROOT / 'pcapkit').rglob('*.py')]
        self.assertTrue(paths)
        for path in sorted(paths):
            if any(path == exempt or exempt in path.parents for exempt in EXEMPT):
                continue
            for release in mentions(path):
                with self.subTest(path=path.relative_to(ROOT).as_posix(), names=release):
                    self.assertIn(release, followed)


if __name__ == '__main__':
    unittest.main()
