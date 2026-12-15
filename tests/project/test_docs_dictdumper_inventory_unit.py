# -*- coding: utf-8 -*-
"""The docs link DictDumper's documentation of a release that ``dictdumper<1`` admits.

DictDumper's ``latest`` documents 1.0, which drops the 0.8 modules the docs
cross-reference, so :data:`intersphinx_mapping` in :file:`docs/source/conf.py`
reads a 0.8 build's inventory (#3698). The page links in :file:`docs/source/`
name the same build.

"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

from tests.project.test_dictdumper_cap_3698_unit import pyproject, tomllib

#: Test tier (#1958): reads conf.py, pyproject.toml and the docs, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
CONF = ROOT / 'docs' / 'source' / 'conf.py'
#: A build of DictDumper's documentation, by its Read the Docs slug.
BUILD = re.compile(r'https://dictdumper\.jarryshaw\.me/en/(?P<slug>[^/\s"]+)/')


def inventory() -> 'str':
    """The ``dictdumper`` entry's URL in conf.py's ``intersphinx_mapping``."""
    node = next(node for node in ast.parse(CONF.read_text(encoding='utf-8')).body
                if isinstance(node, ast.Assign)
                and [getattr(target, 'id', None) for target in node.targets] == ['intersphinx_mapping'])
    return ast.literal_eval(node.value)['dictdumper'][0]


@unittest.skipIf(tomllib is None, 'tomllib, which reads pyproject.toml, needs Python 3.11+')
class TestTheInventory(unittest.TestCase):

    def test_it_is_a_release_the_pin_admits(self) -> None:
        url = inventory()
        build = BUILD.fullmatch(url)
        self.assertIsNotNone(build, f'{url} is no DictDumper build')
        self.assertRegex(build['slug'], r'^v\d', f'{url} is no release build')
        (specifier,) = pyproject()
        self.assertTrue(specifier.contains(build['slug'][1:]), f'{url} documents a release outside {specifier}')

    def test_every_page_link_names_the_same_build(self) -> None:
        found = {}  # type: dict[str, set[str]]
        for path in [*(ROOT / 'docs' / 'source').rglob('*.rst'), *(ROOT / 'pcapkit').rglob('*.py')]:
            for match in BUILD.finditer(path.read_text(encoding='utf-8')):
                found.setdefault(match[0], set()).add(path.relative_to(ROOT).as_posix())
        self.assertEqual({url: sorted(names) for url, names in found.items() if url != inventory()}, {})


if __name__ == '__main__':
    unittest.main()
