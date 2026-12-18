# -*- coding: utf-8 -*-
"""#3893: the conda recipe links to the pages :file:`pyproject.toml` gives.

The recipe's ``about`` links are ``project.urls``' ``homepage``,
``documentation`` and ``repository``, compared as written: a GitHub Pages path is
case-sensitive, so a lowercased one is a 404 (JarryShaw/DictDumper#382).

"""

from __future__ import annotations

import pathlib
import re
import unittest

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

#: Test tier (#1958): reads pyproject.toml and the conda recipe, a question about the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECIPE = ROOT / 'conda' / 'pypcapkit' / 'meta.yaml'

#: Each link of the recipe's ``about``, and the ``project.urls`` key it repeats.
LINKS = {
    'home': 'homepage',
    'doc_url': 'documentation',
    'dev_url': 'repository',
}


def about() -> 'dict[str, str]':
    """The ``key: value`` entries of the recipe's ``about`` block."""
    # The recipe is Jinja-templated, so it is read as lines rather than as YAML.
    section = re.search(r'(?m)^about:\n((?:(?:  .*)?\n)*)', RECIPE.read_text(encoding='utf-8'))
    return dict(re.findall(r'(?m)^  (\w+): (\S.*)$', section.group(1))) if section else {}


class AboutLinksTests(unittest.TestCase):
    """``about`` in :file:`conda/pypcapkit/meta.yaml`."""

    def setUp(self) -> None:
        if tomllib is None:  # pragma: no cover
            self.skipTest('tomllib is 3.11 or later')
        if not RECIPE.is_file():
            self.skipTest(f'{RECIPE.relative_to(ROOT).as_posix()} is not shipped in the source distribution')

    def test_links_are_the_project_urls(self) -> None:
        urls = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['urls']
        found = about()
        self.assertEqual({key: found.get(key) for key in LINKS}, {key: urls[name] for key, name in LINKS.items()})


if __name__ == '__main__':
    unittest.main()
