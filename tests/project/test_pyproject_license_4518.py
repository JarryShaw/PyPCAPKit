# -*- coding: utf-8 -*-
"""#4518: the license is a PEP 639 SPDX expression, as JarryShaw/lorem declares it.

* ``project.license`` is ``BSD-3-Clause`` and ``project.license-files`` names
  :file:`LICENSE`, so the metadata carries ``License-Expression`` and
  ``License-File``;
* no classifier is a ``License ::`` one, which setuptools refuses beside an SPDX
  ``license``;
* :file:`CITATION.cff` and the conda recipe's ``about`` state the same expression.

"""

from __future__ import annotations

import pathlib
import re
import unittest

from tests.project.test_conda_links_3893 import RECIPE, about

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

#: Test tier (#1958): reads pyproject.toml, CITATION.cff and the conda recipe, a question about the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The SPDX expression of :file:`LICENSE`.
EXPRESSION = 'BSD-3-Clause'


class LicenseTests(unittest.TestCase):
    """How :file:`pyproject.toml` declares the license, and what repeats it."""

    def setUp(self) -> None:
        if tomllib is None:  # pragma: no cover
            self.skipTest('tomllib is 3.11 or later')
        self.project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']

    def test_license_is_the_spdx_expression(self) -> None:
        self.assertEqual(self.project.get('license'), EXPRESSION)
        self.assertEqual(self.project.get('license-files'), ['LICENSE'])
        self.assertTrue((ROOT / 'LICENSE').read_text(encoding='utf-8').startswith('BSD 3-Clause License\n'))

    def test_no_classifier_states_the_license(self) -> None:
        self.assertEqual([text for text in self.project['classifiers'] if text.startswith('License ::')], [])

    def test_the_citation_states_the_expression(self) -> None:
        text = (ROOT / 'CITATION.cff').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'(?m)^license: (.+)$', text), [EXPRESSION])

    def test_the_conda_recipe_states_the_expression(self) -> None:
        if not RECIPE.is_file():
            self.skipTest(f'{RECIPE.relative_to(ROOT).as_posix()} is not shipped in the source distribution')
        self.assertEqual(about().get('license'), EXPRESSION)


if __name__ == '__main__':
    unittest.main()
