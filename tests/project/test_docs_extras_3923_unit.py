# -*- coding: utf-8 -*-
"""#3923: the ``docs`` extra installs no Sphinx before 9.0.

Sphinx 9.0 is the first release to register the version directives' hyphenated aliases,
such as ``version-added``, which :file:`tests/project/test_docs_version_directives_3892_unit.py`
reads as directives, so a docstring or page using one builds on every Sphinx the extra
installs. None from 9.0 on runs below Python 3.11, which ``requires-python`` admits, so
the extra asks for Sphinx from 3.11 on and for none below. :class:`SphinxTests` is
JarryShaw/DictDumper@2ef3ff6's, with the marker added.

"""

from __future__ import annotations

import pathlib
import unittest

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

#: Test tier (#1958): reads pyproject.toml, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
PYPROJECT = ROOT / 'pyproject.toml'
#: The first Sphinx to register the version directives' aliases.
SPHINX = Version('9.0')
#: The first Python any Sphinx from :data:`SPHINX` on runs on, by its ``Requires-Python``.
PYTHON = Version('3.11')
#: The operators of a clause bounding a specifier from below; an ``==`` may end in a ``.*`` wildcard.
LOWER = ('>=', '>', '~=', '==')


def floor(specifier: 'SpecifierSet') -> 'Version':
    """The highest version at which a clause of ``specifier`` bounds it from below, or ``0`` if none does."""
    return max((Version(clause.version.removesuffix('.*')) for clause in specifier if clause.operator in LOWER),
               default=Version('0'))


class SphinxTests(unittest.TestCase):
    """The ``docs`` extra admits no Sphinx before :data:`SPHINX`, and asks for one from :data:`PYTHON` on."""

    def test_the_floor(self) -> 'None':
        for text, expected in (('>=7.3', '7.3'), ('>8.2.3', '8.2.3'), ('>=7.3,<8.2.3', '7.3'),
                               ('>=7.3,~=9.2', '9.2'), ('==9.*', '9'), ('!=8.*,<10', '0')):
            with self.subTest(specifier=text):
                self.assertEqual(floor(SpecifierSet(text)), Version(expected))

    @unittest.skipIf(tomllib is None, 'tomllib, which reads pyproject.toml, needs Python 3.11+')
    def test_the_docs_extra_admits_no_sphinx_without_the_aliases(self) -> 'None':
        project = tomllib.loads(PYPROJECT.read_text(encoding='utf-8'))['project']
        found = [requirement for requirement in map(Requirement, project['optional-dependencies']['docs'])
                 if canonicalize_name(requirement.name) == 'sphinx']
        self.assertEqual(len(found), 1, f'the docs extra has {len(found)} Sphinx requirements, not one')
        [sphinx] = found
        self.assertGreaterEqual(floor(sphinx.specifier), SPHINX, f'the docs extra admits Sphinx{sphinx.specifier}')
        # Each Python requires-python admits, up to PYTHON.
        supported = SpecifierSet(project['requires-python'])
        for python in (f'3.{minor}' for minor in range(PYTHON.minor + 1)):
            if python not in supported:
                continue
            with self.subTest(python=python):
                asked = sphinx.marker is None or sphinx.marker.evaluate(
                    {'python_version': python, 'python_full_version': f'{python}.0'})
                self.assertEqual(asked, Version(python) >= PYTHON, f'the docs extra asks for {sphinx} on {python}')


if __name__ == '__main__':
    unittest.main()
