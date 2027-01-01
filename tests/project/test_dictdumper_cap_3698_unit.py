# -*- coding: utf-8 -*-
"""#4472: :file:`pyproject.toml` and :file:`Pipfile` require ``dictdumper>=1.1.0``.

#3698 capped it below 1, as DictDumper 1.0 rejects keywords pcapkit passed its
writers; #3699 ports to 1.0 and lifts the cap, and #4472 takes 1.1's JSONL, TOML
and YAML writers, which 1.0 lacks.

"""

from __future__ import annotations

import pathlib
import unittest

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

#: Test tier (#1958): reads pyproject.toml and the Pipfile, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]


def pyproject() -> 'list[SpecifierSet]':
    """Each ``dictdumper`` specifier of :file:`pyproject.toml`'s ``[project] dependencies``."""
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']
    return [requirement.specifier for requirement in map(Requirement, project['dependencies'])
            if canonicalize_name(requirement.name) == 'dictdumper']


def pipfile() -> 'list[SpecifierSet]':
    """Each ``dictdumper`` specifier of :file:`Pipfile`'s ``[packages]``."""
    packages = tomllib.loads((ROOT / 'Pipfile').read_text(encoding='utf-8'))['packages']
    return [SpecifierSet(entry if isinstance(entry, str) else entry['version'])
            for name, entry in packages.items() if canonicalize_name(name) == 'dictdumper']


@unittest.skipIf(tomllib is None, 'tomllib, which reads both files, needs Python 3.11+')
class TestDictDumperFloor(unittest.TestCase):
    """Each file's one ``dictdumper`` requirement admits 1.1 and later, and nothing before."""

    def test_dictdumper_is_at_least_1_1(self) -> 'None':
        for name, read in (('pyproject.toml', pyproject), ('Pipfile', pipfile)):
            with self.subTest(file=name):
                found = read()
                self.assertEqual(len(found), 1, f'{name} has {len(found)} dictdumper requirements, not one')
                specifier = found[0]
                self.assertIn('1.1.0', specifier)
                self.assertIn('1.1.1', specifier)
                self.assertNotIn('1.0.0', specifier)
                self.assertNotIn('0.8.5', specifier)


if __name__ == '__main__':
    unittest.main()
