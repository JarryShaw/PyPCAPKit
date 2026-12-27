# -*- coding: utf-8 -*-
"""#4243: the setuptools floor is the first release past every advisory.

:data:`ADVISORIES` gives the first release past each advisory, and :data:`FLOOR` the
highest of them. Every supported Python installs it, so it is floored once. Pinned
here:

* :file:`pyproject.toml`'s ``[build-system] requires`` floors setuptools at
  :data:`FLOOR` in one requirement with no marker, and its comment names each
  advisory;
* :file:`conda/pypcapkit/meta.yaml`'s ``host`` pins the same floor in one line with
  no ``py`` selector.

"""

from __future__ import annotations

import re
import unittest

from packaging.requirements import Requirement

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from tests._tiers import ROOT

#: Test tier (#1958): reads pyproject.toml and the conda recipe, the same on every leg.
__tier__ = 'LATEST'

#: The first setuptools past each advisory #4243 names.
ADVISORIES = {
    'GHSA-cx63-2mw6-8hw5': (70, 0, 0),
    'GHSA-5rjg-fvgr-3xxf': (78, 1, 1),
    'GHSA-h35f-9h28-mq5c': (83, 0, 0),
    'GHSA-xmj3-9gf7-h52w': (84, 1, 0),
}
#: The first setuptools past every advisory.
FLOOR = max(ADVISORIES.values())

#: A recipe ``setuptools`` pin: a ``>=`` floor with nothing after it, so no ``py`` selector.
CONDA_PIN = re.compile(r'^\s*-\s*setuptools\s*>=\s*(\d+)\.(\d+)\.(\d+)\s*$')


def release(text: 'str') -> 'tuple[int, ...]':
    return tuple(int(part) for part in text.split('.'))


class SetuptoolsFloorTests(unittest.TestCase):
    """Both files floor setuptools once, at :data:`FLOOR`."""

    def setUp(self) -> None:
        if tomllib is None:  # pragma: no cover
            self.skipTest('tomllib needs Python 3.11')
        self.pyproject = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))

    def test_pyproject_floors_setuptools_once(self) -> None:
        requires = [Requirement(text) for text in self.pyproject['build-system']['requires']]
        setuptools = [requirement for requirement in requires if requirement.name == 'setuptools']
        self.assertEqual(len(setuptools), 1, [str(requirement) for requirement in setuptools])
        self.assertIsNone(setuptools[0].marker, str(setuptools[0]))
        specs = list(setuptools[0].specifier)
        self.assertEqual([spec.operator for spec in specs], ['>='], str(setuptools[0]))
        self.assertEqual(release(specs[0].version), FLOOR, str(setuptools[0]))

    def test_conda_pins_the_same_floor(self) -> None:
        lines = (ROOT / 'conda' / 'pypcapkit' / 'meta.yaml').read_text(encoding='utf-8').splitlines()
        named = [line for line in lines if re.match(r'\s*-\s*setuptools\b', line)]
        self.assertEqual(len(named), 1, named)
        pin = CONDA_PIN.match(named[0])
        self.assertIsNotNone(pin, f'{named[0]!r} should be a ">=" floor with no py selector')
        assert pin is not None
        self.assertEqual(tuple(int(part) for part in pin.group(1, 2, 3)), FLOOR)

    def test_pyproject_names_each_advisory(self) -> None:
        text = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
        build_system = text[:text.index('\n[project]\n')]
        self.assertEqual([advisory for advisory in ADVISORIES if advisory not in build_system], [])


if __name__ == '__main__':
    unittest.main()
