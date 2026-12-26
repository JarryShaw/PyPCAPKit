# -*- coding: utf-8 -*-
"""#4243: each Python's setuptools floor is the first release past every advisory it can clear.

:data:`ADVISORIES` gives the first release past each advisory, and :data:`NEWEST` the
newest release on each Python older than 3.10, which 83.0.0 and 84.1.0 need. The
floor on a Python is the highest first-patched release it can install. Pinned here:

* :file:`pyproject.toml`'s ``[build-system] requires`` applies one setuptools floor
  on each Python from the ``requires-python`` floor to one past ``latest``, by its
  ``python_version`` markers, and it is that Python's floor;
* :file:`conda/pypcapkit/meta.yaml`'s ``host`` does the same by its ``py`` selectors.

"""

from __future__ import annotations

import operator
import re
import unittest

from packaging.requirements import Requirement

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from tests._tiers import ROOT

#: Test tier (#1958): reads pyproject.toml, the conda recipe and the version tiers, the same on every leg.
__tier__ = 'LATEST'

#: The first setuptools past each advisory #4243 names.
ADVISORIES = {
    'GHSA-cx63-2mw6-8hw5': (70, 0, 0),
    'GHSA-5rjg-fvgr-3xxf': (78, 1, 1),
    'GHSA-h35f-9h28-mq5c': (83, 0, 0),
    'GHSA-xmj3-9gf7-h52w': (84, 1, 0),
}
#: The newest setuptools on each Python 3 minor older than 3.10.
NEWEST = {8: (75, 3, 4), 9: (82, 0, 1)}

#: A recipe ``setuptools`` pin with its one ``py`` selector.
CONDA_PIN = re.compile(r'^\s*-\s*setuptools\s*>=\s*(\d+)\.(\d+)\.(\d+)\s*'
                       r'#\s*\[\s*py\s*(<=|>=|==|!=|<|>)\s*3(\d+)\s*\]\s*$')
OPERATORS = {'<': operator.lt, '<=': operator.le, '==': operator.eq, '!=': operator.ne,
             '>=': operator.ge, '>': operator.gt}


def floor(minor: 'int') -> 'tuple[int, int, int]':
    """The setuptools floor on Python ``3.<minor>``."""
    newest = NEWEST.get(minor)
    return max(fixed for fixed in ADVISORIES.values() if newest is None or fixed <= newest)


def release(text: 'str') -> 'tuple[int, ...]':
    return tuple(int(part) for part in text.split('.'))


class SetuptoolsFloorPerPythonTests(unittest.TestCase):
    """Both files floor setuptools per Python, with no gap or overlap."""

    def setUp(self) -> None:
        if tomllib is None:  # pragma: no cover
            self.skipTest('tomllib needs Python 3.11')
        self.pyproject = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        lowest = re.fullmatch(r'>=3\.(\d+)', self.pyproject['project']['requires-python'])
        assert lowest is not None, self.pyproject['project']['requires-python']
        versions = tomllib.loads((ROOT / '.github' / 'python-versions.toml').read_text(encoding='utf-8'))
        latest = re.fullmatch(r'3\.(\d+)', versions['latest'])
        assert latest is not None, versions['latest']
        self.minors = range(int(lowest.group(1)), int(latest.group(1)) + 2)
        self.assertTrue(self.minors)

    def test_the_floors_follow_the_advisories(self) -> None:
        self.assertEqual({minor: floor(minor) for minor in (8, 9, 10)},
                         {8: (70, 0, 0), 9: (78, 1, 1), 10: (84, 1, 0)})

    def test_pyproject_floors_each_python(self) -> None:
        requires = [Requirement(text) for text in self.pyproject['build-system']['requires']]
        setuptools = [requirement for requirement in requires if requirement.name == 'setuptools']
        for minor in self.minors:
            environment = {'python_version': f'3.{minor}', 'python_full_version': f'3.{minor}.0'}
            applied = [requirement for requirement in setuptools
                       if requirement.marker is None or requirement.marker.evaluate(environment)]
            with self.subTest(python=f'3.{minor}'):
                self.assertEqual(len(applied), 1, [str(requirement) for requirement in applied])
                specs = list(applied[0].specifier)
                self.assertEqual([spec.operator for spec in specs], ['>='], str(applied[0]))
                self.assertEqual(release(specs[0].version), floor(minor), str(applied[0]))

    def test_conda_floors_each_python(self) -> None:
        lines = (ROOT / 'conda' / 'pypcapkit' / 'meta.yaml').read_text(encoding='utf-8').splitlines()
        named = [line for line in lines if re.match(r'\s*-\s*setuptools\b', line)]
        pins = [CONDA_PIN.match(line) for line in named]
        self.assertTrue(named)
        self.assertEqual([line for line, pin in zip(named, pins) if pin is None], [],
                         'every recipe setuptools pin should be a ">=" floor with one py selector')
        for minor in self.minors:
            applied = [tuple(int(part) for part in pin.group(1, 2, 3)) for pin in pins
                       if pin and OPERATORS[pin.group(4)](minor, int(pin.group(5)))]
            with self.subTest(python=f'3.{minor}'):
                self.assertEqual(applied, [floor(minor)])

    def test_pyproject_names_each_advisory(self) -> None:
        text = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
        build_system = text[:text.index('\n[project]\n')]
        self.assertEqual([advisory for advisory in ADVISORIES if advisory not in build_system], [])


if __name__ == '__main__':
    unittest.main()
