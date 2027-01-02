# -*- coding: utf-8 -*-
"""#2062: the wheel ships ``pcapkit/py.typed``, whatever setuptools defaults to.

setuptools packages ``py.typed`` unasked only from 69.0.0 (pypa/setuptools#3136),
measured: a wheel built with 68.2.2 leaves it out. So :file:`pyproject.toml` lists
it in ``[tool.setuptools.package-data]``, as JarryShaw/lorem does (#4518). Pinned
here:

* ``package-data`` lists ``py.typed`` for ``pcapkit``, and the file exists;
* ``[build-system] requires`` holds one setuptools floor, and every setuptools pin
  in :file:`conda/pypcapkit/meta.yaml` matches it.

"""

from __future__ import annotations

import pathlib
import re
import unittest

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

#: Test tier (#1958): reads pyproject.toml and the conda recipe, the same on every leg.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: A ``setuptools>=X.Y.Z`` requirement, as either file spells it.
FLOOR = re.compile(r'^\s*(?:-\s*)?setuptools\s*>=\s*(\d+)\.(\d+)\.(\d+)\s*$')


def floors(lines: 'list[str]') -> 'list[tuple[int, int, int]]':
    """Every ``setuptools>=`` floor in ``lines``."""
    return [tuple(int(part) for part in match.groups())  # type: ignore[misc]
            for match in map(FLOOR.match, lines) if match]


class SetuptoolsFloorTests(unittest.TestCase):
    """The wheel lists ``py.typed``, and conda agrees with the build floor."""

    def setUp(self) -> None:
        if tomllib is None:  # pragma: no cover
            self.skipTest('tomllib needs Python 3.11')
        self.pyproject = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        requires = self.pyproject['build-system']['requires']
        self.assertEqual([text for text in requires if text.startswith('setuptools')],
                         [text for text in requires if FLOOR.match(text)],
                         'every setuptools requirement should be a plain ">=" floor')
        self.floors = floors(requires)

    def test_package_data_lists_py_typed(self) -> None:
        package_data = self.pyproject['tool']['setuptools']['package-data']
        self.assertIn('py.typed', package_data.get('pcapkit', []),
                      'pcapkit/py.typed ships only by a setuptools default')

    def test_conda_pins_match_the_build_floor(self) -> None:
        self.assertEqual(len(self.floors), 1, self.floors)
        lines = (ROOT / 'conda' / 'pypcapkit' / 'meta.yaml').read_text(encoding='utf-8').splitlines()
        pins = floors(lines)
        self.assertTrue(pins, 'the conda recipe pins no setuptools floor')
        self.assertEqual(set(pins), set(self.floors))

    def test_py_typed_exists(self) -> None:
        self.assertTrue((ROOT / 'pcapkit' / 'py.typed').is_file())


if __name__ == '__main__':
    unittest.main()
