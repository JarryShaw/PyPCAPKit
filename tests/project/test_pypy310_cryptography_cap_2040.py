# -*- coding: utf-8 -*-
"""#2040, #3699: the ``crypto`` and ``all`` extras ask for ``cryptography`` uncapped everywhere.

#2040 capped it below 46 on PyPy older than 3.11, the newest release with a
manylinux ``pp310`` wheel. At the 3.11 floor (#3699) no such PyPy installs this
package, so the cap went with it. Each environment below gets exactly one live
``cryptography`` requirement from each extra, read from :file:`pyproject.toml`
and evaluated with :mod:`packaging.markers`, and none is capped.

"""

from __future__ import annotations

import pathlib
import tomllib
import unittest

from packaging.requirements import Requirement
from packaging.version import Version

#: Test tier (#1958): reads pyproject.toml, which is the same on every interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
PYPROJECT = ROOT / 'pyproject.toml'

#: The first release with no manylinux ``pp310`` wheel, which #2040's cap excluded.
FIRST_WITHOUT = Version('46.0.0')
#: The release ``pypy3.10`` resolved to without the cap.
NEWEST = Version('50.0.2')


def env(implementation: 'str', python: 'str') -> 'dict[str, str]':
    """A Linux x86_64 marker environment for ``implementation`` at ``python``."""
    return {
        'implementation_name': implementation.lower(),
        'platform_python_implementation': implementation,
        'python_version': python,
        'python_full_version': f'{python}.0',
        'implementation_version': f'{python}.0',
        'sys_platform': 'linux', 'platform_system': 'Linux', 'os_name': 'posix',
        'platform_machine': 'x86_64', 'platform_release': '', 'platform_version': '',
        'extra': '',
    }


ENVS = {
    'PyPy 3.11': env('PyPy', '3.11'),
    'CPython 3.11': env('CPython', '3.11'),
}


class TestCryptographyCap(unittest.TestCase):
    """Which ``cryptography`` each extra asks for, per interpreter."""

    extras = {}  # type: dict[str, list[str]]

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.extras = tomllib.loads(PYPROJECT.read_text(encoding='utf-8'))['project']['optional-dependencies']

    def live(self, extra: 'str', name: 'str') -> 'Requirement':
        """The one ``cryptography`` requirement of ``extra`` live on ``ENVS[name]``."""
        found = [requirement for requirement in map(Requirement, self.extras[extra])
                 if requirement.name == 'cryptography'
                 and (requirement.marker is None or requirement.marker.evaluate(ENVS[name]))]
        self.assertEqual(len(found), 1,
                         f'{extra} has {len(found)} live cryptography requirements on {name}, '
                         f'not one: {[str(requirement) for requirement in found]}')
        return found[0]

    def test_every_interpreter_stays_uncapped(self) -> 'None':
        for extra in ('crypto', 'all'):
            for name in ENVS:
                with self.subTest(extra=extra, env=name):
                    specifier = self.live(extra, name).specifier
                    self.assertIn(FIRST_WITHOUT, specifier)
                    self.assertIn(NEWEST, specifier)
                    self.assertIn(Version('3.4'), specifier)
                    self.assertNotIn(Version('3.3'), specifier)


if __name__ == '__main__':
    unittest.main()
