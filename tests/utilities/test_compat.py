# -*- coding: utf-8 -*-
"""What :mod:`pcapkit.utilities.compat` still holds, and when it loads.

At the 3.11 floor (#3699) no export there differs by interpreter version, so the
module is executed once, as the running interpreter has it, with no
:data:`sys.version_info` faked.

"""
from __future__ import annotations

import importlib
import pathlib
import sys
import unittest

from tests._support import isolate_modules, load_module

#: Test tier (#1958): reads the running interpreter's own standard library, the same on every leg.
__tier__ = 'LATEST'


class CompatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.compat = load_module('pcapkit.utilities.compat', 'pcapkit/utilities/compat.py')

    def test_no_pre_3_8_re_export_remains(self) -> None:
        """GitHub issue #4254: every supported interpreter has these, so compat exports none of them."""
        self.assertEqual(self.compat.__all__, [])
        for name in ('ModuleNotFoundError', 'Collection', 'cached_property', 'pathlib'):
            with self.subTest(name=name):
                self.assertNotIn(name, vars(self.compat))

    def test_compat_loads_before_aenum(self) -> None:
        """GitHub issue #4254: ``utilities.exceptions`` imports compat so the PyPy aenum fix (#1958) runs first."""
        isolate_modules(self, ('pcapkit', 'aenum'))
        # Recorded as each import starts: ``sys.modules`` holds them as each ends, and
        # on PyPy compat ends after the aenum its own body imports.
        started: 'list[str]' = []

        class StartOrder:
            def find_spec(self, name: str, path: object, target: object = None) -> None:
                started.append(name)

        finder = StartOrder()
        sys.meta_path.insert(0, finder)
        self.addCleanup(sys.meta_path.remove, finder)
        importlib.import_module('pcapkit')
        self.assertIn('pcapkit.utilities.compat', started)
        self.assertLess(started.index('pcapkit.utilities.compat'), started.index('aenum'))

    def test_no_version_gate_remains(self) -> None:
        """GitHub issue #3699: the floor is 3.11, so no ``sys.version_info`` comparison is left."""
        text = (pathlib.Path(__file__).resolve().parents[2] / 'pcapkit' / 'utilities' / 'compat.py').read_text(
            encoding='utf-8')
        self.assertNotIn('version_info', text)


if __name__ == '__main__':
    unittest.main()
