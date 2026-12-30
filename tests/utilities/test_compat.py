# -*- coding: utf-8 -*-
"""What :mod:`pcapkit.utilities.compat` still holds, and when it loads.

At the 3.11 floor (#3699) only ``scoped_set`` (#4277) and
``THREAD_INHERIT_CONTEXT`` (#4402) differ by interpreter version, which
:file:`tests/utilities/test_scoped_set_4277_unit.py` and
:file:`tests/corekit/test_fields_zero_pad_ledger_threads_4402_unit.py` check on
both sides of their gates, so the module is executed once here, as the running
interpreter has it, with no :data:`sys.version_info` faked.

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
        """GitHub issue #4254: every supported interpreter has these, so compat exports none of them.

        What it exports is #4277's ``scoped_set`` and #4402's ``THREAD_INHERIT_CONTEXT``,
        which differ by interpreter version.
        """
        self.assertEqual(self.compat.__all__, ['scoped_set', 'THREAD_INHERIT_CONTEXT'])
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

    def test_only_the_3_14_gates_remain(self) -> None:
        """GitHub issue #3699: at the 3.11 floor, the ``sys.version_info`` gates are #4277's and #4402's, at 3.14."""
        text = (pathlib.Path(__file__).resolve().parents[2] / 'pcapkit' / 'utilities' / 'compat.py').read_text(
            encoding='utf-8')
        self.assertEqual(text.count('version_info'), 2)
        self.assertEqual(text.count('if sys.version_info >= (3, 14):'), 2)


if __name__ == '__main__':
    unittest.main()
