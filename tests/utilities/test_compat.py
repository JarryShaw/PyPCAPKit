# -*- coding: utf-8 -*-
"""The names :mod:`pcapkit.utilities.compat` still exports.

At the 3.11 floor (#3699) no export there differs by interpreter version, so the
module is executed once, as the running interpreter has it, with no
:data:`sys.version_info` faked.

"""
from __future__ import annotations

import builtins
import collections.abc
import functools
import pathlib
import unittest

from tests._support import load_module

#: Test tier (#1958): reads the running interpreter's own standard library, the same on every leg.
__tier__ = 'LATEST'


class CompatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.compat = load_module('pcapkit.utilities.compat', 'pcapkit/utilities/compat.py')

    def test_cached_property_only_computes_once(self) -> None:
        class Demo:
            def __init__(self) -> None:
                self.calls = 0

            @self.compat.cached_property
            def value(self) -> int:
                self.calls += 1
                return 42

        demo = Demo()
        self.assertEqual(demo.value, 42)
        self.assertEqual(demo.value, 42)
        self.assertEqual(demo.calls, 1)

    def test_each_export_is_the_standard_library_object(self) -> None:
        """GitHub issue #3699: nothing below the floor is backported, so each name is the stdlib's own."""
        expected = {
            'ModuleNotFoundError': builtins.ModuleNotFoundError,
            'Collection': collections.abc.Collection,
            'cached_property': functools.cached_property,
            'pathlib': pathlib,
        }
        self.assertEqual(sorted(self.compat.__all__), sorted(expected))
        for name, value in expected.items():
            with self.subTest(name=name):
                self.assertIs(getattr(self.compat, name), value)

    def test_no_version_gate_remains(self) -> None:
        """GitHub issue #3699: the floor is 3.11, so no ``sys.version_info`` comparison is left."""
        text = (pathlib.Path(__file__).resolve().parents[2] / 'pcapkit' / 'utilities' / 'compat.py').read_text(
            encoding='utf-8')
        self.assertNotIn('version_info', text)


if __name__ == '__main__':
    unittest.main()
