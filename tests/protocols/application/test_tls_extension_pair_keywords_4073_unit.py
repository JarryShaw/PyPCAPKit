# -*- coding: utf-8 -*-
"""A TLS extension's ``(type, kwargs)`` pair refuses a keyword its builder never reads (#4073).

``SSL._make_tls_extensions`` handed a pair's keywords to its ``_make_ext_*``
builder unchecked, so a misspelt field built silently at its default, where every
other builder picking its item by code refuses it with
:exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (#3572). The issue's
``max_fragment_length`` case raises, naming the keyword, and builds without it.

This module is unit tier: it constructs its own octets and reads no capture.

"""
from __future__ import annotations

import importlib.util
import unittest
import warnings

from tests._support import load_source, purge_modules
from tests._tiers import ROOT

#: Test tier (#1958): one case, no sweep.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ExtensionPairKeywordTests(unittest.TestCase):
    """A pair's unknown keyword is refused; its own build."""

    def test_issue_reproduction(self) -> None:
        """The issue's ``max_fragment_length`` pair with ``bogus`` raises; without it, it builds."""
        purge_modules(['pcapkit'])
        options = load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                              register=True)
        from pcapkit.utilities.exceptions import UnexpectedKeyword  # pylint: disable=import-outside-toplevel

        family = options.FAMILY_MAP['tls-extension']
        case = {case.name: case for case in options.cases((family,))}['max_fragment_length']
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            plain = bytes(family.build(case.code, {'max_fragment_length': 4}))
            self.assertIn(b'\x00\x01\x00\x01\x04', plain)
            with self.assertRaisesRegex(UnexpectedKeyword, r"\[Extension 1\] unexpected keyword\(s\): 'bogus'"):
                family.build(case.code, {'max_fragment_length': 4, 'bogus': 1})


if __name__ == '__main__':
    unittest.main()
