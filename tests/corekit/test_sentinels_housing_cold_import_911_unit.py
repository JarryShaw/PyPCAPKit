# -*- coding: utf-8 -*-
"""GitHub issue #911's housing half: the sentinels module and its consumers import cold.

The cold imports of :mod:`tests.corekit.test_sentinels_housing_unit`, whose
docstring gives the issue and the ruling. Each test purges every ``pcapkit`` entry
from :data:`sys.modules` and re-imports the named module cold, so a cycle through
:mod:`pcapkit.corekit.sentinels` that breaks the package import raises
:exc:`ImportError` there.

``NoImportCycleTests`` in that module rules the cycle out on every leg, by parsing
the sentinels module's own import statements; these run on ``latest`` (#3649).

"""
from __future__ import annotations

import importlib
import unittest

from tests._support import purge_modules

#: Test tier (#1958): cold imports, which no interpreter changes. A cycle added at
#: the end of ``sentinels.py`` leaves them green and turns only the ``ALL``
#: module's static import check red (#3649).
__tier__ = 'LATEST'


class ColdImportTests(unittest.TestCase):
    """Each test purges every ``pcapkit`` entry and re-imports the named module cold."""

    def test_sentinels_module_imports_cleanly_on_its_own(self) -> 'None':
        """The sentinels module re-imports cold.

        Purges every ``pcapkit`` entry from :data:`sys.modules` and re-imports
        :mod:`pcapkit.corekit.sentinels` cold, rather than taking a cache hit
        that would pass regardless of whether a cycle exists -- a cycle the
        package import does not survive raises :exc:`ImportError`
        (*"cannot import name ... from partially initialized module"*) on a
        cold import.

        """
        purge_modules(['pcapkit'])
        try:
            fresh = importlib.import_module('pcapkit.corekit.sentinels')
        finally:
            purge_modules(['pcapkit'])
        self.assertTrue(hasattr(fresh, 'NULL'))
        self.assertTrue(hasattr(fresh, 'NO_VALUE'))
        self.assertTrue(hasattr(fresh, 'NO_DEFAULT'))

    def test_each_consumer_module_still_imports_cleanly_on_its_own(self) -> 'None':
        """The other direction: each consumer re-imports cold too.

        For each consumer in turn, purges every ``pcapkit`` entry from
        :data:`sys.modules` and re-imports the named module cold. Each import
        runs ``pcapkit/__init__.py`` before the named module, so the sentinels
        module and its consumers load in that package's fixed order.

        """
        for name in ('pcapkit.corekit.module', 'pcapkit.corekit.fields.field',
                    'pcapkit.corekit.enum', 'pcapkit.protocols.protocol',
                    'pcapkit.foundation.registry.protocols'):
            with self.subTest(first_import=name):
                purge_modules(['pcapkit'])
                try:
                    fresh = importlib.import_module(name)
                finally:
                    purge_modules(['pcapkit'])
                self.assertIsNotNone(fresh)


if __name__ == '__main__':
    unittest.main()
