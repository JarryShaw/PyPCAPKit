# -*- coding: utf-8 -*-
"""GitHub issue #911's housing half: the sentinels module and its consumers import cold.

The cold imports of :mod:`tests.corekit.test_sentinels_housing_unit`, whose
docstring gives the issue and the ruling. Each test purges every ``pcapkit`` entry
from :data:`sys.modules` and then imports one module first, so a cycle through
:mod:`pcapkit.corekit.sentinels` would raise :exc:`ImportError` there.

``NoImportCycleTests`` in that module rules the cycle out on every leg, by parsing
the sentinels module's own import statements; these run on ``latest`` (#3649).

"""
from __future__ import annotations

import importlib
import unittest

from tests._support import purge_modules

#: Test tier (#1958): cold imports, which no interpreter changes; the static import
#: check that catches a cycle stays in the ``ALL`` module beside it (#3649).
__tier__ = 'LATEST'


class ColdImportTests(unittest.TestCase):
    """Each module imports on its own, first after a purge, as no cycle allows."""

    def test_sentinels_module_imports_cleanly_on_its_own(self) -> 'None':
        """A module with no cyclic dependency imports standalone, purged first.

        Purging every ``pcapkit`` entry from :data:`sys.modules` first, so this
        is a cold import rather than a cache hit that would pass regardless of
        whether a cycle exists -- a real cycle raises :exc:`ImportError`
        (*"cannot import name ... from partially initialized module"*) on
        exactly this kind of cold, direct import.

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
        """The other direction: importing a consumer first must not deadlock either.

        Each consumer is tried as the *first* thing imported after a purge,
        one at a time -- the order a cycle would be sensitive to,
        since a cycle through ``pcapkit.corekit.sentinels`` would surface as
        whichever of the two modules is entered second finding the other only
        partially initialised.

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
