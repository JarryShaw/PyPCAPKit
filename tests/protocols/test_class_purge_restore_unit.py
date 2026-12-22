# -*- coding: utf-8 -*-
"""Each class that purges :mod:`pcapkit` in ``setUpClass`` puts :data:`sys.modules` back after it.

Left purged, the region gives each module run later under plain :mod:`unittest` a new
import of :mod:`pcapkit`, not the one it bound at load: the
:exc:`~pcapkit.utilities.exceptions.ProtocolError` that
:mod:`tests.protocols.test_dhcpv6_radius_ieee802_11_option_length_3945_unit` binds is
then not the one its readers raise.

"""
import importlib
import unittest

from tests._support import snapshot_modules

#: Test tier (#1958): module-table bookkeeping, interpreter-independent.
__tier__ = 'LATEST'

#: Each class whose ``setUpClass`` purges :mod:`pcapkit`, by module and name.
PURGING_CLASSES = (
    ('tests.const.test_const_enum_lookup', 'ConstEnumZeroLookupTests'),
    ('tests.protocols.test_builder_model_type_4056_unit', 'BuilderModelTypeTests'),
    ('tests.protocols.test_dispatch_registry_unit', 'DispatchRegistryTests'),
    ('tests.protocols.test_item_field_defaults_4074_unit', 'ItemFieldDefaultsTests'),
    ('tests.protocols.test_model_of_another_type_4046_unit', 'ModelOfAnotherTypeTests'),
    ('tests.protocols.test_option_rebuild_from_parsed_3572_unit', 'RebuildFromParsedTests'),
    ('tests.protocols.test_option_roundtrip_unit', 'OptionRoundTripTests'),
)


class ClassPurgeRestoreTests(unittest.TestCase):
    """A purging class's ``setUpClass`` and class cleanups leave the region holding the same modules."""

    def test_region_put_back(self) -> None:
        exceptions = importlib.import_module('pcapkit.utilities.exceptions')
        for module, name in PURGING_CLASSES:
            klass = getattr(importlib.import_module(module), name)
            with self.subTest(name):
                before = snapshot_modules()
                try:
                    klass.setUpClass()
                finally:
                    klass.doClassCleanups()
                after = snapshot_modules()
                self.assertIs(after.get(exceptions.__name__), exceptions)
                self.assertEqual(sorted(key for key in before.keys() | after.keys()
                                        if after.get(key) is not before.get(key)), [])


if __name__ == '__main__':
    unittest.main()
