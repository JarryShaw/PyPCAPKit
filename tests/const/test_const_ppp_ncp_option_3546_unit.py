# -*- coding: utf-8 -*-
"""GitHub issue #3546: the Configuration Option registries of the network control protocols.

Each holds an option's one-octet Type (:rfc:`1661` section 6): a type inside the
octet that the registry does not list resolves to an Unassigned member without
minting one, and one outside it is refused by ``get``, the constructor and
``_missing_`` alike.

Modules are imported inside each test, not at module load.

"""

import importlib
import unittest

#: Test tier (#1958): registry lookups, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The registries #3546 adds: module under :mod:`pcapkit.const.ppp`, and class.
REGISTRIES = (
    ('osinlcp_option', 'OSINLCPOption'),
    ('atcp_option', 'ATCPOption'),
    ('ipxcp_option', 'IPXCPOption'),
    ('bcp_option', 'BCPOption'),
    ('bvcp_option', 'BVCPOption'),
    ('nbfcp_option', 'NBFCPOption'),
    ('sdcp_option', 'SDCPOption'),
    ('pppmuxcp_option', 'PPPMuxCPOption'),
    ('tncp_option', 'TNCPOption'),
)


def _registries():  # type: ignore[no-untyped-def]
    for module, name in REGISTRIES:
        yield getattr(importlib.import_module(f'pcapkit.const.ppp.{module}'), name)


class TestPPPNCPOptionRegistries(unittest.TestCase):
    """Pin the range of the option registries #3546 adds."""

    def test_an_unlisted_type_resolves_without_minting(self) -> None:
        for enum in _registries():
            unlisted = set(range(256)) - {int(member) for member in enum}
            for value in (min(unlisted), max(unlisted)):
                with self.subTest(registry=enum.__name__, value=value):
                    members = dict(enum.__members__)
                    for member in (enum.get(value), enum(value), enum._missing_(value)):
                        self.assertIsInstance(member, enum)
                        self.assertEqual((member.name, int(member)), ('Unassigned', value))
                    self.assertNotIn(value, enum._value2member_map_)
                    self.assertEqual(dict(enum.__members__), members)

    def test_a_type_outside_the_octet_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import EnumValueError

        for enum in _registries():
            for value in (-1, 256):
                with self.subTest(registry=enum.__name__, value=value):
                    message = f'{value!r} is not a valid {enum.__name__}'
                    with self.assertRaises(EnumValueError) as caught:
                        enum.get(value)
                    self.assertEqual(str(caught.exception), message)
                    for call in (enum, enum._missing_):
                        with self.assertRaises(ValueError) as refused:
                            call(value)
                        self.assertEqual(str(refused.exception), message)


if __name__ == '__main__':
    unittest.main()
