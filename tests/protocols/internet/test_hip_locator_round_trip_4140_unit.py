# -*- coding: utf-8 -*-
"""GitHub issue #4140: a HIP ``LOCATOR_SET`` built or rebuilt reads its locators as a parse does.

A construction reads the schema its maker built, which holds a type 0 locator as the
octets it packed, so a built or rebuilt info held those octets where a parse holds an
:class:`~ipaddress.IPv6Address`, and a rebuild of that info was refused. Each round trip
here, whole or cut at every octet under every ``PCAPKIT_MIMIC`` value, gives the octets,
the info and the warnings of its parse back.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import ipaddress
import struct
import unittest

from tests._support import VALUES, collect_warnings, mimic

#: Test tier (#1958): a sweep rebuilding every cut of a header under every mimic.
__tier__ = 'LATEST'

#: A type 0 locator, then a type 1 one carrying an SPI (RFC 8046, section 4).
LOCATORS = (
    {'traffic': 1, 'preferred': True, 'lifetime': 60, 'ip': '2001:db8::1'},
    {'traffic': 2, 'lifetime': 120, 'ip': '2001:db8::2', 'spi': 7},
)

#: The LOCATOR_SET those make: Type, Length, then each Traffic Type, Locator Type,
#: Locator Length, flags (P last), Locator Lifetime and Locator (RFC 8046, section 4).
WIRE = (struct.pack('!HH', 193, 52)
        + bytes([1, 0, 4, 1]) + struct.pack('!I', 60) + ipaddress.IPv6Address('2001:db8::1').packed
        + bytes([2, 1, 5, 0]) + struct.pack('!II', 120, 7) + ipaddress.IPv6Address('2001:db8::2').packed)


class LocatorRoundTripTests(unittest.TestCase):
    """Construct, parse and rebuild a LOCATOR_SET, whole and cut."""

    def setUp(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.data import LocatorData
        from pcapkit.protocols.internet.hip.protocol import HIP

        self.HIP, self.LocatorData, self.code = HIP, LocatorData, Parameter.LOCATOR_SET
        self.built = HIP.from_fields(next=59, packet=16, shit=1, rhit=2,
                                     parameters=[(self.code, {'locator_set': list(LOCATORS)})])

    def assertLocators(self, info: object) -> None:
        """``info`` holds the two locators as an address and as an SPI and an address."""
        first, second = info.parameters[self.code].locator_set  # type: ignore[attr-defined]
        self.assertEqual(type(first.locator), ipaddress.IPv6Address)
        self.assertEqual(first.locator, ipaddress.IPv6Address('2001:db8::1'))
        self.assertIsInstance(second.locator, self.LocatorData)
        self.assertEqual((second.locator.spi, second.locator.ip), (7, ipaddress.IPv6Address('2001:db8::2')))

    def test_a_build_reads_as_its_parse(self) -> None:
        self.assertEqual(self.built.data[40:], WIRE)
        parsed = self.HIP(self.built.data)
        for info in (self.built.info, parsed.info):
            with self.subTest(info='built' if info is self.built.info else 'parsed'):
                self.assertLocators(info)
        self.assertEqual(self.built.info, parsed.info)

    def test_a_rebuild_rebuilds_again(self) -> None:
        for name, info in (('built', self.built.info), ('parsed', self.HIP(self.built.data).info)):
            for form in ('info', 'dict'):
                with self.subTest(source=name, form=form):
                    again = self.HIP.from_data(info if form == 'info' else info.to_dict())
                    self.assertLocators(again.info)
                    twice = self.HIP.from_data(again.info)
                    self.assertEqual((twice.data, twice.info), (self.built.data, again.info))

    def test_every_cut_rebuilds_as_parsed_under_every_mimic(self) -> None:
        whole = self.built.data
        for value in VALUES:
            for keep in range(1, len(whole) + 1):
                raw = whole[:keep]
                with self.subTest(mimic=value, keep=keep), mimic(value):
                    with collect_warnings() as parsed_warnings:
                        layer = self.HIP(raw)
                    self.assertEqual(layer.data, raw)
                    for form in ('info', 'dict'):
                        data = layer.info if form == 'info' else layer.info.to_dict()
                        with collect_warnings() as rebuilt_warnings:
                            again = self.HIP.from_data(data)
                        self.assertEqual((again.data, again.info, rebuilt_warnings),
                                         (raw, layer.info, parsed_warnings), form)


if __name__ == '__main__':
    unittest.main()
