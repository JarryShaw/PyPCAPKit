# -*- coding: utf-8 -*-
"""GitHub issue #3634: a LOCATOR_SET whose Length is short of its locators.

Each locator of a LOCATOR_SET takes 8 octets and its Locator Length in 4-octet units
(RFC 8046 Section 4), and the parameter's Length counts its contents in octets (RFC 7401
Section 5.2.1). ``LocatorSetParameter.locators`` is read by each locator's own Locator
Length, so a Length disagreeing with them disagrees with the parameter's fields, which
the parameter list handles as #3259 has it handle any parameter's: the parameter ends
where its Length says, warns through ``nonconforming``, keeps the octets its Length
declares as ``__declared__`` for a byte-exact rebuild, and is refused on a construction.
A locator the record its Length declares holds is read whole, and one the record ends
inside is read as cut there.

Every octet string is built here.

"""
from __future__ import annotations

import ipaddress
import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import WARNED, mimic
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any

#: A plain IPv6 locator (Locator Type 0, Locator Length 4): 8 + 16 octets.
PLAIN = bytes([1, 0, 4, 1]) + struct.pack('!I', 60) + ipaddress.IPv6Address('2001:db8::2').packed
#: An ESP SPI and IPv6 locator (Locator Type 1, Locator Length 5): 8 + 20 octets.
SPI = (bytes([2, 1, 5, 0]) + struct.pack('!I', 120) + struct.pack('!I', 0xdeadbeef)
       + ipaddress.IPv6Address('2001:db8::3').packed)
#: Each locator type, its octets and the value a whole read gives.
TYPES = {
    'type 0': (PLAIN, ipaddress.IPv6Address('2001:db8::2')),
    'type 1': (SPI, (0xdeadbeef, ipaddress.IPv6Address('2001:db8::3'))),
}
#: An ECHO_REQUEST_UNSIGNED (RFC 7401 Section 5.2.21) after the LOCATOR_SET.
ECHO = struct.pack('!HH', 63661, 4) + b'\x99' * 4


def record(contents: bytes, length: int) -> bytes:
    """A LOCATOR_SET declaring ``length`` octets, as many of ``contents`` as its record holds."""
    total = 4 + length + -(4 + length) % 8
    return (struct.pack('!HH', 193, length) + contents + bytes(total))[:total]


def hip(*params: bytes) -> bytes:
    """A HIPv2 I1 packet (RFC 7401 Section 5.3.1) carrying ``params``."""
    body = b''.join(params)
    return bytes([59, (40 + len(body)) // 8 - 1, 0x01, 0x21]) + bytes(4) + b'\x11' * 16 + b'\x22' * 16 + body


def value(locator: 'Any') -> 'Any':
    """A locator's value, as :data:`TYPES` gives it."""
    if isinstance(locator.locator, ipaddress.IPv6Address):
        return locator.locator
    return (locator.locator.spi, locator.locator.ip)


class HIPLocatorSetShortLengthTests(unittest.TestCase):
    """A LOCATOR_SET's Length disagreeing with its locators is a nonconforming parameter."""

    def parse(self, raw: bytes) -> 'Any':
        """``raw`` parsed, warning once that a Length disagrees, and rebuilt byte-exactly."""
        from pcapkit.protocols.internet.hip.protocol import HIP

        with reported() as messages:
            layer = HIP(raw, len(raw))
        # One report, logged and warned, and nothing else.
        self.assertEqual([message.split(': ', 1)[0] for message in messages], ['logged', 'warned'], messages)
        for message in messages:
            self.assertIn(WARNED, message)
            self.assertIn('LOCATOR_SET', message)

        for form in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                self.assertEqual(bytes(HIP.from_data(form)).hex(), raw.hex())
            self.assertEqual([message for message in messages if 'packet length' in message], [])
        return layer

    def refused(self, param: bytes) -> None:
        """A construction from the parameter's octets is refused for its Length."""
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        with reported(), self.assertRaisesRegex(ProtocolError, WARNED):
            HIP.from_fields(next=59, packet=1, version=2, checksum=b'\x00\x00', shit=1, rhit=2,
                            parameters=[param], extension=True)

    def test_the_reproduction(self) -> None:
        # The issue's packet: a Length of 23 for one 24-octet locator, its last octet padding.
        loc = bytes([0, 0, 4, 0]) + bytes(4) + ipaddress.IPv6Address('2001:db8::2').packed
        raw = hip(struct.pack('!HH', 193, 23) + loc + bytes(4))
        param = self.parse(raw).info.parameters[193]
        self.assertEqual(param.locator_set[0].locator, ipaddress.IPv6Address('2001:db8::2'))
        self.assertEqual((param.length, param['__declared__']), (32, raw[40:]))

    def test_a_length_short_of_each_locator_type(self) -> None:
        for name, (locator, whole) in TYPES.items():
            for short in (1, 2, 4):
                length = len(locator) - short
                param = record(locator, length)
                raw = hip(param, ECHO)
                with self.subTest(locator=name, short=short):
                    params = self.parse(raw).info.parameters
                    self.assertEqual(len(list(params)), 2)
                    self.assertEqual(params[63661].opaque, b'\x99' * 4)

                    locator_set = params[193]
                    self.assertEqual(locator_set['__declared__'], param)
                    self.assertEqual(len(locator_set.locator_set), 1)
                    read = locator_set.locator_set[0]
                    self.assertEqual((read.traffic, read.type, read.length), (locator[0], locator[1], locator[2] * 4))
                    # NOTE: The record holds the whole locator but where 4 octets of a plain one
                    # are past it, which it reads as cut, as zeros.
                    if len(param) >= 4 + len(locator):
                        self.assertEqual(value(read), whole)
                    else:
                        self.assertEqual(read.locator.packed, param[12:] + bytes(4))
                    self.refused(param)

    def test_two_locators_with_only_the_last_cut(self) -> None:
        for short in (1, 2, 4):
            length = 2 * len(PLAIN) - short
            param = record(PLAIN + PLAIN, length)
            with self.subTest(short=short):
                locators = self.parse(hip(param, ECHO)).info.parameters[193].locator_set
                self.assertEqual(len(locators), 2)
                self.assertEqual(locators[0].locator, ipaddress.IPv6Address('2001:db8::2'))
                if short < 4:
                    self.assertEqual(locators[1].locator, ipaddress.IPv6Address('2001:db8::2'))
                else:
                    self.assertEqual(locators[1].locator.packed, param[36:] + bytes(4))

    def test_a_length_past_its_first_locator(self) -> None:
        # Four octets past one locator, the fixed octets of a second, which the Length cuts,
        # and a parameter after it the second locator's fields would run to the end of.
        param = record(PLAIN + PLAIN[:4], len(PLAIN) + 4)
        after = struct.pack('!HH', 63661, 20) + b'\x99' * 20
        locators = self.parse(hip(param, after)).info.parameters[193].locator_set
        self.assertEqual([locator.locator for locator in locators],
                         [ipaddress.IPv6Address('2001:db8::2'), ipaddress.IPv6Address('::')])
        self.assertEqual((locators[1].traffic, locators[1].type, locators[1].length), (1, 0, 16))
        self.refused(param)

    def test_a_length_past_its_locators_into_no_layout_stays_refused(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        # The control: zeros past the locator give no layout, a structural refusal (#3238).
        for extra in (1, 2, 4):
            raw = hip(record(PLAIN, len(PLAIN) + extra))
            with self.subTest(extra=extra), reported():
                with self.assertRaisesRegex(ProtocolError, 'invalid locator type or length: 0, 0'):
                    HIP(raw, len(raw))

    def test_wireshark_reads_the_locator_silently(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP

        # Wireshark's dissect_hip_tlv reads each locator by its type, past the Length.
        raw = hip(record(PLAIN, 23))
        with mimic('wireshark'), reported() as messages:
            layer = HIP(raw, len(raw))
            self.assertEqual(bytes(HIP.from_data(layer.info)).hex(), raw.hex())
        self.assertEqual(messages, [])
        self.assertEqual(layer.info.parameters[193].locator_set[0].locator, ipaddress.IPv6Address('2001:db8::2'))

    def test_a_whole_set_is_the_control(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP

        for contents in (b'', PLAIN, SPI, PLAIN + SPI, SPI + PLAIN):
            raw = hip(record(contents, len(contents)), ECHO)
            with self.subTest(octets=len(contents)), reported() as messages:
                layer = HIP(raw, len(raw))
                self.assertEqual(bytes(HIP.from_data(layer.info)).hex(), raw.hex())
            self.assertEqual(messages, [])
            self.assertNotIn('__declared__', layer.info.parameters[193])


class LocatorSetExtentTests(unittest.TestCase):
    """:func:`~pcapkit.protocols.internet.hip.schema.locator_set_extent` frames the locators."""

    def extent(self, length: int, probe: 'Any') -> int:
        from pcapkit.protocols.internet.hip.const import LOCATOR_SET_LEN
        from pcapkit.protocols.internet.hip.schema import locator_set_extent

        return locator_set_extent({LOCATOR_SET_LEN: length, 'probe': probe})

    def test_each_locator_by_its_own_length(self) -> None:
        self.assertEqual(self.extent(0, b''), 0)
        self.assertEqual(self.extent(24, PLAIN), 24)
        self.assertEqual(self.extent(52, PLAIN + SPI), 52)
        # A Length ending inside a locator, or inside the fixed octets of the next.
        self.assertEqual(self.extent(23, PLAIN[:23]), 24)
        self.assertEqual(self.extent(51, (SPI + PLAIN)[:51]), 52)
        self.assertEqual(self.extent(27, (PLAIN + PLAIN)[:27]), 48)

    def test_the_length_where_the_probe_cannot_frame_one(self) -> None:
        # No probe, as on a schema built from its fields, or one the data ends inside.
        self.assertEqual(self.extent(24, None), 24)
        self.assertEqual(self.extent(48, PLAIN + PLAIN[:2]), 48)
        # A Locator Type and Length the selector gives no layout, which the list refuses.
        self.assertEqual(self.extent(48, PLAIN + bytes(24)), 48)
        self.assertEqual(self.extent(24, bytes([0, 2, 4, 0]) + bytes(20)), 24)

    def test_a_built_parameter_packs_as_before(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.internet.hip.schema import LocatorSetParameter

        built = object.__new__(HIP)._make_param_locator_set(  # pylint: disable=protected-access
            Parameter.LOCATOR_SET, version=2, locator_set=[{'ip': '2001:db8::2'}])
        self.assertEqual(built.pack(), record(bytes([0, 0, 4, 0]) + bytes(4) + PLAIN[8:], 24))
        self.assertEqual(LocatorSetParameter.unpack(built.pack()).pack(), built.pack())


if __name__ == '__main__':
    unittest.main()
