# -*- coding: utf-8 -*-
"""A DHCP option of a fixed size with another Length warns, and a construction is refused.

GitHub issue #3946. RFC 2132 and each option's own RFC fix the size of the options
``SIZES`` lists, as RFC 2132 section 3.3 does a Subnet Mask's 4 octets. As ruled on
#3234, a length rule the parser can read past warns on a parse and reads on, a rebuild
warns and gives the octets back, and a construction is refused; the option keeps its
octets, as its type reads no other length.

Under ``PCAPKIT_MIMIC``, as tshark 5.0.1 reads the same octets:

* ``wireshark``: ``dhcp_handle_basic_types`` in ``epan/dissectors/packet-dhcp.c`` flags
  the length as ``dhcp.bad_length``, so it is as unset; but the handlers of option 52 of
  an octet or more, of options 53, 94 and 97, and option 118's ``ipv4_list`` type at a
  multiple of 4 read on with no expert info, and those of 53 and 94 throw where they read
  past the data, so the message is refused;
* ``dpkt``: ``DHCP.unpack`` keeps each option's octets; ``scapy``:
  ``DHCPOptionsField.m2i`` decodes or keeps them, with no warning.

Every octet string is built here.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The magic cookie, 99.130.83.99 (RFC 2132 section 2).
COOKIE = bytes((99, 130, 83, 99))
#: A DHCP Message Type option of a DHCPDISCOVER.
DISCOVER = b'\x35\x01\x01'
#: The readers of an option of a fixed size, by the name ``DHCP.__option__`` registers.
FIXED = frozenset({'address', 'time_offset', 'uint8', 'uint16', 'uint32', 'boolean', 'node_type', 'overload',
                   'message_type', 'client_ndi', 'machine_id'})


def header() -> bytes:
    """The fixed 236 octets of a message from an Ethernet client (RFC 2131 section 2)."""
    chaddr = bytes.fromhex('000b8201fc42')
    return (struct.pack('!BBBBIHH', 1, 1, len(chaddr), 0, 0x3946, 0, 0) + bytes(16)
            + chaddr.ljust(16, b'\x00') + bytes(192))


def option(code: int, data: bytes) -> bytes:
    """Option ``code`` carrying ``data``."""
    return bytes((code, len(data))) + data


def dhcp(*options: bytes) -> bytes:
    """A DHCPDISCOVER carrying ``options`` after its DHCP Message Type, unless they carry one,
    then a Router option."""
    lead = b'' if any(item[0] == 53 for item in options) else DISCOVER
    return header() + COOKIE + lead + b''.join(options) + option(3, b'\x0a\x00\x00\x01') + b'\xff'


def fields(code: int, data: bytes) -> 'dict[str, Any]':
    """The keywords that construct :func:`dhcp`'s message with option ``code`` carrying ``data``."""
    lead = [] if code == 53 else [{'code': 53, 'data': {'type': 1}}]
    return {'xid': 0x3946, 'chaddr': '00:0b:82:01:fc:42',
            'options': [*lead, {'code': code, 'data': data},
                        {'code': 3, 'data': {'addresses': ['10.0.0.1']}}, {'code': 255}]}


def message(code: int, length: int, size: int, alias: str = 'DHCPv4') -> str:
    """The warning for option ``code`` of ``length`` octets, not ``size``."""
    return f'{alias}: [Option {code}] invalid length: {length}, not {size}'


def warned(text: str) -> 'list[str]':
    """What :func:`~tests.protocols._rebuild.reported` collects for the warning ``text``: logged, then warned."""
    return [f'logged: {text}', f'warned: {text}']


def cases() -> 'list[tuple[int, bytes]]':
    """Each option of a fixed size, one octet past its size and one short of it."""
    from pcapkit.protocols.application.dhcp.const import SIZES

    found = []  # type: list[tuple[int, bytes]]
    for code, size in SIZES.items():
        found.append((int(code), b'\x01' * (size + 1)))
        found.append((int(code), b'\x01' * (size - 1)))
    return found


class TestFixedSizeOptionLength(unittest.TestCase):
    """Parse, rebuild and construction of an option of a fixed size with another Length."""

    def parse(self, data: bytes) -> 'Any':
        """``data`` parsed through the family base."""
        from pcapkit.protocols.application.dhcp.protocol import DHCP

        return DHCP(data)

    def option(self, layer: 'Any', code: int) -> 'Any':
        """The data of ``layer``'s one option ``code``."""
        found = [item.data for item in layer.info.options if item.code == code]
        self.assertEqual(len(found), 1)
        return found[0]

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))

    def test_every_fixed_size_reader_has_a_size(self) -> None:
        from pcapkit.protocols.application.dhcp.const import SIZES
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        fixed = {int(code) for code, meth in DHCPv4.__option__.items() if meth in FIXED}
        self.assertEqual(fixed, {int(code) for code in SIZES})
        # The issue's sizes, from RFC 2132 sections 3.3, 9.6 and 9.10 and RFC 4578 section 2.3.
        self.assertEqual((SIZES[1], SIZES[53], SIZES[57], SIZES[97]), (4, 1, 2, 17))

    def test_the_issue_case(self) -> None:
        from pcapkit.protocols.application.dhcp.data import Address, Addresses

        with reported() as messages:
            layer = self.parse(dhcp(option(1, b'\xff\xff\xff\x00\x00')))
        self.assertEqual(messages, warned(f'{message(1, 5, 4)}'))
        self.assertEqual(self.option(layer, 1), b'\xff\xff\xff\x00\x00')
        # It reads on: the Router option after it is decoded.
        self.assertIsInstance(self.option(layer, 3), Addresses)
        self.assertRebuilds(layer, warned(f'{message(1, 5, 4)}'))
        with reported() as messages:
            layer = self.parse(dhcp(option(1, b'\xff\xff\xff\x00')))
        self.assertEqual(messages, [])
        self.assertIsInstance(self.option(layer, 1), Address)

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.application.dhcp.const import SIZES

        for code, data in cases():
            with self.subTest(code=code, length=len(data)):
                expected = warned(message(code, len(data), SIZES[code]))
                with reported() as messages:
                    layer = self.parse(dhcp(option(code, data)))
                self.assertEqual((messages, self.option(layer, code)), (expected, data))
                self.assertRebuilds(layer, expected)

    def test_bootp_warns_too(self) -> None:
        with reported() as messages:
            layer = self.parse(header() + COOKIE + option(2, bytes(5)) + b'\xff')
        self.assertEqual((type(layer).__name__, messages), ('BOOTP', warned(f'{message(2, 5, 4, "BOOTP")}')))
        self.assertRebuilds(layer, warned(f'{message(2, 5, 4, "BOOTP")}'))

    def test_no_length_warning_for_another_refusal(self) -> None:
        # An IP Forwarding value of 2 at its 1 octet, and a Router option, which has no fixed size.
        for code, data in ((19, b'\x02'), (3, bytes(5))):
            with self.subTest(code=code, length=len(data)):
                with reported() as messages:
                    layer = self.parse(header() + COOKIE + DISCOVER + option(code, data) + b'\xff')
                self.assertEqual(([item for item in messages if 'invalid length' in item],
                                  self.option(layer, code)), ([], data))

    def test_a_split_option_warns_once(self) -> None:
        # RFC 3396 section 7: the instances are read concatenated, 8 octets of a 4-octet option.
        with reported() as messages:
            layer = self.parse(dhcp(option(2, bytes(4)), option(2, bytes(4))))
        self.assertEqual(messages, warned(f'{message(2, 8, 4)}'))
        self.assertEqual([item.data for item in layer.info.split_options], [bytes(8)])

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for code, data in cases():
            with self.subTest(code=code, length=len(data)):
                with self.assertRaisesRegex(ProtocolError, rf'\[Option {code}\] invalid length: {len(data)}, not'):
                    DHCPv4.from_fields(**fields(code, data))

    def test_dpkt_and_scapy_read_and_build_silently(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        for value in ('dpkt', 'scapy'):
            for code, data in cases():
                with self.subTest(mimic=value, code=code, length=len(data)), mimic(value):
                    with reported() as messages:
                        layer = self.parse(dhcp(option(code, data)))
                    self.assertEqual(messages, [])
                    self.assertRebuilds(layer, [])
                    with reported() as messages:
                        built = DHCPv4.from_fields(**fields(code, data))
                    self.assertEqual((built.data.hex(), messages), (dhcp(option(code, data)).hex(), []))

    def test_wireshark(self) -> None:
        from pcapkit.protocols.application.dhcp.const import SIZES
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.utilities.exceptions import ProtocolError

        # tshark 5.0.1: each read on with no expert info.
        silent = [(52, b'\x01\x00'), (53, b'\x01\x00'), (94, b'\x01\x02\x01\x00'), (94, b'\x02\x02'),
                  (97, bytes(16)), (97, bytes(18)), (118, bytes(8)), (118, b'')]
        # tshark 5.0.1: Malformed Packet, as the handler reads past the data.
        thrown = [(53, b''), (94, b''), (94, b'\x01\x02')]
        # tshark 5.0.1: "length isn't 1", "length isn't >= 1", "Option length isn't a multiple of 4".
        flagged = [(19, b'\x01\x00'), (52, b''), (118, bytes(5)), (2, bytes(5)), (1, bytes(3))]
        with mimic('wireshark'):
            for code, data in silent:
                with self.subTest(case='silent', code=code, length=len(data)):
                    with reported() as messages:
                        layer = self.parse(dhcp(option(code, data)))
                    self.assertEqual(messages, [])
                    self.assertRebuilds(layer, [])
                    with reported() as messages:
                        built = DHCPv4.from_fields(**fields(code, data))
                    self.assertEqual((built.data.hex(), messages), (dhcp(option(code, data)).hex(), []))
            for code, data in thrown:
                with self.subTest(case='thrown', code=code, length=len(data)):
                    with self.assertRaisesRegex(ProtocolError, rf'\[Option {code}\] invalid length'):
                        self.parse(dhcp(option(code, data)))
                    with self.assertRaisesRegex(ProtocolError, rf'\[Option {code}\] invalid length'):
                        DHCPv4.from_fields(**fields(code, data))
            for code, data in flagged:
                with self.subTest(case='flagged', code=code, length=len(data)):
                    expected = warned(message(code, len(data), SIZES[code]))
                    with reported() as messages:
                        layer = self.parse(dhcp(option(code, data)))
                    self.assertEqual(messages, expected)
                    self.assertRebuilds(layer, expected)
                    with self.assertRaisesRegex(ProtocolError, rf'\[Option {code}\] invalid length'):
                        DHCPv4.from_fields(**fields(code, data))


if __name__ == '__main__':
    unittest.main()
