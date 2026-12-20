# -*- coding: utf-8 -*-
"""DHCP's and BGP-4's readers check the Lengths they decode through ``check_length``.

GitHub issue #3945. Each DHCP option reader, and each BGP-4 capability and attribute
reader, whose format fixes the Lengths it decodes refuses another as a structural
Length of ``pcapkit.corekit.schema.option_length``: on a parse and a rebuild the option
or value keeps its octets, reported as each protocol reports it, and an option of a
fixed size as ``SIZES`` has it (#3946). Every octet string is built here.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each DHCP reader, by the name ``DHCP.__option__`` registers, its option code, a
#: Length it does not decode, and one it does.
DHCP_CASES = (
    ('address', 1, bytes(5), bytes(4)),
    ('time_offset', 2, bytes(3), bytes(4)),
    ('addresses', 6, b'', b'\x0a\x00\x00\x01'),
    ('text', 12, b'', b'host'),
    ('uint16', 22, b'\x02', b'\x02\x40'),
    ('uint8', 23, b'\x40\x00', b'\x40'),
    ('uint32', 24, bytes(5), bytes(4)),
    ('mtu_plateau', 25, b'', b'\x02\x40'),
    ('message_type', 53, b'\x01\x00', b'\x01'),
    ('parameter_list', 55, b'', b'\x01\x03'),
    ('client_id', 61, b'\x01', b'\x01\x00\x0b\x82\x01\xfc\x42'),
    ('client_fqdn', 81, b'\x00\x00', b'\x00\x00\x00'),
    ('relay_agent', 82, b'', b'\x01\x01\x00'),
    ('client_system', 93, b'', b'\x00\x00'),
    ('client_ndi', 94, b'\x01\x02', b'\x01\x02\x01'),
    ('machine_id', 97, bytes(16), bytes(17)),
    ('domain_search', 119, b'', b'\x03com\x00'),
    ('classless_route', 121, b'', b'\x00\x0a\x00\x00\x01'),
    ('vendor_class', 124, b'', b'\x00\x00\x00\x09\x00'),
    ('vendor_specific', 125, b'', b'\x00\x00\x00\x09\x00'),
)
#: Each BGP-4 capability reader, by the name ``BGPv4.__capability__`` registers, its
#: code, Lengths its format does not take, and a value it decodes.
CAPABILITY_CASES = (
    ('multiprotocol', 1, (3, 5), b'\x00\x01\x00\x01'),
    ('empty', 2, (1,), b''),
    ('graceful_restart', 64, (0, 1, 3, 4, 7, 8), b'\x00\xb4\x00\x01\x01\x80'),
    ('four_octet_as', 65, (2, 5), b'\x00\x00\xfd\xe9'),
    ('add_path', 69, (0, 3, 5, 6), b'\x00\x01\x01\x03'),
)
#: Each BGP-4 attribute reader, by the name ``BGPv4.__attribute__`` registers, its
#: flags and Type Code, Lengths its format does not take, and a value it decodes.
ATTRIBUTE_CASES = (
    ('origin', 0x40, 1, (0, 2), b'\x00'),
    ('next_hop', 0x40, 3, (3, 5), b'\x0a\x00\x00\x01'),
    ('integer', 0x80, 4, (3, 5), bytes(4)),
    ('empty', 0x40, 6, (1,), b''),
    ('communities', 0xc0, 8, (0, 3, 5, 6), b'\xfd\xe9\x00\x01'),
    ('cluster_list', 0x80, 10, (0, 6), b'\x0a\x00\x00\x01'),
    ('mp_reach_nlri', 0x80, 14, (0, 4), b'\x00\x01\x01\x04\x0a\x00\x00\x01\x00'),
    ('mp_unreach_nlri', 0x80, 15, (0, 2), b'\x00\x01\x01'),
    ('extended_communities', 0xc0, 16, (0, 7, 12), bytes(8)),
    ('large_communities', 0xc0, 32, (0, 11, 16), bytes(12)),
)
#: An AS_PATH only 2-octet AS numbers lay out, and one either width does.
TWO = b'\x02\x01\xfd\xe9'
EITHER = b'\x02\x02\xfd\xe9\xfd\xea\x02\x01\xfd\xeb'


def dhcp(code: int, data: bytes) -> bytes:
    """A DHCPDISCOVER carrying option ``code`` of ``data``, after its DHCP Message Type
    unless it is one, then a Router option (RFC 2131 section 2, RFC 2132 section 2)."""
    chaddr = bytes.fromhex('000b8201fc42')
    head = (struct.pack('!BBBBIHH', 1, 1, len(chaddr), 0, 0x3945, 0, 0) + bytes(16)
            + chaddr.ljust(16, b'\x00') + bytes(192) + bytes((99, 130, 83, 99)))
    lead = b'' if code == 53 else b'\x35\x01\x01'
    return head + lead + bytes((code, len(data))) + data + b'\x03\x04\x0a\x00\x00\x01\xff'


def bgp(type_: int, body: bytes) -> bytes:
    """A BGP-4 message of ``type_`` carrying ``body`` (RFC 4271 section 4.1)."""
    return b'\xff' * 16 + struct.pack('!HB', 19 + len(body), type_) + body


def open_(code: int, value: bytes) -> bytes:
    """An OPEN of one Capabilities parameter of capability ``code`` (RFC 5492 section 4)."""
    param = bytes((2, len(value) + 2, code, len(value))) + value
    return bgp(1, struct.pack('!BHHIB', 4, 65001, 180, 0x0A000001, len(param)) + param)


def update(flags: int, code: int, value: bytes, as_path: bytes = TWO) -> bytes:
    """An UPDATE of ORIGIN, AS_PATH and NEXT_HOP, attribute ``code`` of ``value`` in place
    of one of them or after them, then a prefix (RFC 4271 section 4.3). A value of more
    than 255 octets takes the Extended Length flag."""
    attrs = {1: b'\x40\x01\x01\x00', 2: bytes((0x40, 2, len(as_path))) + as_path, 3: b'\x40\x03\x04\x0a\x00\x00\x01'}
    head = (bytes((flags | 0x10, code)) + struct.pack('!H', len(value)) if len(value) > 0xff
            else bytes((flags, code, len(value))))
    attrs[code] = head + value
    body = b''.join(attrs.values())
    return bgp(2, struct.pack('!HH', 0, len(body)) + body + b'\x18\xc0\x00\x02')


def warned(text: str) -> 'list[str]':
    """What :func:`~tests.protocols._rebuild.reported` collects for the warning ``text``."""
    return [f'logged: {text}', f'warned: {text}']


class TestLengths(unittest.TestCase):
    """A Length a reader does not decode keeps the octets, reported as before."""

    def assertKept(self, layer: 'Any', value: 'Any', messages: 'list[str]',  # pylint: disable=invalid-name
                   data: bytes, expected: 'list[str]') -> None:
        """``value`` is ``data``, ``messages`` are ``expected``, and ``layer`` rebuilds from its
        data model and its dict to its octets, reporting them again."""
        self.assertEqual((value, messages), (data, expected))
        for form in (layer.info, layer.info.to_dict()):
            with reported() as again:
                rebuilt = type(layer).from_data(form)
            self.assertEqual((rebuilt.data, again), (layer.data, expected))

    def dhcp(self, code: int, data: bytes) -> 'tuple[Any, Any, list[str]]':
        """Option ``code`` of ``data`` parsed through the family base: the layer, the
        option's data, and what the parse reports."""
        from pcapkit.protocols.application.dhcp.protocol import DHCP

        with reported() as messages:
            layer = DHCP(dhcp(code, data))
        (value,) = [item.data for item in layer.info.options if item.code == code]
        return layer, value, messages

    def bgp(self, raw: bytes, path: 'tuple[int, ...]') -> 'tuple[Any, Any, list[str]]':
        """``raw`` parsed as BGP-4: the layer, the value at ``path`` and what the parse reports."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        try:
            with reported() as messages:
                layer = BGPv4(raw)
        except Exception as error:  # pylint: disable=broad-except
            self.fail(f'{raw.hex()} raised {type(error).__name__}: {error}')
        message = layer.info.message
        if raw[18] == 1:
            value = message.parameters[path[0]].value[path[1]].value
        else:
            value = message.path_attributes[path[0]].value
        return layer, value, messages

    def test_each_case_is_its_reader(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        for registry, cases in ((DHCPv4.__option__, [(name, code) for name, code, *_ in DHCP_CASES]),
                                (BGPv4.__capability__, [(name, code) for name, code, *_ in CAPABILITY_CASES]),
                                (BGPv4.__attribute__, [(name, code) for name, _, code, *_ in ATTRIBUTE_CASES])):
            self.assertEqual([registry[code] for _, code in cases], [name for name, _ in cases])

    def test_dhcp(self) -> None:
        from pcapkit.protocols.application.dhcp.const import SIZES

        for name, code, data, good in DHCP_CASES:
            size = SIZES.get(code)
            with self.subTest(reader=name, length=len(data)):
                layer, value, messages = self.dhcp(code, data)
                self.assertKept(layer, value, messages, data, [] if size is None else warned(
                    f'DHCPv4: [Option {code}] invalid length: {len(data)}, not {size}'))
            with self.subTest(reader=name, length=len(good)):
                _, value, messages = self.dhcp(code, good)
                self.assertEqual((isinstance(value, bytes), messages), (False, []))

    def test_dhcp_under_every_engine(self) -> None:
        # The option of a fixed size is as test_dhcp_option_length_3946_unit has it; another is kept silently.
        from pcapkit.protocols.application.dhcp.const import SIZES

        for engine in ('wireshark', 'dpkt', 'scapy'):
            for name, code, data, _ in DHCP_CASES:
                if code in SIZES:
                    continue
                with self.subTest(mimic=engine, reader=name), mimic(engine):
                    layer, value, messages = self.dhcp(code, data)
                    self.assertKept(layer, value, messages, data, [])

    def test_dhcp_classless_route(self) -> None:
        # The parse keeps a route of fewer than five octets silently, whichever check refuses it
        # (RFC 3442 section 2); only the reader's message says which.
        from pcapkit.const.dhcp.option import Option
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        route = b'\x00\x0a\x00\x00\x01'
        layer, _, _ = self.dhcp(121, route)
        for length in range(1, len(route)):
            with self.subTest(length=length):
                with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
                    layer._read_opt_classless_route(Option(121), route[:length])  # pylint: disable=protected-access
                self.assertEqual(str(context.exception), f'DHCPv4: [Option 121] invalid length: {length}')

    def test_bgp_capabilities(self) -> None:
        for name, code, lengths, good in CAPABILITY_CASES:
            for length in lengths:
                with self.subTest(reader=name, length=length):
                    layer, value, messages = self.bgp(open_(code, bytes(length)), (0, 0))
                    self.assertKept(layer, value, messages, bytes(length),
                                    warned(f'BGP-4: [Capability {code}] invalid length: {length} octet(s)'))
            with self.subTest(reader=name, length=len(good)):
                _, value, messages = self.bgp(open_(code, good), (0, 0))
                self.assertEqual((value == good if code == 2 else isinstance(value, bytes), messages),
                                 (code == 2, []))

    def test_bgp_attributes(self) -> None:
        for name, flags, code, lengths, good in ATTRIBUTE_CASES:
            # ORIGIN and NEXT_HOP stand in place, at 0 and 2; another follows them, at 3.
            index = {1: 0, 3: 2}.get(code, 3)
            for length in lengths:
                with self.subTest(reader=name, length=length):
                    layer, value, messages = self.bgp(update(flags, code, bytes(length)), (index,))
                    self.assertKept(layer, value, messages, bytes(length),
                                    warned(f'BGP-4: [Attribute {code}] invalid length: {length} octet(s)'))
            with self.subTest(reader=name, length=len(good)):
                _, value, messages = self.bgp(update(flags, code, good), (index,))
                self.assertEqual((value == good if code == 6 else isinstance(value, bytes), messages),
                                 (code == 6, []))

    def test_bgp_extended_length(self) -> None:
        # An attribute of more than 255 octets, under the Extended Length flag, decodes and rebuilds.
        for name, flags, code, unit, count in (('communities', 0xc0, 8, b'\xfd\xe9\x00\x01', 64),
                                               ('cluster_list', 0x80, 10, b'\x0a\x00\x00\x01', 64),
                                               ('extended_communities', 0xc0, 16, bytes(8), 32),
                                               ('large_communities', 0xc0, 32, bytes(12), 22)):
            with self.subTest(reader=name, length=len(unit) * count):
                layer, value, messages = self.bgp(update(flags, code, unit * count), (3,))
                self.assertEqual((isinstance(value, bytes), messages), (False, []))
                self.assertEqual(len(getattr(value, 'cluster_ids' if code == 10 else 'communities')), count)
                self.assertEqual(type(layer).from_data(layer.info).data, layer.data)

    def test_bgp_extended_length_bound(self) -> None:
        # A message of at most 65535 octets (RFC 4271 section 4.1) cannot carry an attribute at
        # each multiple's largest Length, so its path attributes are read and made directly.
        layer, _, _ = self.bgp(update(0xc0, 8, b'\xfd\xe9\x00\x01'), (3,))
        for name, flags, code, unit, count in (('communities', 0xc0, 8, b'\xfd\xe9\x00\x01', 16383),
                                               ('cluster_list', 0x80, 10, b'\x0a\x00\x00\x01', 16383),
                                               ('extended_communities', 0xc0, 16, bytes(8), 8191),
                                               ('large_communities', 0xc0, 32, bytes(12), 5461)):
            octets = bytes((flags | 0x10, code)) + struct.pack('!H', len(unit) * count) + unit * count
            with self.subTest(reader=name, length=len(unit) * count):
                with reported() as messages:
                    attribute = layer._read_bgp_attributes(octets, b'')[0]  # pylint: disable=protected-access
                self.assertEqual((isinstance(attribute.value, bytes), messages), (False, []))
                self.assertEqual(len(getattr(attribute.value, 'cluster_ids' if code == 10 else 'communities')), count)
                with reported() as again:
                    rebuilt = layer._make_bgp_attributes((attribute,))  # pylint: disable=protected-access
                self.assertEqual((rebuilt, again), (octets, []))

    def test_bgp_aggregator(self) -> None:
        # The AS number width an AS_PATH settles fixes the Length; where none is settled, its own Length does.
        for engine, as_path, length, asn_length in ((None, TWO, 6, 2), (None, TWO, 8, None),
                                                    (None, EITHER, 6, 2), (None, EITHER, 8, 4),
                                                    (None, EITHER, 7, None), (None, EITHER, 10, None),
                                                    ('wireshark', TWO, 8, 4), ('wireshark', TWO, 7, None),
                                                    ('wireshark', TWO, 10, None)):
            data = b'\x00\x00\x00\x00\xfd\xe9\x0a\x00\x00\x01'[10 - length:]
            with self.subTest(mimic=engine, as_path=as_path.hex(), length=length), mimic(engine):
                layer, value, messages = self.bgp(update(0xc0, 7, data, as_path), (3,))
                if asn_length is None:
                    self.assertKept(layer, value, messages, data,
                                    warned(f'BGP-4: [Attribute 7] invalid length: {length} octet(s)'))
                else:
                    self.assertEqual((value.asn_length, messages), (asn_length, []))


if __name__ == '__main__':
    unittest.main()
