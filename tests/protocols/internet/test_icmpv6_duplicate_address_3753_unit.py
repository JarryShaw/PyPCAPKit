# -*- coding: utf-8 -*-
"""ICMPv6 reads and makes the Duplicate Address Request and Confirmation, types 157 and 158. C.f. #3753.

The Code Suffix lays the message out (RFC 6775 section 4.4, RFC 8505 section 4.2): 0 is RFC 6775's,
1 to 4 an EDAR or EDAC of a longer ROVR, an EDAR's Status octet its P-Field (RFC 9685 section 7.2) and
one of P-Field 3 a Prefix (RFC 9926 section 7.3), and any other keeps its body (#2853). ND options
follow (RFC 6775 section 8.2.1, and RFC 8929 section 3.1 for an EDAR and EDAC). ``wireshark`` reads it
as tshark 5.0.0 does: a Status of its whole octet, an address under P-Field 3, and no options. The
checks of RFC 6775 section 8.2.1 and the P-Field and Prefix Length rules are value rules (#3234),
silent under ``wireshark`` as tshark makes none; a frame declaring the message short of its fixed part
reads as cut, warned of by ``wireshark`` alone, as an ND message is (#3516). Every octet string is
built here.

"""
import io
import ipaddress
import itertools
import re
import unittest

from tests._support import VALUES, mimic
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6
from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import past

#: Test tier (#1958): each form under each value of one process variable, and a sweep of every cut.
__tier__ = 'LATEST'

EUI = bytes(range(1, 9))
ADDRESS = ipaddress.IPv6Address('2001:db8::1').packed
MULTICAST = ipaddress.IPv6Address('ff05::1').packed
#: A Source Link-layer Address option on Ethernet.
SLLAO = bytes.fromhex('0101' '020000000001')


def message(type_: int, code: int, first: int, rovr: bytes, last: bytes, tid: int = 5) -> bytes:
    """A message of checksum ``abcd`` and Registration Lifetime 10, ``first`` its Status octet."""
    return bytes([type_, code]) + bytes.fromhex('abcd') + bytes([first, tid]) + bytes.fromhex('000a') + rovr + last


#: Form -> (message, data model, fields it reads, fields it is made from); each reserved bit
#: is clear, as one set warns (#3808).
FORMS = {
    'dar': (message(157, 0, 0, EUI, ADDRESS + SLLAO, tid=0), 'DuplicateAddressRequest',
            {'code_suffix': 0, 'status': 0, 'reserved': 0, 'tid': 0, 'rovr': EUI, 'p_field': None},
            {'status': 'Success', 'reserved': 0, 'lifetime': 10, 'rovr': EUI, 'address': '2001:db8::1',
             'options': [(1, {'link_layer_address': SLLAO[2:]})]}),
    'dac': (message(158, 0, 1, EUI, ADDRESS, tid=0), 'DuplicateAddressConfirmation',
            {'code_suffix': 0, 'status': 1, 'reserved': 0, 'lifetime': 10},
            {'status': 1, 'lifetime': 10, 'rovr': EUI, 'address': '2001:db8::1'}),
    'edar': (message(157, 2, 0x80, bytes(16), ADDRESS), 'DuplicateAddressRequest',
             {'code_suffix': 2, 'p_field': 2, 'reserved': 0, 'status': None, 'tid': 5, 'rovr': bytes(16)},
             {'p_field': 'Registration_for_an_Anycast_Address', 'reserved': 0, 'tid': 5, 'lifetime': 10,
              'rovr': bytes(16), 'address': ADDRESS}),
    'edac': (message(158, 4, 1, bytes(32), MULTICAST), 'DuplicateAddressConfirmation',
             {'code_suffix': 4, 'status': 1, 'reserved': 0, 'address': ipaddress.IPv6Address('ff05::1')},
             {'status': 1, 'reserved': 0, 'tid': 5, 'lifetime': 10, 'rovr': bytes(32), 'address': 'ff05::1'}),
    'prefix': (message(157, 1, 0xC0, EUI, ADDRESS[:15] + bytes([32])), 'DuplicateAddressRequest',
               {'p_field': 3, 'address': None, 'prefix': ipaddress.IPv6Address('2001:db8::'),
                'prefix_reserved': 0, 'prefix_length': 32},
               {'tid': 5, 'lifetime': 10, 'rovr': EUI, 'prefix': '2001:db8::', 'prefix_reserved': 0,
                'prefix_length': 32}),
    'raw': (message(158, 5, 0, EUI, ADDRESS), 'DuplicateAddressConfirmation',
            {'code_suffix': 5, 'status': None, 'tid': None, 'options': None,
             'data': message(158, 5, 0, EUI, ADDRESS)[4:]},
            {'data': message(158, 5, 0, EUI, ADDRESS)[4:]}),
}

#: Form -> the fields ``wireshark`` reads otherwise, as ``dissect_icmpv6`` reads them.
WIRESHARK = {
    'dar': {'reserved': None, 'options': None, 'data': SLLAO},
    'dac': {'reserved': None},
    'edar': {'status': 0x80, 'p_field': None, 'reserved': None},
    'edac': {'reserved': None},
    'prefix': {'status': 0xC0, 'p_field': None, 'address': ipaddress.IPv6Address(ADDRESS[:15] + bytes([32])),
               'prefix': None, 'prefix_reserved': None, 'prefix_length': None},
}

#: Value rule -> (message, what is warned of).
RULES = {
    'dar-status': (message(157, 0, 5, EUI, ADDRESS, tid=0), 'invalid Status: 5, not 0'),
    'dac-multicast': (message(158, 0, 0, EUI, MULTICAST, tid=0), 'invalid Registered Address: ff05::1, multicast'),
    'p-field-0': (message(157, 1, 0x00, EUI, MULTICAST), 'invalid P-Field: 0, for ff05::1'),
    'p-field-1': (message(157, 1, 0x40, EUI, ADDRESS), 'invalid P-Field: 1, for 2001:db8::1'),
    'prefix-length': (message(157, 1, 0xC0, EUI, ADDRESS[:15] + bytes([121])),
                      'invalid Prefix Length: 121, not 16 to 120'),
}


def both(message: str) -> 'list[str]':
    """What a conformance warning reports: its log record, then the warning."""
    return [f'logged: {message}', f'warned: {message}']


def parse(octets: bytes) -> 'tuple[object, list[str]]':
    """``octets`` read on their own, and what the read reports."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    with reported() as messages:
        layer = ICMPv6(io.BytesIO(octets), len(octets))
    return layer, messages


class DuplicateAddressTestCase(unittest.TestCase):
    """Helpers: check a layer rebuilds, reporting what its read reported."""

    def rebuilds(self, layer: 'object', octets: bytes, messages: 'list[str]') -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (layer.info, layer.info.to_dict()):  # type: ignore[attr-defined]
            with reported() as again:
                rebuilt = ICMPv6.from_data(data)
            self.assertEqual(bytes(rebuilt).hex(), octets.hex())
            self.assertEqual(rebuilt.info, layer.info)  # type: ignore[attr-defined]
            self.assertEqual(again, messages)


class ReadTests(DuplicateAddressTestCase):
    """Each form reads as its RFC lays it out, under ``wireshark`` as tshark 5.0.0 does, silently, and rebuilds."""

    def test_each_form(self) -> None:
        for name, (octets, model, fields, _) in FORMS.items():
            for value in VALUES:
                expected = {**fields, **WIRESHARK.get(name, {})} if value == 'wireshark' else fields
                with self.subTest(form=name, mimic=value), mimic(value):
                    layer, messages = parse(octets)
                    info = layer.info  # type: ignore[attr-defined]
                    self.assertEqual(type(info).__name__, model)
                    self.assertEqual({key: info[key] for key in expected}, expected)
                    self.assertEqual(messages, [])
                    self.rebuilds(layer, octets, [])
        info = parse(FORMS['dar'][0])[0].info  # type: ignore[attr-defined]
        self.assertEqual([int(key) for key in info.options], [1])

    def test_every_cut_rebuilds(self) -> None:
        """A capture cut, behind IPv6 or on its own, checks no field and rebuilds byte-exactly, under each value."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for name, (octets, model, _, _) in FORMS.items():
            for cut, value in itertools.product(range(4, len(octets)), VALUES):
                part = octets[:cut]
                with self.subTest(form=name, cut=cut, mimic=value), mimic(value):
                    frame = ipv6(part, len(octets))
                    with reported() as messages:
                        packet = IPv6(io.BytesIO(frame), len(frame))
                        self.assertEqual(bytes(IPv6.from_data(packet.info)).hex(), frame.hex())
                    self.assertEqual(type(packet.payload.info).__name__, model)
                    self.assertEqual(messages, [])
                    self.rebuilds(packet.payload, part, [])
                    layer, messages = parse(part)
                    self.assertEqual(messages, [])
                    self.rebuilds(layer, part, [])

    def test_declared_short_warns_under_wireshark(self) -> None:
        """One its frame declares short of its fixed part reads as cut, warned of as tshark flags it (#3316, #3516)."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for octets, fixed in ((FORMS['dar'][0], 32), (FORMS['edar'][0], 40)):
            for declared, value in itertools.product((4, fixed - 1), VALUES):
                frame = ipv6(octets, declared)
                warned = past(len(octets) - declared, both(
                    f'ICMPv6: [TypeNo {octets[0]}] ICMP length {declared} is short of the '
                    f'{fixed}-octet fixed part') if value == 'wireshark' else [])
                with self.subTest(type=octets[0], declared=declared, mimic=value), mimic(value):
                    with reported() as messages:
                        packet = IPv6(io.BytesIO(frame), len(frame))
                    self.assertEqual(messages, warned)
                    self.assertEqual(packet.payload.info, parse(octets[:declared])[0].info)
                    with reported() as messages:
                        self.assertEqual(bytes(IPv6.from_data(packet.info)).hex(), frame.hex())
                    self.assertEqual(messages, warned)


class ValueRuleTests(DuplicateAddressTestCase):
    """A value rule is warned of on a parse and a rebuild, and refused on a construction, but by ``wireshark``."""

    def test_each_rule(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (octets, warning) in RULES.items():
            for value in VALUES:
                warned = [] if value == 'wireshark' else both(f'ICMPv6: [TypeNo {octets[0]}] {warning}')
                with self.subTest(rule=name, mimic=value), mimic(value):
                    layer, messages = parse(octets)
                    self.assertEqual(messages, warned)
                    self.rebuilds(layer, octets, warned)
                    fields = {'type': octets[0], 'code': octets[1], 'checksum': octets[2:4], 'body': octets[4:]}
                    if value == 'wireshark':
                        self.assertEqual(bytes(ICMPv6.from_fields(**fields)).hex(), octets.hex())
                    else:
                        with reported(), self.assertRaisesRegex(ProtocolError, re.escape(warning)):
                            ICMPv6.from_fields(**fields)

    def test_a_field_the_data_ends_inside_is_not_checked(self) -> None:
        for name in ('p-field-0', 'prefix-length'):
            octets = RULES[name][0]
            with self.subTest(rule=name):
                layer, messages = parse(octets[:-1])
                self.assertEqual(type(layer.info).__name__, 'DuplicateAddressRequest')  # type: ignore[attr-defined]
                self.assertEqual((layer.info.p_field, messages), (octets[4] >> 6, []))  # type: ignore[attr-defined]


class MakeTests(unittest.TestCase):
    """Each form is made from fields, an enumeration given as a member or an :class:`int`."""

    def test_from_fields(self) -> None:
        from pcapkit.const.icmpv6.aro_status import AROStatus
        from pcapkit.const.icmpv6.p_field import PField
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        members = {'status': AROStatus, 'p_field': PField}
        for name, (octets, _, _, body) in FORMS.items():
            body = {key: members[key][item] if isinstance(item, str) and key in members else item
                    for key, item in body.items()}
            for raw in (False, True):
                with self.subTest(form=name, body='octets' if raw else 'fields'):
                    made = ICMPv6.from_fields(type=octets[0], code=octets[1], checksum=octets[2:4],
                                              body=octets[4:] if raw else body)
                    self.assertEqual(bytes(made).hex(), octets.hex())

    def test_no_field_is_laid_out_by_the_code(self) -> None:
        """A message given no field is laid out as its Code lays it out, at every Code, and reads back byte-exactly."""
        from pcapkit.protocols.internet.icmpv6.const import DUPLICATE_ADDRESS_OPTIONS_OFFSET
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for type_, code, value in itertools.product((157, 158), range(256), VALUES):
            with self.subTest(type=type_, code=code, mimic=value), mimic(value):
                if code > 0x0F and value != 'wireshark':
                    # the Code Prefix is reserved, which tshark reads silently (#3808)
                    with reported(), self.assertRaisesRegex(ProtocolError, 'invalid code: reserved bits'):
                        ICMPv6.from_fields(type=type_, code=code, body={})
                    continue
                with reported() as messages:
                    octets = bytes(ICMPv6.from_fields(type=type_, code=code, body={}))
                    again = bytes(ICMPv6.from_data(ICMPv6(io.BytesIO(octets), len(octets)).info))
                self.assertEqual((octets[:2], len(octets), again.hex(), messages),
                                 (bytes([type_, code]), DUPLICATE_ADDRESS_OPTIONS_OFFSET.get(code & 0x0F, 4),
                                  octets.hex(), []))

    def test_a_field_leaves_the_rest_to_the_code(self) -> None:
        """``tid`` alone makes an EDAR of P-Field 0 and ``p_field`` alone the ROVR its Code sizes, read back exactly."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for suffix, (field, given), value in itertools.product(range(1, 5), (('tid', 1), ('p_field', 0)), VALUES):
            if field == 'p_field' and value == 'wireshark':
                continue  # tshark reads no P-Field, so one is refused, see test_refusals
            # Checksum and Lifetime zero, a first octet of P-Field 0, or of Status 0 under wireshark, a ROVR of
            # 64 bits per Code Suffix (RFC 8505 section 4.2), then the Registered Address ::.
            rovr = bytes(8 * suffix)
            octets = bytes([157, suffix, 0, 0, 0, given if field == 'tid' else 0, 0, 0]) + rovr + bytes(16)
            first = {'status': 0, 'p_field': None} if value == 'wireshark' else {'status': None, 'p_field': 0}
            with self.subTest(code=suffix, field=field, mimic=value), mimic(value):
                with reported() as messages:
                    made = bytes(ICMPv6.from_fields(type=157, code=suffix, body={field: given}))
                    info = ICMPv6(io.BytesIO(made), len(made)).info
                    again = bytes(ICMPv6.from_data(info))
                self.assertEqual((made.hex(), again.hex(), messages), (octets.hex(), octets.hex(), []))
                self.assertEqual({key: info[key] for key in (*first, 'tid', 'rovr')},
                                 {**first, 'tid': octets[5], 'rovr': rovr})

    def test_refusals(self) -> None:
        """Fields the Code does not lay out, or out of range, are refused, under ``wireshark`` as it reads them."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value, type_, code, body, reason in (
                (None, 157, 1, {'status': 0}, 'Code 1 lays out a P-Field and a ROVR of 8 octets'),
                (None, 157, 0, {'p_field': 0}, 'Code 0 lays out a Status and a ROVR of 8 octets'),
                (None, 157, 2, {'p_field': 0, 'rovr': EUI}, 'Code 2 lays out a P-Field and a ROVR of 16 octets'),
                (None, 157, 5, {'tid': 1}, 'Code 5 sizes no ROVR, so its body is its octets alone'),
                (None, 157, 0, {'data': b''}, 'Code 0 lays out a Status'),
                (None, 157, 5, {'data': b'', 'tid': 1}, 'invalid fields: data is the whole body'),
                (None, 158, 1, {'p_field': 0}, 'only an EDAR has a P-Field or Prefix'),
                (None, 157, 1, {'p_field': 0, 'status': 0}, 'and it has no Status'),
                (None, 157, 1, {'p_field': 1, 'prefix': '2001:db8::'}, 'P-Field 1 lays out a Registered Address'),
                (None, 157, 1, {'p_field': 3, 'address': '2001:db8::1'}, 'P-Field 3 lays out a Prefix'),
                (None, 157, 1, {'prefix': '2001:db8::1'}, "invalid prefix: '2001:db8::1' does not fit 15 octets"),
                (None, 157, 0, {'status': 64}, 'invalid status: 64'),
                (None, 158, 0, {'status': 'Success'}, "invalid status: 'Success'"),
                (None, 157, 1, {'p_field': 4}, 'invalid p_field: 4'),
                (None, 157, 0, {'reserved': 4}, 'invalid reserved: 4'),
                (None, 157, 0, {'rovr': 8}, 'invalid rovr: must be 8 octets, not 8'),
                (None, 157, 0, bytes(27), 'ICMP length 31 is short of the 32-octet fixed part'),
                ('wireshark', 157, 2, {'p_field': 0}, 'Code 2 lays out a Status and a ROVR of 16 octets'),
                ('wireshark', 157, 0, {'reserved': 0}, 'under wireshark the Status takes its whole octet'),
                ('wireshark', 157, 0, {'options': []}, 'no options follow the Registered Address'),
                ('wireshark', 157, 0, {'status': 256}, 'invalid status: 256'),
        ):
            with self.subTest(type=type_, code=code, body=body, mimic=value), mimic(value), reported(), \
                    self.assertRaisesRegex(ProtocolError, re.escape(reason)):
                ICMPv6.from_fields(type=type_, code=code, body=body)
