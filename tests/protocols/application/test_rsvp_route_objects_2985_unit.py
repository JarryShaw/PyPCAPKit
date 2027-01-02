# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP's EXPLICIT_ROUTE, RECORD_ROUTE and SESSION_ATTRIBUTE objects.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` decodes an EXPLICIT_ROUTE and a
RECORD_ROUTE of C-Type 1 as their subobjects (:rfc:`3209` sections 4.3.3 and 4.4.1), an IPv4 and
an IPv6 prefix and an Autonomous System number of the first, and an IPv4 and an IPv6 address and a
Label of the second, keeping another Type's contents as octets, and a SESSION_ATTRIBUTE of C-Type 7,
or 1 with resource affinities (section 4.7). A route of no subobject or of a subobject past it or
of a Length below 2, and a SESSION_ATTRIBUTE not of its Name Length NULL padded, keep their contents
as octets; a subobject of a Length below 4, not a multiple of 4 or not its Type's is kept as
octets, and a priority past 7 is read on. Each warns on a parse and a rebuild and is refused on a
fresh construction, and each value of ``PCAPKIT_MIMIC`` follows its engine as the page's *Mimic
Mode* rows say. A capture cut at every octet rebuilds as captured. Every octet string here is built
by hand.

"""

import ipaddress
import itertools
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, obj, rsvp

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An EXPLICIT_ROUTE of a loose IPv4 prefix 192.0.2.0/24, a strict IPv6 prefix 2001:db8::/32, AS
#: 65000 and an Unnumbered Interface ID (RFC 3477), which RFC 3209 gives no format.
ERO = obj(20, 1, bytes((0x81, 8, 192, 0, 2, 0, 24, 0)) + bytes((2, 20)) + ipaddress.ip_address('2001:db8::').packed
          + bytes((32, 0)) + bytes((32, 4)) + struct.pack('!H', 65000) + bytes((4, 12)) + bytes(10))
#: A RECORD_ROUTE of IPv4 192.0.2.1 with local protection available, IPv6 2001:db8::1 with it in
#: use, a global Label of C-Type 1 and label 17, and a Label of C-Type 2 (RFC 3473).
RRO = obj(21, 1, bytes((1, 8, 192, 0, 2, 1, 32, 0x01)) + bytes((2, 20)) + ipaddress.ip_address('2001:db8::1').packed
          + bytes((128, 0x02)) + bytes((3, 8, 0x01, 1)) + struct.pack('!I', 17) + bytes((3, 8, 0, 2, 1, 2, 3, 4)))
#: A SESSION_ATTRIBUTE of C-Type 7, priorities 7 and 0, label recording and SE Style desired, named
#: "lsp-1".
SA7 = obj(207, 7, bytes((7, 0, 0x06, 5)) + b'lsp-1\x00\x00\x00')
#: A SESSION_ATTRIBUTE of C-Type 1, affinities 1, 2 and 3, local protection desired, a reserved bit
#: set, named "abcd".
SA1 = obj(207, 1, struct.pack('!III', 1, 2, 3) + bytes((3, 3, 0x09, 4)) + b'abcd')
#: A Path message of each.
MESSAGE = rsvp(1, SESSION, HOP, ERO, RRO, SA7, SA1)


class TestRouteObjects(unittest.TestCase):
    """The layouts, the rules, the mimics and the cuts."""

    @staticmethod
    def _parse(octets: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        return RSVP(octets, len(octets))

    def test_each_layout_reads_its_fields(self) -> None:
        """A parse gives the RFC's field values, and rebuilds byte-exactly."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        with collect_protocol_warnings() as messages:
            layer = self._parse(MESSAGE)
        self.assertEqual(messages, [])
        ero, rro, sa7, sa1 = (item.contents for item in layer.info.body[2:])
        prefix, prefix6, as_, other = ero.subobjects
        self.assertEqual((prefix.loose, prefix.type, prefix.address, prefix.prefix_length),
                         (True, 1, ipaddress.ip_address('192.0.2.0'), 24))
        self.assertEqual((prefix6.loose, prefix6.type, prefix6.prefix_length), (False, 2, 32))
        self.assertEqual((as_.type, as_.length, as_.as_number), (32, 4, 65000))
        self.assertEqual((type(other).__name__, other.type, other.contents), ('ExplicitSubobject', 4, bytes(10)))
        ipv4, ipv6, label, label2 = rro.subobjects
        self.assertEqual((ipv4.address, ipv4.prefix_length, ipv4.local_protection_available,
                          ipv4.local_protection_in_use), (ipaddress.ip_address('192.0.2.1'), 32, True, False))
        self.assertEqual((ipv6.prefix_length, ipv6.local_protection_in_use), (128, True))
        self.assertEqual((label.global_label, label.c_type, label.contents.label), (True, 1, 17))
        self.assertEqual((label2.c_type, label2.contents), (2, bytes((1, 2, 3, 4))))
        self.assertEqual((sa7.setup_priority, sa7.holding_priority, sa7.local_protection, sa7.label_recording,
                          sa7.se_style, sa7.name), (7, 0, False, True, True, b'lsp-1'))
        self.assertEqual((sa1.exclude_any, sa1.include_any, sa1.include_all, sa1.local_protection,
                          sa1.label_recording, sa1.se_style, sa1.reserved, sa1.name), (1, 2, 3, True, False, False, 1, b'abcd'))
        self.assertEqual(RSVP.from_data(layer.info).data, MESSAGE)
        with collect_protocol_warnings() as messages:
            label = self._parse(rsvp(1, SESSION, HOP, obj(21, 1, bytes((3, 12, 0, 2)) + bytes(8)))).info.body[2]
        self.assertEqual((messages, type(label.contents.subobjects[0]).__name__, label.contents.subobjects[0].contents),
                         ([], 'LabelSubobject', bytes(8)))

    def test_a_cut_at_every_octet_rebuilds_as_captured(self) -> None:
        """At every octet past the header, the cut message rebuilds as captured."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        for size in range(8, len(MESSAGE)):
            with self.subTest(size=size), collect_protocol_warnings():
                info = self._parse(MESSAGE[:size]).info
                self.assertEqual(RSVP.from_data(info).data, MESSAGE[:size])
                self.assertEqual(RSVP.from_data(info).info, info)

    def test_contents_breaking_the_format_are_kept_as_octets(self) -> None:
        """Each warns on a parse, rebuilds byte-exactly, and is refused on a construction."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            (obj(20, 1), '[Class-Num 20] no subobject'),
            (obj(21, 1, bytes((1, 0, 0, 0))), '[Class-Num 21] invalid subobject length at octet 0'),
            (obj(20, 1, bytes((32, 1, 0, 0))), '[Class-Num 20] invalid subobject length at octet 0'),
            (obj(20, 1, bytes((1, 12, 0, 0, 0, 0, 0, 0))), '[Class-Num 20] invalid subobject length at octet 0'),
            (obj(207, 7, bytes((0, 0, 0, 9)) + b'abcd'), '[Class-Num 207] invalid length: 12'),
            (obj(207, 1, bytes(12)), '[Class-Num 207] invalid length: 16'),
        )
        for item, message in cases:
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(item=item.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(octets)
                self.assertEqual(messages, [f'RSVP: {message}'])
                self.assertEqual(layer.info.body[2].contents, item[4:])
                with collect_protocol_warnings():
                    self.assertEqual(RSVP.from_data(layer.info).data, octets)
                escaped = message.replace('[', r'\[')
                with self.assertRaisesRegex(ProtocolError, rf'^RSVP: {escaped}'):
                    RSVP.from_fields(type=1, body=octets[8:])

    def test_a_subobject_breaking_its_length_is_kept_as_octets(self) -> None:
        """A Length below 4, not a multiple of 4, or not its Type's, warns and keeps the subobject as octets."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        cases = (
            (20, bytes((0x81, 2, 0x81, 2, 32, 4, 0, 1)), 1, 'ExplicitSubobject',
             '[Class-Num 20] subobject 1 invalid length: 2'),
            (20, bytes((32, 8)) + bytes(6), 32, 'ExplicitSubobject', '[Class-Num 20] subobject 32 invalid length: 8'),
            (21, bytes((2, 8)) + bytes(6), 2, 'RecordSubobject', '[Class-Num 21] subobject 2 invalid length: 8'),
            (21, bytes((3, 12, 0, 1)) + bytes(8), 3, 'RecordSubobject', '[Class-Num 21] subobject 3 invalid length: 12'),
            (21, bytes((9, 6)) + bytes(4) + bytes((9, 2)), 9, 'RecordSubobject',
             '[Class-Num 21] subobject 9 invalid length: 6'),
            (21, bytes((3, 2, 3, 2)), 3, 'RecordSubobject', '[Class-Num 21] subobject 3 invalid length: 2'),
            (21, bytes((3, 4, 0, 1)), 3, 'RecordSubobject', '[Class-Num 21] subobject 3 invalid length: 4'),
        )
        for class_num, contents, type_, model, message in cases:
            octets = rsvp(1, SESSION, HOP, obj(class_num, 1, contents))
            with self.subTest(contents=contents.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(octets)
                self.assertEqual(messages[:1], [f'RSVP: {message}'])
                first = layer.info.body[2].contents.subobjects[0]
                self.assertEqual((type(first).__name__, first.type), (model, type_))
                with collect_protocol_warnings():
                    self.assertEqual(RSVP.from_data(layer.info).data, octets)

    def test_other_c_types_stay_octets(self) -> None:
        """A route and a SESSION_ATTRIBUTE of C-Type 2 keep their contents as octets, and build from none."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        for class_num, c_type in itertools.product((20, 21, 207), (2, 3, 4)):
            item = obj(class_num, c_type, bytes((1, 8, 192, 0, 2, 0, 24, 0)))
            with self.subTest(class_num=class_num, c_type=c_type):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(rsvp(1, SESSION, HOP, item))
                self.assertEqual((messages, layer.info.body[2].contents), ([], item[4:]))
        for class_num, contents in ((20, {'subobjects': []}), (207, {'name': b'lsp'})):
            with self.subTest(class_num=class_num), self.assertRaises(ProtocolError):
                RSVP.from_fields(type=1, body=[{'class_num': class_num, 'c_type': 2, 'contents': contents}])

    def test_session_name_padding_is_kept_and_checked(self) -> None:
        """Padding past the least reads silently, and other than NULL warns; each rebuilds byte-exactly."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        for contents, padding, expected in (
            (bytes((0, 0, 0, 5)) + b'lsp-1' + bytes(7), bytes(7), []),
            (bytes((0, 0, 0, 1)) + b'a\x00\x00\x01', b'\x00\x00\x01',
             ["RSVP: [Class-Num 207] Session Name: invalid padding: b'\\x00\\x00\\x01', not zeros"]),
        ):
            octets = rsvp(1, SESSION, HOP, obj(207, 7, contents))
            with self.subTest(contents=contents.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(octets)
                self.assertEqual(messages, expected)
                self.assertEqual(layer.info.body[2].contents.padding, padding)
                with collect_protocol_warnings():
                    self.assertEqual(RSVP.from_data(layer.info).data, octets)
        built = RSVP.from_fields(type=1, body=[{'class_num': 207, 'c_type': 7, 'contents': {'name': b'lsp'}}])
        self.assertEqual(built.data[8:], obj(207, 7, bytes((0, 0, 0, 3)) + b'lsp\x00'))
        for padding, error in ((b'\x00\x00\x01', 'invalid padding: '), (3, 'invalid padding: 3$')):
            with self.subTest(padding=padding), self.assertRaisesRegex(ProtocolError, error):
                RSVP.from_fields(type=1, body=[{'class_num': 207, 'c_type': 7,
                                                'contents': {'name': b'a', 'padding': padding}}])

    def test_a_session_name_holding_a_nul_warns_and_builds(self) -> None:
        """A construction warns of it under ``wireshark`` alone, as RFC 3209 gives the name no rule, and builds."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        warned = ["RSVP: [Class-Num 207] Session Name holds a NUL: b'a\\x00b'"]
        for value, expected in ((None, []), ('wireshark', warned), ('scapy', [])):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    built = RSVP.from_fields(type=1, body=[{'class_num': 207, 'c_type': 7,
                                                            'contents': {'name': b'a\x00b'}}])
                self.assertEqual(messages, expected)
                self.assertEqual(built.data[8:], obj(207, 7, bytes((0, 0, 0, 3)) + b'a\x00b\x00'))

    def test_a_priority_past_seven_is_read_on(self) -> None:
        """It warns on a parse and a rebuild, and is refused on a construction."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        octets = rsvp(1, SESSION, HOP, obj(207, 7, bytes((8, 0, 0, 0))))
        with collect_protocol_warnings() as messages:
            layer = self._parse(octets)
        self.assertEqual(messages, ['RSVP: [Class-Num 207] priority past 7: 8, 0'])
        self.assertEqual(layer.info.body[2].contents.setup_priority, 8)
        with collect_protocol_warnings() as messages:
            self.assertEqual(RSVP.from_data(layer.info).data, octets)
        self.assertEqual(messages, ['RSVP: [Class-Num 207] priority past 7: 8, 0'])
        with self.assertRaisesRegex(ProtocolError, r'priority past 7'):
            RSVP.from_fields(type=1, body=[{'class_num': 207, 'c_type': 7, 'contents': {'holding_priority': 9}}])

    def test_each_mimic_follows_its_engine(self) -> None:
        """Wireshark refuses a route it reads past the message, flags a Length below 1, and reads the rest on."""
        from pcapkit.utilities.exceptions import ProtocolError

        after = obj(5, 1, bytes(4)) * 3
        cases = (
            (obj(20, 1), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(21, 1, bytes((1, 0, 0, 0))), b'', ('warn', 'refuse', 'warn', 'accept')),
            (obj(21, 1, bytes((1, 0, 0, 0))), after, ('warn', 'warn', 'warn', 'accept')),
            (obj(20, 1, bytes((1, 6, 0, 0, 0, 0, 0x81, 2))), b'', ('warn', 'refuse', 'warn', 'accept')),
            (obj(20, 1, bytes((5, 1, 9, 9, 9, 9, 9, 9))), after, ('warn', 'accept', 'warn', 'accept')),
            (obj(21, 1, bytes((3, 4, 0, 1))), b'', ('warn', 'refuse', 'warn', 'accept')),
            (obj(21, 1, bytes((3, 4, 0, 1))), after, ('warn', 'accept', 'warn', 'accept')),
            (obj(20, 1, bytes((32, 8)) + bytes(6)), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(207, 7, bytes((8, 0, 0, 0))), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(207, 7, bytes((0, 0, 0, 3)) + b'a\x00b\x00'), b'', ('accept', 'warn', 'accept', 'accept')),
            (obj(207, 7, bytes((0, 0, 0, 1)) + b'a\x00\x00\x01'), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(207, 7, bytes((0, 0, 0, 9)) + b'abcd'), after, ('warn', 'warn', 'warn', 'accept')),
            (obj(207, 7, bytes((0, 0, 0, 5)) + b'abcd'), after, ('warn', 'accept', 'warn', 'accept')),
        )
        for item, tail, verdicts in cases:
            octets = rsvp(1, SESSION, HOP, item, tail)
            for value, verdict in zip(VALUES, verdicts):
                with self.subTest(item=item.hex(), tail=bool(tail), mimic=value), mimic(value):
                    if verdict == 'refuse':
                        with collect_protocol_warnings(), self.assertRaises(ProtocolError):
                            self._parse(octets)
                        continue
                    with collect_protocol_warnings() as messages:
                        self._parse(octets)
                    self.assertEqual(bool(messages), verdict == 'warn')

    def test_make_takes_each_form_and_refuses_the_rest(self) -> None:
        """A model of the other object's, a bad name or label, and an unknown key are refused."""
        from pcapkit.protocols.application.rsvp.data import ASSubobject, IPAddressSubobject
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        subobject = IPAddressSubobject(type=1, length=8, address=ipaddress.ip_address('192.0.2.1'), prefix_length=32,
                                       local_protection_available=False, local_protection_in_use=False, reserved=0)
        built = RSVP.from_fields(type=1, body=[
            {'class_num': 21, 'contents': {'subobjects': [subobject]}},
            {'class_num': 20, 'contents': {'subobjects': [
                ASSubobject(loose=True, type=32, length=4, as_number=1), {'type': 3, 'contents': b'\x00\x01'},
                {'type': 1, 'contents': bytes(6)}]}},
        ])
        self.assertEqual(built.data[8:], obj(21, 1, bytes((1, 8, 192, 0, 2, 1, 32, 0)))
                         + obj(20, 1, bytes((0xA0, 4, 0, 1, 3, 4, 0, 1, 1, 8)) + bytes(6)))
        for contents, error in (
            ({'subobjects': [subobject]}, ProtocolError),
            ({'subobjects': [{'type': 1, 'flags': 1}]}, UnexpectedKeyword),
            ({'subobjects': b'\x01'}, ProtocolError),
            ({'subobjects': [{'type': 1, 'length': 9}]}, ProtocolError),
            ({'subobjects': [{'type': 9, 'contents': 2}]}, ProtocolError),
        ):
            with self.subTest(contents=contents), self.assertRaises(error):
                RSVP.from_fields(type=1, body=[{'class_num': 20, 'contents': contents}])
        for contents in ({'name': 'lsp'}, {'exclude_any': 1}):
            with self.subTest(contents=contents), self.assertRaises((ProtocolError, UnexpectedKeyword)):
                RSVP.from_fields(type=1, body=[{'class_num': 207, 'c_type': 7, 'contents': contents}])
        with self.assertRaises(ProtocolError):
            RSVP.from_fields(type=1, body=[{'class_num': 21, 'contents': {'subobjects': [
                {'type': 3, 'c_type': 2, 'contents': 5}]}}])
        for subobjects, message in ((b'\x01', r'invalid \[Class-Num 20\] subobjects: '),
                                    ({'type': 1}, r'invalid \[Class-Num 20\] subobjects: '),
                                    ([1], r'\[Class-Num 20\] invalid subobject: 1$')):
            with self.subTest(subobjects=subobjects), self.assertRaisesRegex(ProtocolError, message):
                RSVP.from_fields(type=1, body=[{'class_num': 20, 'contents': {'subobjects': subobjects}}])
        built = RSVP.from_fields(type=1, body=[{'class_num': 21, 'contents': {'subobjects': [
            {'type': 1, 'address': '192.0.2.1', 'local_protection_in_use': True, 'reserved': 1}]}}])
        self.assertEqual(built.data[8:], obj(21, 1, bytes((1, 8, 192, 0, 2, 1, 32, 0x06))))
        model = self._parse(MESSAGE).info.body[4].contents
        with self.assertRaisesRegex(ProtocolError, r'invalid contents for C-Type 1: SessionAttribute'):
            RSVP.from_fields(type=1, body=[{'class_num': 207, 'c_type': 1, 'contents': model}])

    def test_a_route_read_directly_has_no_octets_after_it(self) -> None:
        """:meth:`RSVP.read` starts a message with none after an object, so a route reads on its own."""
        from pcapkit.const.rsvp.class_num import ClassNum

        layer = self._parse(rsvp(1))
        # pylint: disable=protected-access
        self.assertEqual(layer._rsvp_after, (0, 0))
        route = layer._read_obj_route(ClassNum.EXPLICIT_ROUTE, 1, bytes((1, 8, 10, 0, 0, 1, 32, 0)))
        self.assertEqual(str(route.subobjects[0].address), '10.0.0.1')

    def test_the_size_a_cut_leaves_is_the_least_each_reader_takes(self) -> None:
        """:meth:`RSVP._rsvp_fits` takes a route of a subobject or more, and a SESSION_ATTRIBUTE of its fixed fields."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.mimic import _mimic_rsvp_contents

        layer = self._parse(MESSAGE)
        # pylint: disable=protected-access
        for class_num, c_type, size, fits in ((ClassNum.EXPLICIT_ROUTE, 1, 0, False), (ClassNum.ROUTE_RECORD, 1, 1, True),
                                              (ClassNum.SESSION_ATTRIBUTE, 7, 3, False),
                                              (ClassNum.SESSION_ATTRIBUTE, 7, 4, True),
                                              (ClassNum.SESSION_ATTRIBUTE, 1, 15, False),
                                              (ClassNum.SESSION_ATTRIBUTE, 1, 16, True),
                                              (ClassNum.EXPLICIT_ROUTE, 2, 0, True)):
            with self.subTest(class_num=class_num, c_type=c_type, size=size):
                self.assertIs(layer._rsvp_fits(class_num, c_type, size), fits)
        self.assertEqual(_mimic_rsvp_contents(ClassNum.EXPLICIT_ROUTE, 1, 0, 0, 0), 'accept')
        for class_num, size, octets, captured, wire, verdict in (
                (ClassNum.ROUTE_RECORD, 4, bytes((1, 0, 0, 0)), 0, 0, 'refuse'),
                (ClassNum.ROUTE_RECORD, 4, bytes((1, 0, 0, 0)) + bytes(8), 8, 8, None),
                (ClassNum.ROUTE_RECORD, 4, bytes((1, 0, 0, 0)) + bytes(2), 2, 8, None),
                (ClassNum.ROUTE_RECORD, 4, bytes((3, 8, 0, 1)) + bytes(3), 3, 4, None),
                (ClassNum.EXPLICIT_ROUTE, 8, bytes((32, 1, 9, 9, 9, 9, 9, 9)), 0, 0, 'accept'),
                (ClassNum.EXPLICIT_ROUTE, 4, bytes((32, 3, 0, 32)), 0, 0, 'refuse'),
                (ClassNum.EXPLICIT_ROUTE, 4, bytes((32, 3, 0, 32, 4, 0, 0, 0)), 4, 4, 'accept'),
                (ClassNum.EXPLICIT_ROUTE, 4, bytes((0x81, 4, 0, 0)), 0, 0, 'refuse'),
                (ClassNum.ROUTE_RECORD, 4, bytes((32, 4, 0, 0)), 0, 0, 'accept'),
                (ClassNum.ROUTE_RECORD, 4, bytes((64, 4, 0, 0)), 0, 0, 'accept'),
                (ClassNum.EXPLICIT_ROUTE, 4, bytes((9, 2, 9, 2)), 0, 0, 'refuse'),
        ):
            with self.subTest(octets=octets.hex(), captured=captured, wire=wire):
                self.assertEqual(_mimic_rsvp_contents(class_num, 1, size, captured, wire, octets), verdict)
        self.assertEqual(_mimic_rsvp_contents(ClassNum.SESSION_ATTRIBUTE, 7, 0, 8, 8), 'accept')
        self.assertEqual(_mimic_rsvp_contents(ClassNum.SESSION_ATTRIBUTE, 1, 4, 0, 0), 'refuse')
        self.assertEqual(_mimic_rsvp_contents(ClassNum.SESSION_ATTRIBUTE, 1, 15, 0, 0), 'refuse')
        self.assertIsNone(_mimic_rsvp_contents(ClassNum.SESSION_ATTRIBUTE, 7, 0, 0, 3))


if __name__ == '__main__':
    unittest.main()
