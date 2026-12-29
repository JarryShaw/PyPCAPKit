# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP's POLICY_DATA object.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` decodes a POLICY_DATA of C-Type 1 as its
Data Offset, Reserved field, Option List of RSVP objects and Policy Element List (:rfc:`2750`
sections 3.1 and 3.3). A Reserved field not zero, an option other than the objects RFC 2750
section 3.2 describes, a POLICY_DATA one kept as octets so that options never nest, and both a
FILTER_SPEC and a SCOPE, are read on; contents a Data Offset, an option or an element cannot frame
keep their octets. Each warns on a
parse and a rebuild and is refused on a fresh construction, and each value of ``PCAPKIT_MIMIC``
follows its engine as the page's *Mimic Mode* rows say, measured with tshark 5.0.1 and Scapy
2.8.0. A capture cut at every octet rebuilds as captured. Every octet string here is built by hand.

"""

import itertools
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.protocols.application.test_rsvp_integrity_objects_2985_unit import INTEGRITY
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, TIME_VALUES, obj, rsvp

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def element(p_type: int, information: bytes, length: 'int | None' = None) -> bytes:
    """A policy element: Length, P-Type and policy information (RFC 2750 section 3.3)."""
    return struct.pack('!HH', 4 + len(information) if length is None else length, p_type) + information


def policy(options: bytes = b'', elements: bytes = b'', offset: 'int | None' = None, reserved: int = 0) -> bytes:
    """POLICY_DATA contents of C-Type 1, the Data Offset by default that of ``elements``."""
    return struct.pack('!HH', 8 + len(options) if offset is None else offset, reserved) + options + elements


def nested(depth: int) -> bytes:
    """POLICY_DATA contents whose option is a POLICY_DATA, ``depth`` deep."""
    contents = policy()
    for _ in range(depth):
        contents = policy(obj(14, 1, contents))
    return contents


ELEMENTS = element(1, bytes(8)) + element(2, b'user') + element(0xC000, b'')
POLICY = obj(14, 1, policy(HOP + INTEGRITY, ELEMENTS))
MESSAGE = rsvp(1, SESSION, HOP, POLICY, TIME_VALUES)
NESTED = '[Class-Num 14] invalid option at octet 8: [Class-Num 14]'
FILTER = obj(10, 1, bytes((192, 0, 2, 1)) + bytes(2) + struct.pack('!H', 4000))
SCOPE = obj(7, 1, bytes((192, 0, 2, 1)))

#: Each rule's contents, warnings, and whether they are decoded: rules read on, then structures.
RULES = (
    (policy(SESSION), ('[Class-Num 14] invalid option at octet 8: [Class-Num 1]',), True),
    (policy(reserved=0x0102), ('[Class-Num 14] Reserved not zero: 0x0102',), True),
    (policy(FILTER + SCOPE), ('[Class-Num 14] invalid options: a FILTER_SPEC and a SCOPE',), True),
    (nested(1), (NESTED,), True),
    (nested(1000), (NESTED,), True),
    # NOTE: An option whose Length is not a multiple of 4 warns by itself, as its Data Offset need not.
    (policy(b'\x00\x06\x03\x01\x00\x00', element(1, b'ab'), offset=14),
     ('[Class-Num 3] invalid length: 6, not a multiple of 4', '[Class-Num 3] invalid length: 6'), True),
    (policy(offset=4), ('[Class-Num 14] invalid Data Offset: 4',), False),
    (policy(offset=7), ('[Class-Num 14] invalid Data Offset: 7',), False),
    (policy(offset=16), ('[Class-Num 14] invalid Data Offset: 16',), False),
    (policy(HOP, offset=12), ('[Class-Num 14] invalid option length at octet 8',), False),
    (policy(HOP[:2] + b'\x00\x00', offset=12), ('[Class-Num 14] invalid option length at octet 8',), False),
    (policy(b'\x00\x08\x03\x01', offset=12) + bytes(4), ('[Class-Num 14] invalid option length at octet 8',), False),
    (policy(elements=element(1, b'', length=2)), ('[Class-Num 14] invalid policy element length at octet 8',), False),
    (policy(elements=element(1, b'abcd', length=12)), ('[Class-Num 14] invalid policy element length at octet 8',),
     False),
    (policy(elements=element(1, b'a') + b'\x00\x08\x00'), ('[Class-Num 14] invalid policy element length at octet 13',),
     False),
    (b'\x00\x08', ('[Class-Num 14] invalid length: 6, not a multiple of 4', '[Class-Num 14] invalid length: 6'), False),
)


class TestPolicyData(unittest.TestCase):
    """The layout, the rules, the mimics and the cuts."""

    @staticmethod
    def _parse(octets: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        return RSVP(octets, len(octets))

    def _verdict(self, octets: bytes) -> str:
        """How the mimic in force takes ``octets``: ``'refuse'``, ``'warn'`` or ``'accept'``."""
        from pcapkit.utilities.exceptions import ProtocolError

        with collect_protocol_warnings() as messages:
            try:
                self._parse(octets)
            except ProtocolError:
                return 'refuse'
        return 'warn' if messages else 'accept'

    def test_the_layout_reads_its_fields(self) -> None:
        """RFC 2750 sections 3.1 and 3.3: a parse gives the fields, and rebuilds and constructs byte-exactly."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.p_type import PType
        from pcapkit.const.rsvp.policy_data_c_type import PolicyDataCType
        from pcapkit.protocols.application.rsvp import Data_PolicyData, Data_PolicyElement
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(MESSAGE)
                self.assertEqual(messages, [])
                item = layer.info.body[2]
                self.assertIs(item.c_type, PolicyDataCType.Type_1_policy_data)
                self.assertIsInstance(item.contents, Data_PolicyData)
                self.assertEqual((item.contents.data_offset, item.contents.reserved), (8 + 12 + 36, 0))
                self.assertEqual([(option.class_num, option.length) for option in item.contents.options],
                                 [(ClassNum.RSVP_HOP, 12), (ClassNum.INTEGRITY, 36)])
                self.assertEqual(item.contents.options[1].contents.digest, bytes(range(16)))
                self.assertTrue(all(isinstance(entry, Data_PolicyElement) for entry in item.contents.elements))
                self.assertEqual([tuple(entry.values()) for entry in item.contents.elements],
                                 [(12, PType.PREEMPTION_PRI, bytes(8)), (8, PType.AUTH_USER, b'user'), (4, 0xC000, b'')])
                self.assertEqual(item.contents.elements[2].p_type.name, 'Unassigned')
                self.assertEqual(RSVP.from_data(layer.info).data, MESSAGE)
                self.assertEqual(RSVP.from_fields(type=1, body=layer.info.body).data[8:], MESSAGE[8:])
                self.assertEqual(RSVP.from_fields(type=1, body=MESSAGE[8:]).data[8:], MESSAGE[8:])
        # NOTE: No option and no element, and options alone, each frame.
        for contents in (policy(), policy(TIME_VALUES), policy(FILTER + FILTER), policy(SCOPE),
                         policy(elements=element(7, b'1234'))):
            with self.subTest(contents=contents.hex()), collect_protocol_warnings() as messages:
                parsed = self._parse(rsvp(1, SESSION, HOP, obj(14, 1, contents))).info.body[2].contents
            self.assertEqual((messages, parsed.data_offset), ([], int.from_bytes(contents[:2], 'big')))

    def test_each_rule_warns_and_construction_refuses(self) -> None:
        """Each rule warns on a parse and a rebuild, a structure keeps its octets, and a construction refuses."""
        from pcapkit.protocols.application.rsvp import Data_PolicyData
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        for contents, warnings_, decoded in RULES:
            octets = rsvp(1, SESSION, HOP, obj(14, 1, contents), TIME_VALUES)
            with self.subTest(contents=contents.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(octets)
                self.assertEqual(messages, [f'RSVP: {warning}' for warning in warnings_])
                parsed = layer.info.body[2].contents
                if decoded:
                    self.assertIsInstance(parsed, Data_PolicyData)
                else:
                    self.assertEqual(parsed, contents)
                with collect_protocol_warnings() as messages:
                    self.assertEqual(RSVP.from_data(layer.info).data, octets)
                self.assertEqual(messages, [f'RSVP: {warning}' for warning in warnings_])
                escaped = warnings_[0].replace('[', r'\[')
                with self.assertRaisesRegex(ProtocolError, rf'^RSVP: {escaped}$'):
                    RSVP.from_fields(type=1, body=octets[8:])

    def test_each_mimic_follows_its_engine(self) -> None:
        """As tshark 5.0.1 and Scapy 2.8.0 read each, measured: unset, ``wireshark``, ``dpkt``, ``scapy``."""
        for (contents, _, _), (index, value) in itertools.product(RULES[:-1], enumerate(VALUES)):
            octets = rsvp(1, SESSION, HOP, obj(14, 1, contents))
            with self.subTest(contents=contents.hex(), mimic=value), mimic(value):
                self.assertEqual(self._verdict(octets), ('warn', 'accept', 'warn', 'accept')[index])

    def test_a_cut_at_every_octet_rebuilds_as_captured(self) -> None:
        """At every octet past the header, the cut message rebuilds as captured under each mimic."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.mimic import _mimic_rsvp_contents
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        # NOTE: A cut one is sized as whole one is: by the 4 octets ahead of its Option List, at least.
        layer = self._parse(MESSAGE)
        for c_type, size in itertools.product((1, 2), range(9)):
            with self.subTest(c_type=c_type, size=size):
                self.assertIs(layer._rsvp_fits(ClassNum.POLICY_DATA, c_type, size),  # pylint: disable=protected-access
                              c_type != 1 or size >= 4)
        # NOTE: tshark 5.0.1 reads the contents as data, so under wireshark only a cut inside them stays a short read.
        for captured in (-1, 0, 4):
            with self.subTest(captured=captured):
                self.assertEqual(_mimic_rsvp_contents(ClassNum.POLICY_DATA, 1, 8, captured, 8),  # pylint: disable=protected-access
                                 None if captured < 0 else 'accept')
        broken = rsvp(1, SESSION, HOP, obj(14, 1, policy(SESSION)), obj(14, 1, nested(2)), obj(14, 1, policy(offset=16)))
        for message, value in itertools.product((MESSAGE, broken), VALUES):
            for size in range(8, len(message)):
                with self.subTest(message=message.hex(), mimic=value, size=size), mimic(value), \
                        collect_protocol_warnings():
                    info = self._parse(message[:size]).info
                    self.assertEqual(RSVP.from_data(info).data, message[:size])
                    self.assertEqual(RSVP.from_data(info).info, info)

    def test_other_c_types_stay_octets_under_each_mimic(self) -> None:
        """RFC 2750 gives C-Type 1 alone a format, so another one's contents are kept, silently."""
        for item, value in itertools.product((obj(14, 2, policy()), obj(14, 2), obj(14, 0, bytes(4))), VALUES):
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(item=item.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                contents = self._parse(octets).info.body[2].contents
            self.assertEqual((messages, contents), ([], item[4:]))

    def test_construction_checks_each_field(self) -> None:
        """``make`` builds the defaults, and refuses a field that does not fit or frame what it holds."""
        from pcapkit.protocols.application.rsvp import Data_PolicyElement
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        def build(**contents: object) -> bytes:
            return RSVP.from_fields(type=1, body=({'class_num': 14, 'contents': contents},)).data[8:]

        self.assertEqual(build(), obj(14, 1, policy()))
        self.assertEqual(build(options=({'class_num': 3, 'contents': {'address': '192.0.2.1', 'lih': 7}},),
                               elements=({'p_type': 1, 'information': bytes(8)},
                                         Data_PolicyElement(length=8, p_type=2, information=b'user'))),
                         obj(14, 1, policy(HOP, element(1, bytes(8)) + element(2, b'user'))))
        cases = (
            ({'options': b'\x00'}, ProtocolError, r'invalid \[Class-Num 14\] options'),
            ({'elements': {'p_type': 1}}, ProtocolError, r'invalid \[Class-Num 14\] elements'),
            ({'elements': (b'\x00\x04\x00\x01',)}, ProtocolError, 'invalid policy element'),
            ({'elements': ({'p_type': 1, 'value': 1},)}, UnexpectedKeyword, 'value'),
            ({'elements': ({'information': 'text'},)}, ProtocolError, 'invalid policy information'),
            ({'elements': ({'length': 8},)}, ProtocolError, 'invalid policy element length: 8, where the element is 4'),
            ({'elements': ({'p_type': 0x10000},)}, ProtocolError, 'p_type'),
            ({'data_offset': 12}, ProtocolError, 'invalid Data Offset: 12, where the Policy Element List is at octet 8'),
            ({'reserved': 0x10000}, ProtocolError, 'reserved'),
            ({'options': (b'\x00',)}, ProtocolError, 'invalid object'),
            ({'options': ({'class_num': 1, 'contents': SESSION[4:]},)}, ProtocolError,
             r'invalid option at octet 8: \[Class-Num 1\]$'),
            ({'options': ({'class_num': 14, 'contents': {}},)}, ProtocolError, r'invalid option: \[Class-Num 14\]$'),
            ({'options': ({'class_num': 14, 'contents': policy()},)}, ProtocolError, r'invalid option: \[Class-Num 14\]$'),
            ({'options': ({'class_num': 10, 'contents': FILTER[4:]}, {'class_num': 7, 'contents': SCOPE[4:]})},
             ProtocolError, r'invalid options: a FILTER_SPEC and a SCOPE$'),
        )
        for contents, error, pattern in cases:
            with self.subTest(contents=contents), self.assertRaisesRegex(error, pattern):
                build(**contents)

    def test_a_policy_data_option_keeps_its_octets(self) -> None:
        """A POLICY_DATA option, 1000 deep, keeps its contents as octets under each mimic, so nothing recurses."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        octets = rsvp(1, SESSION, HOP, obj(14, 1, nested(1000)), TIME_VALUES)
        # NOTE: The outermost POLICY_DATA option of a mapping is refused before it is made.
        deep: 'dict[str, object]' = {}
        for _ in range(1000):
            deep = {'options': ({'class_num': 14, 'contents': deep},)}
        for index, value in enumerate(VALUES):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(octets)
                    rebuilt = RSVP.from_data(layer.info).data
                option = layer.info.body[2].contents.options[0]
                self.assertEqual((option.class_num, option.contents, rebuilt), (14, nested(999), octets))
                self.assertEqual(messages, [f'RSVP: {NESTED}'] * 2 if index in (0, 2) else [])
                with self.assertRaisesRegex(ProtocolError, r'invalid option: \[Class-Num 14\]$'):
                    RSVP.from_fields(type=1, body=({'class_num': 14, 'contents': deep},))
                if index in (0, 2):
                    with self.assertRaisesRegex(ProtocolError, rf'^RSVP: {NESTED.replace("[", chr(92) + "[")}$'):
                        RSVP.from_fields(type=1, body=octets[8:])
                    with self.assertRaisesRegex(ProtocolError, r'invalid option: \[Class-Num 14\]$'):
                        RSVP.from_fields(type=1, body=layer.info.body)
                else:
                    self.assertEqual(RSVP.from_fields(type=1, body=layer.info.body).data[8:], octets[8:])
        with self.assertRaisesRegex(ProtocolError, r'no format for C-Type 2'):
            RSVP.from_fields(type=1, body=({'class_num': 14, 'c_type': 2, 'contents': {}},))


if __name__ == '__main__':
    unittest.main()
