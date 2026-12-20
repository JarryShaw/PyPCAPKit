# -*- coding: utf-8 -*-
"""GitHub issue #4057: the ss, u and r bits of an RSVP ERROR_SPEC's Error Value, and code 31's.

RFC 2205 appendix B lays out the Error Value of Error Codes 1 and 12 as ``ssur cccc cccc cccc``
and of code 21 as ``ss00 cccc cccc cccc``. :class:`~pcapkit.protocols.application.rsvp.protocol.RSVP`
reads those bits apart, and the low 12 by the code's registry only where the RFC lists its
sub-codes, an ssur of 0000 or, for code 21, an ss of 00 (#2874), keeping them an :class:`int`
otherwise; code 31's Error Value is keyed by IANAItuProbableCause (RFC 4783). Every message
rebuilds byte-exactly, and a build takes the same fields, a member as its :class:`int` where
the registry does not apply. An ss of 01, a set r bit and, for code 21, a set u bit warn on a
parse and are refused on a construction, but under a mimic.
Every octet string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import importlib.util
import unittest

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.application.test_rsvp_error_codes_4051_unit import VENDOR_DEPS, error_spec
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, rsvp
from tests.vendor._crawler import make_crawler

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def build(**contents):  # type: ignore[no-untyped-def]
    """A ResvErr of an IPv4 ERROR_SPEC of Error Node 192.0.2.1 and ``contents``, built fresh."""
    from pcapkit.protocols.application.rsvp.protocol import RSVP

    return RSVP.from_fields(type=3, checksum=bytes(2), body=[
        {'class_num': 6, 'c_type': 1, 'contents': {'address': '192.0.2.1', **contents}},
    ])


class TestErrorValueBits(unittest.TestCase):
    """The ss, u and r bits of the Error Value of Error Codes 1, 12 and 21, on a parse and a build."""

    def _contents(self, code: int, value: int, *, warned: bool = False):  # type: ignore[no-untyped-def]
        """The contents of a ResvErr's ERROR_SPEC, once the message rebuilds byte-exactly."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        message = rsvp(3, SESSION, HOP, error_spec(code, value))
        with collect_protocol_warnings() as messages:
            packet = RSVP(message, len(message))
            for data in (packet.info, packet.info.to_dict()):
                rebuilt = RSVP.from_data(data)
                self.assertEqual(rebuilt.data.hex(), message.hex())
                self.assertEqual(rebuilt.info, packet.info)
        self.assertEqual(bool(messages), warned, messages)
        return packet.info.body[-1].contents

    def test_the_issues_values_read_with_their_bits(self) -> None:
        from pcapkit.const.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode as ACF
        from pcapkit.const.rsvp.traffic_control_error_sub_code import TrafficControlErrorSubCode as TCE
        from pcapkit.protocols.application.rsvp.data import SubCodeErrorSpec

        for code, value, bits in ((1, 0x0002, (0b00, False, False, ACF.Requested_bandwidth_unavailable)),
                                  (1, 0x8002, (0b10, False, False, 2)),
                                  (1, 0x2002, (0b00, True, False, 2)),
                                  (21, 0x0001, (0b00, False, False, TCE.Service_conflict)),
                                  (21, 0xC001, (0b11, False, False, 1)),
                                  (12, 0xA003, (0b10, True, False, 3))):
            with self.subTest(code=code, value=hex(value)):
                contents = self._contents(code, value)
                self.assertIsInstance(contents, SubCodeErrorSpec)
                self.assertEqual((contents.ss, contents.u, contents.r, contents.value), bits)
                self.assertIs(type(contents.value), type(bits[-1]))

    def test_code_31_reads_as_a_probable_cause(self) -> None:
        from pcapkit.const.rsvp.alarms_sub_code import AlarmsSubCode
        from pcapkit.protocols.application.rsvp.data import ErrorSpec

        for value, member in ((0x0001, AlarmsSubCode.aIS), (0x0400, AlarmsSubCode.other)):
            with self.subTest(value=value):
                contents = self._contents(31, value)
                self.assertIsInstance(contents, ErrorSpec)
                self.assertIs(contents.value, member)
        for value, name in ((0, 'Reserved'), (27, 'Reserved'), (100, 'Reserved'), (137, 'Reserved'),
                            (200, 'Reserved'), (167, 'Unassigned'), (0x8000, 'Unassigned')):
            with self.subTest(value=value):
                self.assertEqual((self._contents(31, value).value.name, int(AlarmsSubCode.get(value))), (name, value))

    def test_a_build_takes_the_bits(self) -> None:
        """A member of the registry packs as its :class:`int` where the bits leave it out, and parses back so."""
        from pcapkit.const.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode as ACF
        from pcapkit.const.rsvp.alarms_sub_code import AlarmsSubCode
        from pcapkit.const.rsvp.error_code import ErrorCode
        from pcapkit.const.rsvp.traffic_control_error_sub_code import TrafficControlErrorSubCode as TCE

        cases = (
            ({'code': 1, 'ss': 0b10, 'u': True, 'value': 2}, 0xA002, int),
            ({'code': ErrorCode.Traffic_Control_Error, 'value': TCE.Bad_Tspec_value}, 0x0004, TCE),
            ({'code': 21, 'ss': 0b11, 'value': 0xFFF}, 0xCFFF, int),
            ({'code': 12, 'u': 1, 'value': 3}, 0x2003, int),
            ({'code': 1, 'value': ACF.Requested_bandwidth_unavailable}, 0x0002, ACF),
            ({'code': 1, 'ss': 0b10, 'value': ACF.Requested_bandwidth_unavailable}, 0x8002, int),
            ({'code': 1, 'u': True, 'value': ACF.Requested_bandwidth_unavailable}, 0x2002, int),
            ({'code': 21, 'ss': 0b11, 'value': TCE.Service_conflict}, 0xC001, int),
            ({'code': 31, 'value': AlarmsSubCode.other}, 0x0400, AlarmsSubCode),
            ({'code': 31, 'value': 0xFFFF}, 0xFFFF, AlarmsSubCode),
        )
        for contents, value, kind in cases:
            with self.subTest(contents=contents), collect_protocol_warnings() as messages:
                made = build(**contents)
                self.assertEqual(made.data.hex(), rsvp(3, error_spec(int(contents['code']), value)).hex())
                self.assertIs(type(made.info.body[-1].contents.value), kind)
            self.assertEqual(messages, [])

    def test_a_build_refuses_what_its_fields_cannot_carry(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        for contents in ({'code': 1, 'ss': 4}, {'code': 1, 'u': 2}, {'code': 21, 'r': -1},
                         {'code': 1, 'value': 0x1000}, {'code': 1, 'ss': 0b10, 'value': 0x1000},
                         {'code': 1, 'value': 'Requested_bandwidth_unavailable'}, {'code': 31, 'value': 'aIS'},
                         {'code': 31, 'value': 0x10000}):
            with self.subTest(contents=contents), self.assertRaises(ProtocolError):
                build(**contents)
        for contents in ({'code': 24, 'ss': 0}, {'code': 31, 'u': False}):
            with self.subTest(contents=contents), self.assertRaises(UnexpectedKeyword):
                build(**contents)

    def test_a_value_breaking_the_layout_warns_and_is_refused(self) -> None:
        """An ss of 01, a set r bit, and a set u bit of code 21; a set u bit of code 1 is not one.

        Codes 1 and 12 keep such a sub-code an :class:`int`, as their ssur is not 0000, but code
        21 looks it up where its ss is 00 (#2874).

        """
        from pcapkit.const.rsvp.traffic_control_error_sub_code import TrafficControlErrorSubCode as TCE
        from pcapkit.utilities.exceptions import ProtocolError

        for code, value, contents, kind in ((1, 0x4002, {'ss': 0b01}, int), (1, 0x1002, {'r': True}, int),
                                            (12, 0x1003, {'r': True}, int), (21, 0x2001, {'u': True}, TCE),
                                            (21, 0x1001, {'r': True}, TCE)):
            with self.subTest(code=code, value=hex(value)):
                read = self._contents(code, value, warned=True)
                self.assertEqual((int(read.value), type(read.value)), (value & 0xFFF, kind))
                with self.assertRaises(ProtocolError):
                    build(code=code, value=value & 0xFFF, **contents)
                for engine in ('wireshark', 'scapy'):
                    with self.subTest(mimic=engine), mimic(engine):
                        self._contents(code, value)
                        self.assertEqual(build(code=code, value=value & 0xFFF, **contents).data.hex(),
                                         rsvp(3, error_spec(code, value)).hex())


@unittest.skipUnless(all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS),
                     f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class TestAlarmsCrawler(unittest.TestCase):
    """Code 31's crawler reads IANAItuProbableCause out of IANA-ITU-ALARM-TC-MIB."""

    #: An excerpt of ``ianaitualarmtc-mib``, as IANA serves it.
    MIB = '\r\n'.join((
        'IANA-ITU-ALARM-TC-MIB DEFINITIONS ::= BEGIN',
        '   IANAItuProbableCause ::= TEXTUAL-CONVENTION',
        '       DESCRIPTION',
        '           "ITU-T probable cause values. Probable cause value 0 is reserved for special purposes.',
        '            IANAItuProbableCause value of 0 is reserved for special',
        '            purposes and MUST NOT be assigned."',
        '       SYNTAX         INTEGER',
        '               {',
        '                aIS  (1),',
        '                routingFailure (26),',
        '    --Values 27-50 are reserved for communications alarm related',
        '    --probable causes',
        '                systemResourcesOverload (207 ),',
        '                other (1024)',
        '                }',
        '   IANAItuEventType ::= TEXTUAL-CONVENTION',
        '       SYNTAX         INTEGER',
        '              {',
        '              other (1),',
        '              }',
        '   END',
    ))

    def test_the_convention_is_read_with_its_reserved_blocks(self) -> None:
        from pcapkit.vendor.rsvp.alarms_sub_code import AlarmsSubCode

        vendor, data = make_crawler(AlarmsSubCode, self.MIB)
        enum, miss = vendor.process(data)
        self.assertEqual([entry.split('\n    ')[-1] for entry in enum],
                         ['aIS = 1', 'routingFailure = 26', 'systemResourcesOverload = 207', 'other = 1024'])
        self.assertEqual(miss, [
            'if 0 <= value <= 0:', '    #: Reserved for special purposes',
            "    return cls._unregistered_member(value, 'Reserved')",
            'if 27 <= value <= 50:', '    #: Reserved for communications alarm related probable causes',
            "    return cls._unregistered_member(value, 'Reserved')",
            "return cls._unregistered_member(value, 'Unassigned')",
        ])
        self.assertEqual(vendor.LINK, 'https://www.iana.org/assignments/ianaitualarmtc-mib/ianaitualarmtc-mib')
        self.assertEqual(vendor.request(), [])


if __name__ == '__main__':
    unittest.main()
