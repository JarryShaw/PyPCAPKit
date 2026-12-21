# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP's Integrated Services FLOWSPEC, SENDER_TSPEC and ADSPEC objects.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` decodes a FLOWSPEC and a SENDER_TSPEC of
C-Type 2 as the message header, per-service fragments and parameters of :rfc:`2210` (appendix 1): a
Token Bucket TSpec in any fragment (:rfc:`2215` section 3.6), and the Guaranteed service's RSpec in
that service's fragment of a FLOWSPEC (:rfc:`2210` section 3.2.2); and an ADSPEC the same way, with
its general characterization parameters and the Guaranteed service's composed C and D terms
(:rfc:`2210` section 3.3), keeping another parameter's data as octets. Contents below a message
header, of an overall length not theirs, or with a fragment or parameter past the one holding it
keep their octets, as does a parameter not of its format's length; a term or value the RFCs rule
out, a parameter or fragment they require and a fragment lacks, or one out of their order, is read
on. Each warns on a parse and a rebuild and is refused on a fresh construction, and each value of
``PCAPKIT_MIMIC`` follows its engine as the page's *Mimic Mode* rows say. A capture cut at every
octet rebuilds as captured. Every octet string here is built by hand.

"""

import itertools
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, obj, rsvp

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

INF, NAN = float('inf'), float('nan')


def tspec(r: float = 1000.0, b: float = 2000.0, p: float = INF, m: int = 64, M: int = 1500,  # noqa: N803
          flags: int = 0) -> bytes:
    """A TOKEN_BUCKET_TSPEC parameter (RFC 2210 section 3.1)."""
    return bytes((127, flags, 0, 5)) + struct.pack('!fffII', r, b, p, m, M)


def rspec(rate: float = 1500.0, slack: int = 10) -> bytes:
    """A Guaranteed service RSpec parameter (RFC 2210 section 3.2.2)."""
    return bytes((130, 0, 0, 2)) + struct.pack('!fI', rate, slack)


def intserv(*fragments: bytes, first: int = 0) -> bytes:
    """Integrated Services contents: a message header of version 0 and the overall length, then ``fragments``."""
    body = b''.join(fragments)
    return struct.pack('!HH', first, len(body) // 4) + body


def fragment(service: int, *parameters: bytes, second: int = 0) -> bytes:
    """A per-service data fragment of ``parameters``."""
    body = b''.join(parameters)
    return bytes((service, second)) + struct.pack('!H', len(body) // 4) + body


def word(number: int, value: int) -> bytes:
    """A one-word ADSPEC parameter of a 32-bit unsigned integer (RFC 2210 section 3.3)."""
    return bytes((number, 0, 0, 1)) + struct.pack('!I', value)


def path_bandwidth(value: float = 125000.0) -> bytes:
    """An ADSPEC's AVAILABLE_PATH_BANDWIDTH parameter (RFC 2210 section 3.3.2)."""
    return bytes((6, 0, 0, 1)) + struct.pack('!f', value)


def general(hops: int = 1, rate: float = 125000.0, latency: int = 100, mtu: int = 1500) -> bytes:
    """The default general parameters fragment's parameters (RFC 2210 section 3.3.2)."""
    return word(4, hops) + path_bandwidth(rate) + word(8, latency) + word(10, mtu)


def composed(*values: int) -> bytes:
    """The Guaranteed service's composed C and D terms (RFC 2210 section 3.3.3)."""
    return b''.join(word(number, value) for number, value in zip((133, 134, 135, 136), values or (0,) * 4))


#: An ADSPEC as RFC 2210 section 3.3.6's example lays it out.
ADSPEC = obj(13, 2, intserv(fragment(1, general()), fragment(2, composed(1, 2, 3, 4)), fragment(5)))
#: A SENDER_TSPEC as RFC 2210 section 3.1 lays it out.
SENDER_TSPEC = obj(12, 2, intserv(fragment(1, tspec())))
#: A FLOWSPEC requesting the Guaranteed service (RFC 2210 section 3.2.2).
GUARANTEED = obj(9, 2, intserv(fragment(2, tspec(), rspec())))
#: A FLOWSPEC requesting the Controlled-Load service (RFC 2210 section 3.2.1), with a parameter 130,
#: which only the Guaranteed service's fragment gives the RSpec format.
CONTROLLED = obj(9, 2, intserv(fragment(5, tspec(), rspec())))
#: A SENDER_TSPEC of two fragments: the break bit and reserved bits set, a general parameter of no
#: format, a TSpec of flags set, and an empty fragment.
OTHER = obj(12, 2, intserv(fragment(1, bytes((4, 0x80, 0, 1, 0, 0, 0, 3))), fragment(1, tspec(flags=0xFF),
                                                                                     second=0xFF),
                           fragment(5), first=0x0FFF))
#: A Path message of each.
MESSAGE = rsvp(1, SESSION, HOP, SENDER_TSPEC, GUARANTEED, CONTROLLED, OTHER)
#: A TIME_VALUES after an object, so that Wireshark reads a short one on out of it.
AFTER = obj(5, 1, bytes(4)) * 3


class TestIntServObjects(unittest.TestCase):
    """The layouts, the rules, the mimics and the cuts."""

    @staticmethod
    def _parse(octets: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        return RSVP(octets, len(octets))

    def _assert_kept(self, octets: bytes, *warnings: str) -> None:
        """``octets`` warn of ``warnings`` on a parse and a rebuild, and a construction refuses them at the first."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        with collect_protocol_warnings() as messages:
            layer = self._parse(octets)
        self.assertEqual(messages, [f'RSVP: {warning}' for warning in warnings])
        with collect_protocol_warnings() as messages:
            self.assertEqual(RSVP.from_data(layer.info).data, octets)
        self.assertEqual(messages, [f'RSVP: {warning}' for warning in warnings])
        escaped = warnings[0].replace('[', r'\[').replace('(', r'\(').replace(')', r'\)')
        with self.assertRaisesRegex(ProtocolError, rf'^RSVP: {escaped}$'):
            RSVP.from_fields(type=1, body=octets[8:])

    def _verdict(self, octets: bytes) -> str:
        """How the mimic in force takes ``octets``: ``'refuse'``, ``'warn'`` or ``'accept'``."""
        from pcapkit.utilities.exceptions import ProtocolError

        with collect_protocol_warnings() as messages:
            try:
                self._parse(octets)
            except ProtocolError:
                return 'refuse'
        return 'warn' if messages else 'accept'

    def test_each_layout_reads_its_fields(self) -> None:
        """A parse gives the RFC's field values, and rebuilds byte-exactly."""
        from pcapkit.const.rsvp.intserv_parameter import IntServParameter
        from pcapkit.const.rsvp.intserv_service import IntServService
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        with collect_protocol_warnings() as messages:
            layer = self._parse(MESSAGE)
        self.assertEqual(messages, [])
        sender, guaranteed, controlled, other = (item.contents for item in layer.info.body[2:])
        self.assertEqual((sender.version, sender.reserved, sender.length, len(sender.fragments)), (0, 0, 7, 1))
        generic = sender.fragments[0]
        self.assertEqual((generic.service, generic.break_bit, generic.reserved, generic.length),
                         (IntServService.Generic, False, 0, 6))
        bucket = generic.parameters[0]
        self.assertEqual((type(bucket).__name__, bucket.number, bucket.invalid, bucket.flags, bucket.length,
                          bucket.rate, bucket.bucket_size, bucket.peak_rate, bucket.min_policed_unit,
                          bucket.max_packet_size),
                         ('TokenBucketTSpec', IntServParameter.TOKEN_BUCKET_TSPEC, False, 0, 5, 1000.0, 2000.0, INF,
                          64, 1500))
        self.assertEqual(guaranteed.fragments[0].service, IntServService.Guaranteed_service)
        rate = guaranteed.fragments[0].parameters[1]
        self.assertEqual((type(rate).__name__, rate.number, rate.length, rate.rate, rate.slack),
                         ('GuaranteedRSpec', 130, 2, 1500.0, 10))
        self.assertEqual(controlled.fragments[0].service, IntServService.Controlled_load_service)
        raw = controlled.fragments[0].parameters[1]
        self.assertEqual((type(raw).__name__, raw.number, raw.length, raw.data),
                         ('RawParameter', 130, 2, struct.pack('!fI', 1500.0, 10)))
        self.assertEqual(other.reserved, 0xFFF)
        hops, flagged, empty = other.fragments
        self.assertEqual((hops.parameters[0].number, hops.parameters[0].invalid, hops.parameters[0].data),
                         (IntServParameter.NUMBER_OF_IS_HOPS_composed, True, bytes((0, 0, 0, 3))))
        self.assertEqual((flagged.break_bit, flagged.reserved, flagged.parameters[0].invalid,
                          flagged.parameters[0].flags), (True, 0x7F, True, 0x7F))
        self.assertEqual((empty.service, empty.length, empty.parameters), (IntServService.Controlled_load_service,
                                                                           0, ()))
        self.assertEqual(RSVP.from_data(layer.info).data, MESSAGE)
        with collect_protocol_warnings() as messages:
            built = RSVP.from_fields(type=1, body=MESSAGE[8:])
        self.assertEqual((messages, built.data[8:]), ([], MESSAGE[8:]))

    def test_a_cut_at_every_octet_rebuilds_as_captured(self) -> None:
        """At every octet past the header, the cut message rebuilds as captured under each mimic."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        for value, size in itertools.product(VALUES, range(8, len(MESSAGE))):
            with self.subTest(mimic=value, size=size), mimic(value), collect_protocol_warnings():
                info = self._parse(MESSAGE[:size]).info
                self.assertEqual(RSVP.from_data(info).data, MESSAGE[:size])
                self.assertEqual(RSVP.from_data(info).info, info)

    def test_contents_breaking_the_format_are_kept_as_octets(self) -> None:
        """Each warns on a parse, rebuilds byte-exactly, and is refused on a construction."""
        cases = (
            (obj(12, 2), '[Class-Num 12] invalid length: 4'),
            (obj(9, 2, struct.pack('!HH', 0, 1) + bytes(8)), '[Class-Num 9] invalid overall length: 1'),
            (obj(12, 2, struct.pack('!HH', 0, 1) + bytes((1, 0, 0, 1))), '[Class-Num 12] service 1 invalid length: 1'),
            (obj(12, 2, intserv(bytes((1, 0, 0, 1)) + bytes((127, 0, 0, 5)))),
             '[Class-Num 12] parameter 127 invalid length: 5'),
        )
        for item, warning in cases:
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(item=item.hex()):
                self._assert_kept(octets, warning)
                with collect_protocol_warnings():
                    self.assertEqual(self._parse(octets).info.body[2].contents, item[4:])
        # NOTE: An object Length not a multiple of 4 warns of its own ahead of the contents.
        octets = rsvp(1, SESSION, HOP, obj(9, 2, bytes(2)))
        with collect_protocol_warnings() as messages:
            layer = self._parse(octets)
        self.assertEqual((messages, layer.info.body[2].contents), ([
            'RSVP: [Class-Num 9] invalid length: 6, not a multiple of 4', 'RSVP: [Class-Num 9] invalid length: 6',
        ], bytes(2)))
        # NOTE: A cut one is sized by its Length as a whole one is, too short for the message header.
        with collect_protocol_warnings() as messages:
            self._parse(octets[:-1])
        self.assertEqual(messages, ['RSVP: [Class-Num 9] invalid length: 6, not a multiple of 4',
                                    'RSVP: [Class-Num 9] invalid length: 6'])

    def test_a_parameter_breaking_its_length_is_kept_as_octets(self) -> None:
        """A TSpec not of 5 words, or a Guaranteed RSpec not of 2, warns and keeps the parameter as octets."""
        cases = (
            (obj(12, 2, intserv(fragment(1, bytes((127, 0, 0, 4)) + bytes(16)))), 127,
             '[Class-Num 12] parameter 127 invalid length: 4'),
            (obj(9, 2, intserv(fragment(5, bytes((127, 0, 0, 6)) + bytes(24)))), 127,
             '[Class-Num 9] parameter 127 invalid length: 6'),
            (obj(9, 2, intserv(fragment(2, tspec(), bytes((130, 0, 0, 3)) + bytes(12)))), 130,
             '[Class-Num 9] parameter 130 invalid length: 3'),
        )
        for item, number, warning in cases:
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(item=item.hex()):
                self._assert_kept(octets, warning)
                with collect_protocol_warnings():
                    kept = self._parse(octets).info.body[2].contents.fragments[0].parameters[-1]
                self.assertEqual((type(kept).__name__, kept.number), ('RawParameter', number))
        # NOTE: Parameter 130 has no format but in a FLOWSPEC's Guaranteed service fragment.
        for item in (obj(9, 2, intserv(fragment(5, tspec(), bytes((130, 0, 0, 3)) + bytes(12)))),
                     obj(12, 2, intserv(fragment(1, tspec()), fragment(2, bytes((130, 0, 0, 1)) + bytes(4))))):
            with self.subTest(item=item.hex()), collect_protocol_warnings() as messages:
                kept = self._parse(rsvp(1, SESSION, HOP, item)).info.body[2].contents.fragments[-1].parameters[-1]
            self.assertEqual((messages, type(kept).__name__), ([], 'RawParameter'))

    def test_tspec_terms_the_rfcs_rule_out_are_read_on(self) -> None:
        """RFC 2215 section 3.6's terms, and RFC 2212's exponents and peak rate for the Guaranteed service, warn."""
        cases = (
            (1, {'r': 0.0}, 'TSpec invalid rate: 0.0'),
            (1, {'r': -1.0}, 'TSpec invalid rate: -1.0'),
            (1, {'r': -0.0}, 'TSpec invalid rate: -0.0'),
            (1, {'r': INF}, 'TSpec invalid rate: inf'),
            (1, {'r': NAN}, 'TSpec invalid rate: nan'),
            (1, {'b': 0.0}, 'TSpec invalid bucket size: 0.0'),
            (5, {'b': INF}, 'TSpec invalid bucket size: inf'),
            (1, {'p': -0.0}, 'TSpec invalid peak rate: -0.0'),
            (1, {'p': -INF}, 'TSpec invalid peak rate: -inf'),
            (5, {'p': NAN}, 'TSpec invalid peak rate: nan'),
            (1, {'m': 0}, 'TSpec invalid minimum policed unit and maximum packet size: 0, 1500'),
            (1, {'m': 1501}, 'TSpec invalid minimum policed unit and maximum packet size: 1501, 1500'),
            (2, {'r': 0.5}, 'TSpec invalid rate: 0.5'),
            (2, {'p': 0.0}, 'TSpec invalid peak rate: 0.0'),
            (2, {'p': NAN}, 'TSpec invalid peak rate: nan'),
            (2, {'r': 1000.0, 'p': 500.0}, 'TSpec invalid peak rate: 500.0, below the rate 1000.0'),
        )

        def item(service, terms):  # type: ignore[no-untyped-def]
            # NOTE: The global TSpec a SENDER_TSPEC holds goes ahead of another service's fragment.
            ahead = () if service == 1 else (fragment(1, tspec()),)
            return obj(12, 2, intserv(*ahead, fragment(service, tspec(**terms))))

        for service, terms, warning in cases:
            octets = rsvp(1, SESSION, HOP, item(service, terms))
            with self.subTest(service=service, terms=terms):
                self._assert_kept(octets, f'[Class-Num 12] {warning}')
        # NOTE: A rate its own check rules out is still the bound of the peak rate and the RSpec rate.
        self._assert_kept(rsvp(1, SESSION, HOP, item(2, {'r': INF, 'p': 500.0})),
                          '[Class-Num 12] TSpec invalid rate: inf',
                          '[Class-Num 12] TSpec invalid peak rate: 500.0, below the rate inf')
        self._assert_kept(rsvp(1, SESSION, HOP, obj(9, 2, intserv(fragment(2, tspec(r=INF, p=500.0), rspec())))),
                          '[Class-Num 9] TSpec invalid rate: inf',
                          '[Class-Num 9] TSpec invalid peak rate: 500.0, below the rate inf',
                          '[Class-Num 9] RSpec rate 1500.0 below the TSpec rate inf')
        for service, terms in ((1, {'p': 0.0}), (1, {'r': 0.5, 'b': 0.5}), (2, {'r': 1.0, 'b': 1.0, 'p': 1.0}),
                               (1, {'m': 1500}), (5, {'p': INF}), (1, {'r': 1000.0, 'p': 500.0}),
                               (5, {'r': 1000.0, 'p': 500.0}), (2, {'r': 1000.0, 'p': 1500.0})):
            with self.subTest(service=service, terms=terms), collect_protocol_warnings() as messages:
                self._parse(rsvp(1, SESSION, HOP, item(service, terms)))
            self.assertEqual(messages, [])

    def test_an_rspec_rate_the_rfc_rules_out_is_read_on(self) -> None:
        """RFC 2212 has R be at least r, of sign bit zero and exponent at least 127."""
        cases = (
            (rspec(rate=0.5), 'RSpec invalid rate: 0.5'),
            (rspec(rate=-2.0), 'RSpec invalid rate: -2.0'),
            (rspec(rate=NAN), 'RSpec invalid rate: nan'),
        )
        # NOTE: A rate the first rule rules out is not compared with the TSpec's, so it warns once.
        for parameter, warning in cases:
            octets = rsvp(1, SESSION, HOP, obj(9, 2, intserv(fragment(2, tspec(), parameter))))
            with self.subTest(parameter=parameter.hex()):
                self._assert_kept(octets, f'[Class-Num 9] {warning}')
        octets = rsvp(1, SESSION, HOP, obj(9, 2, intserv(fragment(2, tspec(), rspec(rate=999.0)))))
        self._assert_kept(octets, '[Class-Num 9] RSpec rate 999.0 below the TSpec rate 1000.0')
        for parameters in ((tspec(), rspec(rate=1000.0)), (tspec(), rspec(rate=INF)), (rspec(rate=1.0), tspec(r=1.0))):
            with self.subTest(parameters=parameters), collect_protocol_warnings() as messages:
                self._parse(rsvp(1, SESSION, HOP, obj(9, 2, intserv(fragment(2, *parameters)))))
            self.assertEqual(messages, [])

    def test_other_c_types_and_versions_stay_octets(self) -> None:
        """Another C-Type, or a message format version other than 0, keeps its octets silently."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        contents = intserv(fragment(1, tspec()))
        items = [obj(class_num, c_type, contents)
                 for class_num, c_type in itertools.product((9, 12, 13), (1, 3, 4, 5, 6))]
        items += [obj(9, 2, bytes((0x10,)) + contents[1:]), obj(12, 2, bytes((0xF0,)) + bytes(3))]
        for item in items:
            with self.subTest(item=item[:8].hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._parse(rsvp(1, SESSION, HOP, item))
                self.assertEqual((messages, layer.info.body[2].contents), ([], item[4:]))
        for c_type, data, error in ((3, {'fragments': []}, r'no format for C-Type 3$'),
                                    (2, {'version': 1}, r'no format for version 1$')):
            with self.subTest(c_type=c_type, data=data), self.assertRaisesRegex(ProtocolError, error):
                RSVP.from_fields(type=1, body=[{'class_num': 12, 'c_type': c_type, 'contents': data}])

    def test_each_mimic_follows_its_engine(self) -> None:
        """As tshark 5.0.1 and Scapy 2.8.0 read each, measured."""
        cases = (
            # An unknown parameter, which ``dissect_rsvp_flowspec`` flags, in a fragment of no TSpec.
            (obj(9, 2, intserv(fragment(5, bytes((4, 0, 0, 1, 0, 0, 0, 5))))), b'',
             ('warn', 'warn', 'warn', 'accept')),
            (obj(9, 2, intserv(fragment(1, bytes((4, 0, 0, 1, 0, 0, 0, 5))))), b'',
             ('accept', 'warn', 'accept', 'accept')),
            # A parameter 130, which ``dissect_rsvp_tspec`` gives no format, and no global TSpec.
            (obj(12, 2, intserv(fragment(2, rspec()))), b'', ('warn', 'warn', 'warn', 'accept')),
            (obj(9, 2, intserv(fragment(2, tspec()))), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(12, 2, intserv(fragment(1, tspec(r=0.0, m=2000)))), b'', ('warn', 'accept', 'warn', 'accept')),
            # A TSpec of 4 words, last and then followed: Wireshark reads its last term past it.
            (obj(12, 2, intserv(fragment(1, bytes((127, 0, 0, 4)) + bytes(16)))), b'',
             ('warn', 'refuse', 'warn', 'accept')),
            (obj(12, 2, intserv(fragment(1, bytes((127, 0, 0, 4)) + bytes(16)))), AFTER,
             ('warn', 'accept', 'warn', 'accept')),
            (obj(12, 2, struct.pack('!HH', 0, 9) + fragment(1, tspec())), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(9, 2, bytes(2)), b'', ('warn', 'warn', 'warn', 'accept')),
            (obj(12, 2, intserv(bytes((1, 0, 0, 9)) + tspec())), b'', ('warn', 'refuse', 'warn', 'accept')),
            (obj(9, 2, bytes((0x10,)) + intserv(fragment(5, tspec()))[1:]), b'',
             ('accept', 'accept', 'accept', 'accept')),
            # A parameter 130 of no format and no data, whose terms Wireshark reads past the message.
            (obj(9, 2, intserv(fragment(1, bytes((130, 0, 0, 0))))), b'', ('accept', 'refuse', 'accept', 'accept')),
            (obj(9, 2, intserv(fragment(1, bytes((130, 0, 0, 0))))), AFTER, ('accept', 'accept', 'accept', 'accept')),
            (obj(9, 2, intserv(fragment(2, tspec(), rspec(rate=0.5)))), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(9, 2, intserv(fragment(2, tspec(p=500.0), rspec()))), b'', ('warn', 'accept', 'warn', 'accept')),
            # Contents a word short past a whole one, last: ``dissect_rsvp_flowspec`` flags what is left, and
            # ``dissect_rsvp_tspec`` reads a fragment header past the message.
            (obj(9, 2, bytes(6)), b'', ('warn', 'warn', 'warn', 'accept')),
            (obj(12, 2, bytes(6)), b'', ('warn', 'refuse', 'warn', 'accept')),
        )
        for item, tail, verdicts in cases:
            octets = rsvp(1, SESSION, HOP, item, tail)
            for value, verdict in zip(VALUES, verdicts):
                with self.subTest(item=item.hex(), tail=bool(tail), mimic=value), mimic(value):
                    self.assertEqual(self._verdict(octets), verdict)

    def test_a_cut_is_a_short_read_under_each_mimic(self) -> None:
        """A capture cut inside a SENDER_TSPEC keeps the octets captured, silently, as tshark reads it."""
        octets = rsvp(1, SESSION, HOP, SENDER_TSPEC)
        start = len(octets) - len(SENDER_TSPEC) + 4
        for value, size in itertools.product(VALUES, range(start, len(octets))):
            with self.subTest(mimic=value, size=size), mimic(value), collect_protocol_warnings() as messages:
                layer = self._parse(octets[:size])
            self.assertEqual((messages, layer.info.body[2].contents), ([], octets[start:size]))

    def test_wireshark_reading_past_the_message_is_refused(self) -> None:
        """Under ``wireshark``, a parse and a construction refuse it, and a rebuild warns of it."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        octets = rsvp(1, SESSION, HOP, obj(9, 2, intserv(fragment(1, bytes((130, 0, 0, 0))))))
        with collect_protocol_warnings() as messages:
            info = self._parse(octets).info
        self.assertEqual(messages, [])
        with mimic('wireshark'):
            with collect_protocol_warnings() as messages:
                self.assertEqual(RSVP.from_data(info).data, octets)
            self.assertEqual(messages, ['RSVP: [Class-Num 9] read past the message by Wireshark'])
            for build in (lambda: self._parse(octets), lambda: RSVP.from_fields(type=1, body=octets[8:])):
                with self.subTest(build=build), collect_protocol_warnings(), \
                        self.assertRaisesRegex(ProtocolError, r'read past the message by Wireshark'):
                    build()

    def test_an_unknown_parameter_warns_under_wireshark_alone(self) -> None:
        """A construction warns of it under ``wireshark`` alone, and builds."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        contents = {'fragments': [{'service': 1, 'parameters': [{'number': 4, 'data': bytes(4)}]}]}
        for value, expected in ((None, []), ('wireshark', ['RSVP: [Class-Num 9] parameter 4 unknown to Wireshark']),
                                ('scapy', [])):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    built = RSVP.from_fields(type=1, body=[{'class_num': 9, 'c_type': 2, 'contents': contents}])
                self.assertEqual(messages, expected)
                self.assertEqual(built.data[8:], obj(9, 2, intserv(fragment(1, bytes((4, 0, 0, 1)) + bytes(4)))))

    def test_a_missing_tspec_or_rspec_is_read_on(self) -> None:
        """RFC 2210 sections 3.1, 3.2.1 and 3.2.2 have each fragment carry its parameters."""
        cases = (
            (obj(12, 2, intserv()), '[Class-Num 12] service 1 has no parameter 127'),
            (obj(12, 2, intserv(fragment(5, tspec()))), '[Class-Num 12] service 1 has no parameter 127'),
            (obj(9, 2, intserv(fragment(5))), '[Class-Num 9] service 5 has no parameter 127'),
            (obj(9, 2, intserv(fragment(2, tspec()))), '[Class-Num 9] service 2 has no parameter 130'),
            (obj(9, 2, intserv(fragment(2, rspec()))), '[Class-Num 9] service 2 has no parameter 127'),
        )
        for item, warning in cases:
            with self.subTest(item=item.hex()):
                self._assert_kept(rsvp(1, SESSION, HOP, item), warning)
        # NOTE: A FLOWSPEC need request no service, and a TSpec kept as octets for its length is there.
        for item in (obj(9, 2, intserv()), obj(9, 2, intserv(fragment(1))),
                     obj(12, 2, intserv(fragment(1), fragment(1, tspec())))):
            with self.subTest(item=item.hex()), collect_protocol_warnings() as messages:
                self._parse(rsvp(1, SESSION, HOP, item))
            self.assertEqual(messages, [])

    def test_another_version_is_read_as_0s_under_wireshark(self) -> None:
        """Wireshark checks no version, so ``wireshark`` reads and builds another by version 0's layout."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        item = obj(9, 2, bytes((0x10,)) + intserv(fragment(5, tspec()))[1:])
        octets = rsvp(1, SESSION, HOP, item)
        contents = {'version': 1, 'fragments': [{'service': 5, 'parameters': [{
            'rate': 1000.0, 'bucket_size': 2000.0, 'peak_rate': INF, 'min_policed_unit': 64,
            'max_packet_size': 1500}]}]}
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                layer = self._parse(octets)
                self.assertEqual(RSVP.from_data(layer.info).data, octets)
                if value == 'wireshark':
                    self.assertEqual((layer.info.body[2].contents.version,
                                      layer.info.body[2].contents.fragments[0].parameters[0].rate), (1, 1000.0))
                    built = RSVP.from_fields(type=1, body=[{'class_num': 9, 'c_type': 2, 'contents': contents}])
                    self.assertEqual(built.data[8:], item)
                else:
                    self.assertEqual(layer.info.body[2].contents, item[4:])
                    with self.assertRaisesRegex(ProtocolError, r'no format for version 1$'):
                        RSVP.from_fields(type=1, body=[{'class_num': 9, 'c_type': 2, 'contents': contents}])
            self.assertEqual(messages, [])

    def test_make_takes_each_form_and_refuses_the_rest(self) -> None:
        """Mappings and models build the layouts; a bad item, length, number, key or model is refused."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.data import GuaranteedRSpec, TokenBucketTSpec
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        terms = {'rate': 1000.0, 'bucket_size': 2000.0, 'peak_rate': INF, 'min_policed_unit': 64,
                 'max_packet_size': 1500}
        built = RSVP.from_fields(type=1, body=[
            {'class_num': 12, 'c_type': 2, 'contents': {'fragments': [{'parameters': [terms]}]}},
            {'class_num': 9, 'c_type': 2, 'contents': {'version': 0, 'length': 10, 'fragments': ({
                'service': 2, 'length': 9, 'parameters': (
                    TokenBucketTSpec(number=127, invalid=False, flags=0, length=5, rate=1000.0, bucket_size=2000.0,
                                     peak_rate=INF, min_policed_unit=64, max_packet_size=1500),
                    GuaranteedRSpec(number=130, invalid=False, flags=0, length=2, rate=1500, slack=10))},)}},
        ])
        self.assertEqual(built.data[8:], SENDER_TSPEC + GUARANTEED)

        def make(contents):  # type: ignore[no-untyped-def]
            return RSVP.from_fields(type=1, body=[{'class_num': 12, 'c_type': 2, 'contents': contents}])

        bad = (
            ({'fragments': 'x'}, ProtocolError, r"^RSVP: invalid \[Class-Num 12\] fragments: 'x'$"),
            ({'fragments': [b'']}, ProtocolError, r"^RSVP: \[Class-Num 12\] invalid fragment: b''$"),
            ({'fragments': [{'x': 1}]}, UnexpectedKeyword, r'x'),
            ({'fragments': [{'parameters': {}}]}, ProtocolError, r'^RSVP: invalid \[Class-Num 12\] parameters: \{\}$'),
            ({'fragments': [{'parameters': [1]}]}, ProtocolError,
             r'^RSVP: \[Class-Num 12\] service 1 invalid parameter: 1$'),
            ({'fragments': [{'parameters': [{'number': 4, 'data': bytes(3)}]}]}, ProtocolError,
             r"^RSVP: \[Class-Num 12\] service 1 parameter 4 invalid data: b'\\x00\\x00\\x00'$"),
            ({'fragments': [{'parameters': [{'number': 4, 'rate': 1.0}]}]}, UnexpectedKeyword, r'rate'),
            ({'fragments': [{'parameters': [dict(terms, length=4)]}]}, ProtocolError,
             r'^RSVP: \[Class-Num 12\] service 1 parameter 127 invalid length: 4, where it is 5 words$'),
            ({'fragments': [{'parameters': [dict(terms, rate=1e39)]}]}, ProtocolError,
             r'^RSVP: \[Class-Num 12\] service 1 parameter 127 invalid rate: 1e\+39$'),
            ({'fragments': [{'parameters': [dict(terms, rate=True)]}]}, ProtocolError,
             r'^RSVP: \[Class-Num 12\] service 1 parameter 127 invalid rate: True$'),
            ({'fragments': [{'parameters': [GuaranteedRSpec(number=127, invalid=False, flags=0, length=2, rate=1.0,
                                                            slack=0)]}]}, ProtocolError,
             r'^RSVP: \[Class-Num 12\] service 1 parameter 127 invalid parameter: GuaranteedRSpec$'),
            ({'fragments': [], 'length': 1}, ProtocolError,
             r'^RSVP: \[Class-Num 12\] invalid length: 1, where it is 0 words$'),
            ({'fragments': [{'service': 256}]}, ProtocolError, r'service'),
            ({'reserved': 0x1000}, ProtocolError, r'reserved'),
        )
        for contents, error, pattern in bad:
            with self.subTest(contents=contents), self.assertRaisesRegex(error, pattern):
                make(contents)
        # NOTE: The model check ahead of a builder refuses another layout's model; the builder refuses one too.
        parsed = self._parse(rsvp(1, SESSION, HOP, SENDER_TSPEC)).info.body[2].contents.fragments[0]
        with self.assertRaisesRegex(ProtocolError, r'^RSVP: \[Class-Num 12\] invalid data model of another layout'):
            make(parsed)
        with self.assertRaisesRegex(ProtocolError, r'^RSVP: \[Class-Num 12\] invalid contents: IntServFragment$'):
            RSVP.from_fields(type=1)._make_obj_intserv(ClassNum.SENDER_TSPEC, 2, parsed)

    def test_nan_payloads_round_trip(self) -> None:
        """A NaN keeps its sign and payload, signalling or quiet, through a parse and a rebuild."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        for bits in (0x7F800001, 0x7FC00000, 0xFFC00001, 0x7FBFFFFF):
            terms = struct.pack('!IIIII', 0x447A0000, 0x44FA0000, bits, 64, 1500)
            item = obj(12, 2, intserv(fragment(1, bytes((127, 0, 0, 5)) + terms)))
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(bits=hex(bits)), collect_protocol_warnings() as messages:
                info = self._parse(octets).info
                self.assertEqual(RSVP.from_data(info).data, octets)
            self.assertEqual(messages, ['RSVP: [Class-Num 12] TSpec invalid peak rate: nan'] * 2)

    def test_an_adspec_reads_its_fields(self) -> None:
        """RFC 2210 section 3.3's fragments give their parameters, and rebuild byte-exactly."""
        from pcapkit.const.rsvp.intserv_parameter import IntServParameter
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        # NOTE: The edges of each value, an empty Guaranteed fragment, and overrides after a TSpec of no format.
        other = obj(13, 2, intserv(fragment(1, general(hops=255, rate=0.0, latency=0xFFFFFFFF, mtu=0)),
                                   fragment(2, second=0x80), fragment(5, word(10, 1400), tspec(), word(133, 7))))
        octets = rsvp(1, SESSION, HOP, ADSPEC, other)
        with collect_protocol_warnings() as messages:
            layer = self._parse(octets)
        self.assertEqual(messages, [])
        adspec, edges = (item.contents for item in layer.info.body[2:])
        self.assertEqual([item.service for item in adspec.fragments], [1, 2, 5])
        self.assertEqual([(type(item).__name__, item.number, item.length, item.value)
                          for item in adspec.fragments[0].parameters],
                         [('IntegerParameter', IntServParameter.NUMBER_OF_IS_HOPS_composed, 1, 1),
                          ('FloatParameter', IntServParameter.AVAILABLE_PATH_BANDWIDTH_composed, 1, 125000.0),
                          ('IntegerParameter', IntServParameter.MINIMUM_PATH_LATENCY_composed, 1, 100),
                          ('IntegerParameter', IntServParameter.PATH_MTU_composed, 1, 1500)])
        self.assertEqual([(type(item).__name__, item.number, item.value) for item in adspec.fragments[1].parameters],
                         [('IntegerParameter', 133, 1), ('IntegerParameter', 134, 2), ('IntegerParameter', 135, 3),
                          ('IntegerParameter', 136, 4)])
        self.assertEqual(adspec.fragments[2].parameters, ())
        self.assertEqual([item.value for item in edges.fragments[0].parameters], [255, 0.0, 0xFFFFFFFF, 0])
        self.assertEqual((edges.fragments[1].break_bit, edges.fragments[1].length, edges.fragments[1].parameters),
                         (True, 0, ()))
        self.assertEqual([type(item).__name__ for item in edges.fragments[2].parameters],
                         ['IntegerParameter', 'RawParameter', 'RawParameter'])
        self.assertEqual(RSVP.from_data(layer.info).data, octets)
        with collect_protocol_warnings() as messages:
            built = RSVP.from_fields(type=1, body=octets[8:])
        self.assertEqual((messages, built.data[8:]), ([], octets[8:]))

    def test_an_adspec_cut_at_every_octet_rebuilds_as_captured(self) -> None:
        """At every octet past the header, a cut ADSPEC rebuilds as captured under each mimic, and silently."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        octets = rsvp(1, SESSION, HOP, ADSPEC, obj(13, 2, intserv(fragment(1, general()), fragment(2, second=0x80))))
        start = len(rsvp(1, SESSION, HOP)) + 4
        for value, size in itertools.product(VALUES, range(8, len(octets))):
            with self.subTest(mimic=value, size=size), mimic(value), collect_protocol_warnings():
                info = self._parse(octets[:size]).info
                self.assertEqual(RSVP.from_data(info).data, octets[:size])
                self.assertEqual(RSVP.from_data(info).info, info)
        for value, size in itertools.product(VALUES, range(start, start + len(ADSPEC) - 4)):
            with self.subTest(mimic=value, size=size), mimic(value), collect_protocol_warnings() as messages:
                layer = self._parse(octets[:size])
            self.assertEqual((messages, layer.info.body[2].contents), ([], octets[start:size]))

    def test_adspec_rules_are_read_on(self) -> None:
        """RFC 2210 section 3.3's layout rules and RFC 2215's values warn, rebuild, and are refused anew."""
        default = fragment(1, general())
        cases = [
            (obj(13, 2, intserv()), '[Class-Num 13] has no default general parameters fragment first'),
            (obj(13, 2, intserv(fragment(2, composed()), default)),
             '[Class-Num 13] has no default general parameters fragment first'),
            (obj(13, 2, intserv(default, fragment(5), fragment(2, composed()))),
             '[Class-Num 13] fragments out of service number order'),
            (obj(13, 2, intserv(fragment(1, word(4, 1) + path_bandwidth() + word(8, 100)))),
             '[Class-Num 13] service 1 has no parameter 10'),
            (obj(13, 2, intserv(default, fragment(2, composed()[:-8]))),
             '[Class-Num 13] service 2 has no parameter 136'),
            (obj(13, 2, intserv(fragment(1, word(8, 100) + word(4, 1) + path_bandwidth() + word(10, 1500)))),
             '[Class-Num 13] service 1 parameters out of order'),
            (obj(13, 2, intserv(default, fragment(2, word(10, 1400) + composed()))),
             '[Class-Num 13] service 2 parameters out of order'),
            (obj(13, 2, intserv(fragment(1, general(hops=0)))), '[Class-Num 13] invalid IS hop count: 0'),
            (obj(13, 2, intserv(fragment(1, general(hops=256)))), '[Class-Num 13] invalid IS hop count: 256'),
            (obj(13, 2, intserv(default, fragment(5, word(4, 0)))), '[Class-Num 13] invalid IS hop count: 0'),
            (obj(13, 2, intserv(fragment(1, bytes((4, 0, 0, 2)) + bytes(8) + general()[8:]))),
             '[Class-Num 13] parameter 4 invalid length: 2'),
        ]
        cases += [(obj(13, 2, intserv(fragment(1, general(rate=value)))),
                   f'[Class-Num 13] invalid path bandwidth: {value!r}') for value in (-1.0, -0.0, INF, -INF, NAN)]
        for item, warning in cases:
            with self.subTest(item=item.hex()):
                self._assert_kept(rsvp(1, SESSION, HOP, item), warning)
        # NOTE: An empty Guaranteed fragment, overrides past the terms, and no per-service fragment are allowed.
        for item in (obj(13, 2, intserv(default, fragment(2, second=0x80))),
                     obj(13, 2, intserv(default, fragment(2, composed() + word(10, 1400)))),
                     obj(13, 2, intserv(default)), obj(13, 2, intserv(default, fragment(5, word(4, 2) + word(10, 9))))):
            with self.subTest(item=item.hex()), collect_protocol_warnings() as messages:
                self._parse(rsvp(1, SESSION, HOP, item))
            self.assertEqual(messages, [])

    def test_an_adspec_follows_each_engine(self) -> None:
        """As tshark 5.0.1 and Scapy 2.8.0 read each, measured."""
        from pcapkit.utilities.exceptions import ProtocolError

        default = fragment(1, general())
        short = fragment(1, word(4, 1) + path_bandwidth() + word(8, 1) + bytes((10, 0, 0, 0)))
        cases = (
            # A rule ``dissect_rsvp_adspec`` checks none of, and a number it flags.
            (obj(13, 2, intserv()), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(13, 2, intserv(fragment(1, general(hops=0)))), b'', ('warn', 'accept', 'warn', 'accept')),
            (obj(13, 2, intserv(default, fragment(5, tspec()))), b'', ('accept', 'warn', 'accept', 'accept')),
            # A last parameter of no data, whose value it reads past the message, or on into what follows.
            (obj(13, 2, intserv(short)), b'', ('warn', 'refuse', 'warn', 'accept')),
            (obj(13, 2, intserv(short)), AFTER, ('warn', 'accept', 'warn', 'accept')),
            # NOTE: A parameter past its fragment counts its own length off the rest, ending the walk inside.
            (obj(13, 2, struct.pack('!HH', 0, 4) + bytes((1, 0, 0, 1, 4, 0, 0, 2)) + bytes(8)), b'',
             ('warn', 'accept', 'warn', 'accept')),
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
                    self.assertEqual(bool(messages), verdict == 'warn', messages)

    def test_adspec_make_takes_each_form_and_refuses_the_rest(self) -> None:
        """Mappings, members or ints and parsed models build the same octets; a wrong form is refused."""
        from pcapkit.const.rsvp.intserv_parameter import IntServParameter
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        def make(contents):  # type: ignore[no-untyped-def]
            return RSVP.from_fields(type=1, body=[{'class_num': 13, 'c_type': 2, 'contents': contents}]).data[8:]

        general_ = [{'number': IntServParameter.NUMBER_OF_IS_HOPS_composed, 'value': 1},
                    {'number': 6, 'value': 125000.0}, {'number': 8, 'value': 100}, {'number': 10, 'value': 1500}]
        terms = [{'number': number, 'value': value} for number, value in zip((133, 134, 135, 136), (1, 2, 3, 4))]
        contents = {'fragments': [{'service': 1, 'parameters': general_}, {'service': 2, 'parameters': terms},
                                  {'service': 5}]}
        with collect_protocol_warnings() as messages:
            self.assertEqual(make(contents), ADSPEC)
            parsed = self._parse(rsvp(1, SESSION, HOP, ADSPEC)).info.body[2].contents
            self.assertEqual(make(parsed), ADSPEC)
        self.assertEqual(messages, [])
        terms_model = parsed.fragments[1].parameters[0]
        bad = (
            ({'number': 6, 'value': 'fast'}, ProtocolError, r'parameter 6 invalid value'),
            ({'number': 4, 'rate': 1.0}, UnexpectedKeyword, r'rate'),
            (terms_model, ProtocolError, r'parameter 133 invalid parameter: IntegerParameter'),
        )
        for parameter, error, pattern in bad:
            with self.subTest(parameter=parameter), self.assertRaisesRegex(error, pattern):
                make({'fragments': [{'service': 1, 'parameters': [*general_, parameter]}]})


if __name__ == '__main__':
    unittest.main()
