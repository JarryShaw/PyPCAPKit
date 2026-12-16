# -*- coding: utf-8 -*-
"""GitHub issue #3742: the Entropy, Generic Associated Channel and MNA labels of an MPLS stack, and its bindings.

:class:`~pcapkit.protocols.link.mpls.protocol.MPLS` reads the entry after an Entropy
Label Indicator as an Entropy Label (RFC 6790), and the entries of a network action
sub-stack after an MPLS Network Actions label in the formats RFC 9994 lays out, each as
its data model. A rule of RFC 6790, RFC 5586 or RFC 9994 broken warns on a parse and a
rebuild and is refused on a fresh construction, but as the MPLS page's Mimic Mode table
has it, which :class:`TheInstalledScapyTests` and :class:`TheInstalledDpktTests` check
against the engines themselves. LinkType 219, IP protocol 137 and UDP destination
port 6635 dispatch to it (#3763). Every octet string here is built by hand, and every
layer rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import os
import struct
import tempfile
import unittest
import warnings

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, collect_protocol_warnings, mimic,
                            skip_unless_pinned)
from tests.foundation import _roundtrip as wire
from tests.protocols.link._captures import RebuildMixin, pcap, pcapng

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An IPv4 header (protocol UDP) and an 8-octet UDP header, 10.0.0.1 to 10.0.0.2.
IPV4 = bytes.fromhex('4500001c00010000401166ce' '0a000001' '0a000002') + bytes.fromhex('3039003500080000')

#: An IPv6 header (next header UDP) and an 8-octet UDP header, ::1 to ::2.
IPV6 = (bytes.fromhex('6000000000081140') + bytes(15) + b'\x01' + bytes(15) + b'\x02'
        + bytes.fromhex('3039003500080000'))

#: An Associated Channel Header of channel type 7 and four octets after it (RFC 5586 Section 2.1).
ACH = bytes.fromhex('10000007') + bytes(4)


def entry(label: int, tc: int = 0, s: int = 0, ttl: int = 64) -> bytes:
    """A label stack entry (RFC 3032 Section 2.1)."""
    return struct.pack('!I', label << 12 | tc << 9 | s << 8 | ttl)


def initial(opcode: int, data: int = 0, *, r: int = 0, ihs: int = 0, s: int = 0, nasl: int = 0, u: int = 0,
            nal: int = 0) -> bytes:
    """A Format B entry (RFC 9994 Section 4.2)."""
    return struct.pack('!I', opcode << 25 | data << 12 | r << 11 | ihs << 9 | s << 8 | nasl << 4 | u << 3 | nal)


def subsequent(opcode: int, data: int = 0, *, s: int = 0, u: int = 0, nal: int = 0) -> bytes:
    """A Format C entry (RFC 9994 Section 4.3): 16 data bits before the S bit, 4 after it."""
    return struct.pack('!I', opcode << 25 | data >> 4 << 9 | s << 8 | (data & 0xF) << 4 | u << 3 | nal)


def additional(data: int, *, msb: int = 1, s: int = 0) -> bytes:
    """A Format D entry (RFC 9994 Section 4.4): 22 data bits before the S bit, 8 after it."""
    return struct.pack('!I', msb << 31 | data >> 8 << 9 | s << 8 | (data & 0xFF))


def flags(ihs: int = 0) -> bytes:
    """A sub-stack of scope ``ihs`` setting the first Flag-Based NAI (RFC 9994 Section 6.2)."""
    return entry(4) + initial(1, 1 << 12, ihs=ihs)


def noop(ihs: int = 0) -> bytes:
    """A sub-stack of the No-Operation Opcode alone, whose scope is ignored (RFC 9994 Section 6.3)."""
    return entry(4) + initial(2, ihs=ihs)


def figure7(ihs: int = 0) -> bytes:
    """RFC 9994 Figure 7: a no-op Format B entry of scope ``ihs``, then Flag-Based NAIs in Formats C and D."""
    return entry(4) + initial(2, ihs=ihs, nasl=2) + subsequent(1, nal=1) + additional(1)


ENDS_INSIDE = 'the stack ends inside a network action sub-stack'
ORDER = 'a network action sub-stack of ingress-to-egress scope is before one of hop-by-hop or select scope'

#: A stack breaking one rule, what its parse warns of, and whether Wireshark flags the
#: entry, as it does label 13 with its S bit clear.
RULES = (
    ('an ELI at the bottom', entry(7, s=1) + IPV4, 'an Entropy Label Indicator is at the bottom of the stack', False),
    ('an Entropy Label of 3', entry(7) + entry(3, ttl=0) + entry(0, s=1) + IPV4,
     'Entropy Label 3 is in the special-purpose range', False),
    ('an Entropy Label of 13', entry(7) + entry(13, ttl=0) + entry(0, s=1) + IPV4,
     'Entropy Label 13 is in the special-purpose range', True),
    ('an Entropy Label with a TTL', entry(7) + entry(16, ttl=1) + entry(0, s=1) + IPV4,
     'an Entropy Label has a TTL of 1, not 0', False),
    ('a GAL of TTL 0 at the bottom', entry(13, s=1, ttl=0) + ACH,
     'a Generic Associated Channel Label has a TTL of 0', False),
    ('label 13 after an Extension Label', entry(15) + entry(13) + entry(0, s=1) + IPV4,
     'label 13 follows an Extension Label', True),
    ('an MNA label at the bottom', entry(4, s=1) + IPV4, ENDS_INSIDE, False),
    ('a Format B entry at the bottom, of NASL 1', entry(4) + initial(2, s=1, nasl=1) + IPV4, ENDS_INSIDE, False),
    ('a Format C entry at the bottom, short of the NASL', entry(4) + initial(2, nasl=2) + subsequent(1, s=1) + IPV4,
     ENDS_INSIDE, False),
    ('a Format D entry at the bottom, short of the NASL',
     entry(4) + initial(1, nasl=3, nal=2) + additional(1) + additional(2, s=1) + IPV4, ENDS_INSIDE, False),
    ('a Format B entry with its R bit set', entry(4) + initial(2, r=1) + entry(0, s=1) + IPV4,
     'a Format B entry has its R bit set', False),
    ('a Format B entry of opcode 0', entry(4) + initial(0, 1) + entry(0, s=1) + IPV4,
     'a Format B entry has opcode 0, which is reserved', False),
    ('a Format B entry of opcode 0 and data 13', entry(4) + initial(0, 13) + entry(0, s=1) + IPV4,
     'a Format B entry has opcode 0, which is reserved', True),
    ('a Format C entry of opcode 0', entry(4) + initial(2, nasl=1) + subsequent(0, 1 << 7) + entry(0, s=1) + IPV4,
     'a Format C entry has opcode 0, which is reserved', False),
    ('a Format B NAL past the NASL', entry(4) + initial(1, nasl=1, nal=2) + additional(5) + entry(0, s=1) + IPV4,
     'a Format B entry has a NAL of 2, past the end of its network action sub-stack', False),
    ('a Format C NAL past the sub-stack',
     entry(4) + initial(2, nasl=2) + subsequent(1, nal=2) + additional(5) + entry(0, s=1) + IPV4,
     'a Format C entry has a NAL of 2, past the end of its network action sub-stack', False),
    ('a Format D entry with its MSB clear',
     entry(4) + initial(1, nasl=1, nal=1) + additional(0x12345678, msb=0) + entry(0, s=1) + IPV4,
     'a Format D entry has its most significant bit clear', False),
    ('an I2E sub-stack before an HbH one', flags() + flags(1) + entry(0, s=1) + IPV4, ORDER, False),
    ('an I2E sub-stack before a Select one', flags() + flags(2) + entry(0, s=1) + IPV4, ORDER, False),
    # NOTE: A no-op Format B entry still gives the NAIs after it its scope (RFC 9994 s5.3).
    ('an I2E sub-stack of Figure 7 before an HbH one', figure7() + flags(1) + entry(0, s=1) + IPV4, ORDER, False),
    ('an I2E sub-stack before an HbH one of Figure 7', flags() + figure7(1) + entry(0, s=1) + IPV4, ORDER, False),
)

OFF = 'a Generic Associated Channel Label is off the bottom of the stack, which Wireshark flags'
TWICE = 'a Generic Associated Channel Label is in the stack more than once'
UNLIVED = 'a Generic Associated Channel Label has a TTL of 0'

#: A stack with a GAL above its bottom: what its parse warns of unset and under ``wireshark``,
#: and what a construction refuses in each, :data:`None` where it builds.
GALS = (
    ('above the bottom', entry(13) + entry(0, s=1) + IPV4, [], [OFF], None, None),
    ('more than once', entry(13) + entry(13, s=1) + ACH, [TWICE], [OFF, TWICE], TWICE, TWICE),
    ('above the bottom, of TTL 0', entry(13, ttl=0) + entry(0, s=1) + IPV4, [UNLIVED], [UNLIVED, OFF], UNLIVED, UNLIVED),
)

#: A sub-stack of each format: a Format B entry of NASL 3 and NAL 1, a Format D entry
#: and two Format C entries.
FORMATS = (entry(4) + initial(1, 0x1ABC, ihs=1, nasl=3, u=1, nal=1) + additional(0x2AAAAAAA)
           + subsequent(5, 0xABCDE) + subsequent(6, 0x12345) + entry(0, s=1) + IPV4)

#: A stack keeping to every rule, and the chain it reads as.
CONFORMING = (
    ('an Entropy Label after its indicator', entry(100) + entry(7) + entry(16, ttl=0) + entry(0, s=1) + IPV4,
     'MPLS:IPv4:UDP'),
    ('a sub-stack of each format', FORMATS, 'MPLS:IPv4:UDP'),
    ('an HbH sub-stack before an I2E one', flags(1) + flags() + entry(2, s=1) + IPV6, 'MPLS:IPv6:UDP'),
    # NOTE: A sub-stack of no opcode but 2 has no scope to order, either side (RFC 9994 s6.3).
    ('a no-op I2E sub-stack before an HbH one', noop() + flags(1) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
    ('a no-op I2E sub-stack before a Select one', noop() + flags(2) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
    ('an I2E sub-stack before a no-op HbH one', flags() + noop(1) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
    ('an I2E sub-stack before a no-op Select one', flags() + noop(2) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
    ('a no-op I2E sub-stack with a no-op Format C entry before an HbH one',
     entry(4) + initial(2, nasl=1) + subsequent(2) + flags(1) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
    # RFC 9994 Section 5.3 reads a reserved scope by the U bit, and Section 6.4 drops
    # opcode 127 only where a node lacks it; neither is a format rule.
    ('a reserved scope and opcode 127', entry(4) + initial(2, ihs=3, nasl=1) + subsequent(127) + entry(0, s=1) + IPV4,
     'MPLS:IPv4:UDP'),
    ('a sub-stack at the bottom', entry(4) + initial(2, s=1) + IPV4, 'MPLS:Raw'),
    ('a GAL at the bottom', entry(100) + entry(13, s=1, ttl=1) + ACH, 'MPLS:Generic_Associated_Channel_Label'),
)


class TestMPLSSpecialLabels(RebuildMixin, unittest.TestCase):
    """Pin the special-purpose labels against RFC 6790, RFC 5586 and RFC 9994, and the bindings."""

    def _mpls(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.mpls.protocol import MPLS
        return MPLS(data, len(data))

    def _assert_chain_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` and each layer below it rebuild byte-exactly from their info and its dict."""
        while type(layer).__name__ not in ('Raw', 'NoPayload'):
            self._assert_rebuilds(layer)
            layer = layer.payload

    def _extract(self, data: bytes, suffix: str) -> 'list':  # type: ignore[type-arg]
        import pcapkit

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, f'mpls{suffix}')
            with open(path, 'wb') as file:
                file.write(data)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extractor = pcapkit.extract(fin=path, store=True)
        return list(extractor.frame)

    ##########################################################################
    # Reading.
    ##########################################################################

    def test_a_sub_stack_reads_each_entry_as_its_format(self) -> None:
        """Format B, then the Format D entry its NAL counts, then Format C to the NASL (RFC 9994 Section 5)."""
        from pcapkit.const.mpls.label import Label

        with collect_protocol_warnings() as messages:
            layer = self._mpls(FORMATS)
        self.assertEqual(messages, [])
        self.assertEqual([(type(item).__name__, dict(item)) for item in layer.info.stack], [
            ('LabelEntry', {'label': Label.MPLS_Network_Actions, 'tc': 0, 's': False, 'ttl': 64}),
            ('InitialOpcode', {'opcode': 1, 'data': 0x1ABC, 'reserved': 0, 'ihs': 1, 's': False, 'nasl': 3,
                               'u': True, 'nal': 1}),
            ('AdditionalData', {'msb': True, 'data': 0x2AAAAAAA, 's': False}),
            ('SubsequentOpcode', {'opcode': 5, 'data': 0xABCDE, 's': False, 'u': False, 'nal': 0}),
            ('SubsequentOpcode', {'opcode': 6, 'data': 0x12345, 's': False, 'u': False, 'nal': 0}),
            ('LabelEntry', {'label': Label.IPv4_Explicit_NULL_Label, 'tc': 0, 's': True, 'ttl': 64}),
        ])
        self.assertIs(layer.protocol, Label.IPv4_Explicit_NULL_Label)
        self.assertEqual(layer.protochain.chain, 'MPLS:IPv4:UDP')
        self._assert_chain_rebuilds(layer)

    def test_the_format_d_entries_an_opcode_owns_are_as_many_as_its_nal(self) -> None:
        """A Format C entry's NAL counts the Format D entries after it, and the next one is Format C again."""
        data = (entry(4) + initial(1, nasl=4, nal=1) + additional(1) + subsequent(1, nal=1) + additional(2)
                + subsequent(1) + entry(0, s=1) + IPV4)
        layer = self._mpls(data)
        self.assertEqual([type(item).__name__ for item in layer.info.stack],
                         ['LabelEntry', 'InitialOpcode', 'AdditionalData', 'SubsequentOpcode', 'AdditionalData',
                          'SubsequentOpcode', 'LabelEntry'])
        self._assert_chain_rebuilds(layer)

    def test_the_entry_after_an_entropy_label_indicator_is_an_entropy_label(self) -> None:
        """A label, even 4, 7 or 15, so it opens no sub-stack and marks no label after it (RFC 6790 Section 3)."""
        from pcapkit.const.mpls.extended_label import ExtendedLabel
        from pcapkit.const.mpls.label import Label

        for value in (4, 7, 15):
            with self.subTest(label=value):
                with collect_protocol_warnings():
                    layer = self._mpls(entry(7) + entry(value, ttl=0) + entry(15) + entry(0, s=1) + IPV4)
                self.assertEqual([type(item).__name__ for item in layer.info.stack], ['LabelEntry'] * 4)
                self.assertEqual([type(item.label) for item in layer.info.stack], [Label, Label, Label, ExtendedLabel])
                self.assertEqual(layer.protochain.chain, 'MPLS:Raw')

    ##########################################################################
    # The hand-off.
    ##########################################################################

    def test_an_entropy_label_or_a_sub_stack_entry_hands_no_payload_on(self) -> None:
        """Whatever its bits read as a label, so even those of an IPv4 or IPv6 Explicit NULL Label."""
        from pcapkit.protocols.misc.raw.protocol import Raw

        for stack, payload, message in (
                (entry(7) + entry(0, s=1, ttl=0), IPV4, 'Entropy Label 0 is in the special-purpose range'),
                (entry(4) + initial(0, s=1), IPV4, 'a Format B entry has opcode 0, which is reserved'),
                (entry(4) + initial(2, nasl=1) + subsequent(0, 2 << 7, s=1), IPV6,
                 'a Format C entry has opcode 0, which is reserved'),
                (entry(4) + initial(1, nasl=1, nal=1) + additional(0, msb=0, s=1), IPV4,
                 'a Format D entry has its most significant bit clear'),
        ):
            with self.subTest(stack=stack.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._mpls(stack + payload)
                    self._assert_rebuilds(layer)
                self.assertEqual(messages[0], f'MPLS: {message}')
                self.assertIsNone(layer.protocol)
                self.assertIsInstance(layer.payload, Raw)
                self.assertEqual(layer.payload.data, payload)

    def test_an_entropy_label_hands_on_no_payload_its_value_is_bound_to(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry import register_mpls
        from pcapkit.protocols.link.mpls.protocol import MPLS

        table = dict(MPLS.__proto__)
        try:
            register_mpls(16, ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'))
            self.assertEqual(self._mpls(entry(16, s=1) + IPV4).protochain.chain, 'MPLS:IPv4:UDP')
            with collect_protocol_warnings() as messages:
                layer = self._mpls(entry(7) + entry(16, s=1, ttl=0) + IPV4)
            self.assertEqual(messages, [])
            self.assertIsNone(layer.protocol)
            self.assertEqual(layer.protochain.chain, 'MPLS:Raw')
        finally:
            MPLS.__proto__.clear()
            MPLS.__proto__.update(table)

    ##########################################################################
    # Rules.
    ##########################################################################

    def test_each_rule_under_each_mimic(self) -> None:
        """Wireshark reads each, flagging only label 13 with its S bit clear, so that one is as unset (#3316)."""
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        for label, data, message, flagged in RULES:
            for value in VALUES:
                unset = value is None or (value == 'wireshark' and flagged)
                expected = [f'MPLS: {message}'] if unset else []
                with self.subTest(case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        layer = self._mpls(data)
                    self.assertEqual(parsed, expected)
                    self.assertEqual(layer.data, data)
                    with collect_protocol_warnings() as rebuilt:
                        again = MPLS.from_data(layer.info)
                    self.assertEqual(again.data, data)
                    self.assertEqual(rebuilt, expected)
                    fields = MPLS._make_data(layer.info)  # pylint: disable=protected-access
                    if unset:
                        with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
                            MPLS.from_fields(**fields)
                        self.assertEqual(str(context.exception), f'MPLS: {message}')
                    else:
                        with collect_protocol_warnings() as made:
                            self.assertEqual(MPLS.from_fields(**fields).data, data)
                        self.assertEqual(made, [])

    def test_a_gal_above_the_bottom_under_each_mimic(self) -> None:
        """RFC 6423 Section 3 allows it, so only Wireshark, which flags it, warns of it, and builds it (#3359)."""
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        for label, data, unset, flagged, refused, refused_flagged in GALS:
            for value in VALUES:
                expected = [f'MPLS: {item}' for item in {None: unset, 'wireshark': flagged}.get(value, [])]
                refusal = {None: refused, 'wireshark': refused_flagged}.get(value)
                with self.subTest(case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        layer = self._mpls(data)
                    self.assertEqual(parsed, expected)
                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(MPLS.from_data(layer.info).data, data)
                    self.assertEqual(rebuilt, expected)
                    fields = MPLS._make_data(layer.info)  # pylint: disable=protected-access
                    if refusal is None:
                        with collect_protocol_warnings() as made:
                            self.assertEqual(MPLS.from_fields(**fields).data, data)
                        self.assertEqual(made, expected)
                    else:
                        with warnings.catch_warnings(), CaughtByCaller(ProtocolError), \
                                self.assertRaises(ProtocolError) as context:
                            warnings.simplefilter('ignore')
                            MPLS.from_fields(**fields)
                        self.assertEqual(str(context.exception), f'MPLS: {refusal}')

    def test_a_stack_keeping_to_the_rules_reads_and_builds_silently(self) -> None:
        from pcapkit.protocols.link.mpls.protocol import MPLS

        for label, data, chain in CONFORMING:
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = self._mpls(data)
                        made = MPLS.from_fields(**MPLS._make_data(layer.info))  # pylint: disable=protected-access
                    self.assertEqual(messages, [])
                    self.assertEqual(layer.protochain.chain, chain)
                    self.assertEqual(made.data, data)
                    self._assert_chain_rebuilds(layer)

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_then_parse(self) -> None:
        """A sub-stack entry is built from its format's fields, a label entry from its label."""
        from pcapkit.const.mpls.label import Label
        from pcapkit.protocols.link.mpls.protocol import MPLS

        actions = [{'opcode': 1, 'data': 0x1ABC, 'ihs': 1, 'nasl': 3, 'u': True, 'nal': 1}, {'data': 0x2AAAAAAA},
                   {'opcode': 5, 'data': 0xABCDE}, {'opcode': 6, 'data': 0x12345}, {'label': 0, 'ttl': 64}]
        for stack, data in (
                ([{'label': Label.MPLS_Network_Actions, 'ttl': 64}] + actions, FORMATS),
                ([{'label': 4, 'ttl': 64}] + actions, FORMATS),
                ([{'label': 100, 'ttl': 64}, {'label': Label.Entropy_Label_Indicator, 'ttl': 64}, {'label': 16},
                  {'label': 0, 'ttl': 64}], CONFORMING[0][1]),
                # each field of an entry defaults to zero, but a Format D entry's most significant bit
                ([{'label': 4}, {'opcode': 1, 'nasl': 1, 'nal': 1}, {}, {}],
                 entry(4, ttl=0) + initial(1, nasl=1, nal=1) + additional(0) + entry(0, s=1, ttl=0) + IPV4),
        ):
            with self.subTest(stack=stack):
                made = MPLS.from_fields(stack=stack, payload=IPV4)
                self.assertEqual(made.data, data)
                parsed = self._mpls(made.data)
                self.assertEqual(parsed.info.stack, made.info.stack)
                self._assert_chain_rebuilds(parsed)

    def test_make_refuses_what_a_sub_stack_entry_cannot_hold(self) -> None:
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        mna, opcode, owed = {'label': 4}, {'opcode': 1, 'nasl': 1}, {'opcode': 1, 'nasl': 1, 'nal': 1}
        for stack, message in (
                ([mna, {'label': 1}], 'label stack entry 1 is in a network action sub-stack, whose format has no label'),
                ([mna, opcode, {'label': 0}],
                 'label stack entry 2 is in a network action sub-stack, whose format has no label'),
                ([mna, {'opcode': 128}], 'invalid opcode: 128'),
                ([mna, {'opcode': True}], 'invalid opcode: True'),
                ([mna, {'opcode': 2, 'data': 1 << 13}], 'invalid data: 8192'),
                ([mna, {'opcode': 2, 'reserved': 2}], 'invalid R: 2'),
                ([mna, {'opcode': 2, 'ihs': 4}], 'invalid IHS: 4'),
                ([mna, {'opcode': 2, 'nasl': 16}], 'invalid NASL: 16'),
                ([mna, {'opcode': 2, 'u': 2}], 'invalid U: 2'),
                ([mna, {'opcode': 2, 'nal': 8}], 'invalid NAL: 8'),
                ([mna, opcode, {'opcode': 1, 'data': 1 << 20}], 'invalid data: 1048576'),
                ([mna, owed, {'msb': 2}], 'invalid most significant bit: 2'),
                ([mna, owed, {'data': 1 << 30}], 'invalid data: 1073741824'),
                ([mna, {'opcode': 2, 's': True}, {}],
                 'label stack entry 1 has its S bit set, but is not the bottom of the stack'),
        ):
            with self.subTest(stack=stack):
                with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
                    MPLS.from_fields(stack=stack)
                self.assertEqual(str(context.exception), f'MPLS: {message}')

    ##########################################################################
    # Cuts.
    ##########################################################################

    def test_a_cut_before_a_rule_reads_it_is_not_checked(self) -> None:
        """On its own, a TTL octet the data ends before is a zero the cut left, which no TTL rule reads (#2880)."""
        for data, expected in ((entry(13, s=1, ttl=1)[:3], []),
                               (entry(7) + entry(16, ttl=1)[:3], []),
                               (entry(4) + initial(1, nasl=1, nal=2)[:3], []),
                               (entry(4) + initial(2, nasl=1)[:2], []),
                               (entry(7, s=1)[:3], ['MPLS: an Entropy Label Indicator is at the bottom of the stack']),
                               (entry(4) + initial(0)[:3], ['MPLS: a Format B entry has opcode 0, which is reserved'])):
            with self.subTest(data=data.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._mpls(data)
                self.assertEqual(messages, expected)
                self.assertEqual(layer.info.get('__short_read__'), ('stack', len(data)))
                self.assertEqual(layer.data, data)

    ##########################################################################
    # Dispatch.
    ##########################################################################

    def test_linktype_219_holds_the_stack_as_its_link_layer(self) -> None:
        frames = ((entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
                  (entry(100) + entry(2, s=1) + IPV6, 'MPLS:IPv6:UDP'),
                  (entry(100, s=1) + IPV4, 'MPLS:Raw'))
        for build, suffix in ((pcap, '.pcap'), (pcapng, '.pcapng')):
            with self.subTest(format=suffix):
                extracted = self._extract(build(219, tuple(frame for frame, _ in frames)), suffix)
                self.assertEqual([frame.protochain.chain for frame in extracted], [chain for _, chain in frames])
                for frame in extracted:
                    self._assert_chain_rebuilds(frame.payload)

    def test_ip_protocol_137_hands_it_the_payload(self) -> None:
        """MPLS-in-IP, over IPv4 and IPv6 alike (RFC 4023 Section 3)."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        stack = entry(0, s=1) + IPV4
        for klass, data, chain in ((IPv4, wire.ipv4(stack, proto=137), 'IPv4:MPLS:IPv4:UDP'),
                                   (IPv6, wire.ipv6(stack, nxt=137), 'IPv6:MPLS:IPv4:UDP')):
            with self.subTest(layer=klass.__name__):
                layer = klass(data, len(data))
                self.assertEqual(layer.protochain.chain, chain)
                self._assert_chain_rebuilds(layer)

    def test_udp_port_6635_hands_it_the_payload(self) -> None:
        """MPLS-in-UDP (RFC 7510 Section 3), by its destination port, whatever its source port."""
        from pcapkit.protocols.transport.udp.protocol import UDP

        stack = entry(2, s=1) + IPV6
        for sport, dport in ((49152, 6635), (5000, 6635)):
            data = wire.udp(stack, sport=sport, dport=dport)
            with self.subTest(sport=sport, dport=dport):
                layer = UDP(data, len(data))
                self.assertEqual(layer.protochain.chain, 'UDP:MPLS:IPv6:UDP')
                self._assert_chain_rebuilds(layer)

    def test_the_registries_bind_it(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.transport.udp.protocol import UDP

        package = ModuleDescriptor('pcapkit.protocols.link', 'MPLS')
        module = ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS')
        for cls, table, code, descriptor in ((Frame, Frame.__proto__, LinkType.MPLS, package),
                                             (PCAPNG, PCAPNG.__proto__, LinkType.MPLS, package),
                                             (Internet, Internet.__proto__, TransType.MPLS_in_IP, module),
                                             (UDP, UDP.__dstport__, 6635, module)):
            with self.subTest(table=cls.__name__, code=code):
                self.assertEqual(table[code], descriptor)
                self.assertIs(cls._lookup_next_layer(table, code), MPLS)  # pylint: disable=protected-access
        self.assertNotIn(6635, UDP.__proto__)


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads each stack as the ``scapy`` rows have it, and binds as they do."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_reads_each_entry_as_a_label_stack_entry(self) -> None:
        """Through the S bit, checking no rule, where MPLS reads a sub-stack's entries by their formats."""
        from scapy.contrib.mpls import MPLS as ScapyMPLS

        from pcapkit.protocols.link.mpls.protocol import MPLS

        cases = RULES + tuple((label, data, None, False) for label, data, _ in CONFORMING)
        for label, data, _, _ in cases:
            with self.subTest(case=label):
                with mimic('scapy'), collect_protocol_warnings() as messages:
                    length = 4 * len(MPLS(data, len(data)).info.stack)
                self.assertEqual(messages, [])
                words = [struct.unpack('!I', data[offset:offset + 4])[0] for offset in range(0, length, 4)]
                entries = []
                layer = ScapyMPLS(data)
                while isinstance(layer, ScapyMPLS):
                    entries.append((layer.label, layer.cos, layer.s, layer.ttl))
                    layer = layer.payload
                self.assertEqual(entries, [(word >> 12, word >> 9 & 7, word >> 8 & 1, word & 0xFF) for word in words])

    def test_scapy_binds_ip_protocol_137_and_udp_destination_port_6635_alone(self) -> None:
        """As MPLS does; the departure is LinkType 219, which Scapy binds to no layer."""
        from scapy.config import conf
        from scapy.contrib.mpls import MPLS as ScapyMPLS
        from scapy.layers.inet import IP
        from scapy.layers.inet import UDP as ScapyUDP
        from scapy.layers.inet6 import IPv6

        from pcapkit.protocols.transport.udp.protocol import UDP

        self.assertNotIn(219, conf.l2types.num2layer)
        stack = entry(0, s=1) + IPV4
        self.assertIsInstance(IP(wire.ipv4(stack, proto=137)).payload, ScapyMPLS)
        self.assertIsInstance(IPv6(wire.ipv6(stack, nxt=137)).payload, ScapyMPLS)
        self.assertIsInstance(ScapyUDP(wire.udp(stack, sport=49152, dport=6635)).payload, ScapyMPLS)
        data = wire.udp(stack, sport=6635, dport=50000)
        self.assertNotIsInstance(ScapyUDP(data).payload, ScapyMPLS)
        with mimic('scapy'):
            self.assertEqual(UDP(data, len(data)).protochain.chain, 'UDP:Raw')


@unittest.skipUnless(HAS_DPKT, 'dpkt is not installed')
class TheInstalledDpktTests(unittest.TestCase):
    """dpkt binds MPLS to no IP protocol, UDP port or LinkType, as the ``dpkt`` rows have it."""

    def test_dpkt_keeps_each_payload_as_octets(self) -> None:
        import dpkt

        stack = entry(0, s=1) + IPV4
        self.assertIsInstance(dpkt.ip.IP(wire.ipv4(stack, proto=137)).data, bytes)
        self.assertIsInstance(dpkt.ip6.IP6(wire.ipv6(stack, nxt=137)).data, bytes)
        self.assertEqual(dpkt.udp.UDP(wire.udp(stack, sport=49152, dport=6635)).data, stack)
        self.assertNotIn(219, {value for name, value in vars(dpkt.pcap).items() if name.startswith('DLT_')})


if __name__ == '__main__':
    unittest.main()
