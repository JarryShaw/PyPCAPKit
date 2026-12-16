# -*- coding: utf-8 -*-
"""GitHub issue #3013: the MPLS label stack, read on its own and behind EtherType and PPP.

:class:`~pcapkit.protocols.link.mpls.protocol.MPLS` reads the :rfc:`3032` label stack
entries through the first with its Bottom of Stack bit set, and the label after an
Extension Label as an extended special-purpose one (:rfc:`7274`). It hands the payload
on only under an IPv4 or IPv6 Explicit NULL Label at the bottom, since the stack names
no protocol for it (RFC 3032 Section 2.2), and keeps any other payload raw rather than
guess it from its first nibble. A value rule of RFC 3032, RFC 7274 or RFC 9017 broken,
and an Implicit NULL Label, which RFC 3032 says never appears in the encapsulation,
warn on a parse and a rebuild and are refused on a fresh construction, and are silent
under each value of ``PCAPKIT_MIMIC``, as :class:`TheInstalledScapyTests` checks
against Scapy 2.8.0 itself. Ethernet, its VLAN tags and GRE dispatch EtherTypes 0x8847
and 0x8848 to it, and PPP its protocols 0x0281 and 0x0283. Every octet string here is
built by hand, and every layer rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import os
import re
import struct
import tempfile
import unittest
import warnings

from tests._support import HAS_SCAPY, VALUES, collect_protocol_warnings, mimic, skip_unless_pinned
from tests.protocols.link._captures import RebuildMixin, pcap, pcapng

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An IPv4 header (protocol UDP) and an 8-octet UDP header, 10.0.0.1 to 10.0.0.2.
IPV4 = bytes.fromhex('4500001c00010000401166ce' '0a000001' '0a000002') + bytes.fromhex('3039003500080000')

#: An IPv6 header (next header UDP) and an 8-octet UDP header, ::1 to ::2.
IPV6 = (bytes.fromhex('6000000000081140') + bytes(15) + b'\x01' + bytes(15) + b'\x02'
        + bytes.fromhex('3039003500080000'))

#: Ethernet addresses: destination, then source.
MACS = bytes.fromhex('001122334455' '66778899aabb')


def entry(label: int, tc: int = 0, s: int = 0, ttl: int = 64) -> bytes:
    """A label stack entry (RFC 3032 Section 2.1)."""
    return struct.pack('!I', label << 12 | tc << 9 | s << 8 | ttl)


#: A stack breaking each value rule or holding an Implicit NULL Label, and what its parse warns of.
RULES = (
    ('Router Alert at the bottom', entry(1, s=1) + IPV4, 'a Router Alert Label is at the bottom of the stack'),
    ('Implicit NULL at the bottom', entry(3, s=1) + IPV4, 'an Implicit NULL Label is in the stack'),
    ('Implicit NULL above the bottom', entry(3) + entry(0, s=1) + IPV4, 'an Implicit NULL Label is in the stack'),
    ('Extension Label at the bottom', entry(15, s=1) + IPV4, 'an Extension Label is at the bottom of the stack'),
    ('label 0 after an Extension Label', entry(15) + entry(0, s=1) + IPV4, 'label 0 follows an Extension Label'),
    ('label 15 after an Extension Label', entry(15) + entry(15) + entry(0, s=1) + IPV4,
     'label 15 follows an Extension Label'),
)

#: A stack keeping to every rule, with no Implicit NULL Label, and the chain it reads as.
CONFORMING = (
    ('Router Alert above the bottom', entry(1) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
    # RFC 4182 Section 2: an Explicit NULL Label is legal anywhere in the stack.
    ('Explicit NULL above the bottom', entry(2) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
    ('label 16 after an Extension Label', entry(15) + entry(16) + entry(2, s=1) + IPV6, 'MPLS:IPv6:UDP'),
    ('an extended label at the bottom', entry(15) + entry(16, s=1) + IPV4, 'MPLS:Raw'),
)


class TestMPLS(RebuildMixin, unittest.TestCase):
    """Pin the label stack against RFC 3032, RFC 7274 and RFC 9017."""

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
    # The stack.
    ##########################################################################

    def test_each_entry_reads_its_fields(self) -> None:
        from pcapkit.const.mpls.label import Label

        data = entry(100, tc=5, ttl=255) + entry(0xFFFFF, tc=7, ttl=1) + entry(0, s=1) + IPV4
        layer = self._mpls(data)
        self.assertEqual([(item.label, item.tc, item.s, item.ttl) for item in layer.info.stack],
                         [(100, 5, False, 255), (0xFFFFF, 7, False, 1), (Label.IPv4_Explicit_NULL_Label, 0, True, 64)])
        self.assertEqual((layer.name, layer.alias, layer.length), ('Multiprotocol Label Switching', 'MPLS', 12))
        self.assertIs(layer.protocol, Label.IPv4_Explicit_NULL_Label)
        self.assertEqual(layer.protochain.chain, 'MPLS:IPv4:UDP')
        self.assertEqual(layer.data, data)
        self._assert_chain_rebuilds(layer)

    def test_a_label_is_a_member_below_16_and_an_int_from_16(self) -> None:
        from pcapkit.const.mpls.label import Label

        # NOTE: An MPLS Network Actions label and an Entropy Label Indicator take an entry of their own
        # after them, a no-operation Format B one and an Entropy Label (#3742).
        follow = {4: struct.pack('!I', 2 << 25), 7: entry(16, ttl=0)}
        for value in (0, 1, 2, 4, 5, 7, 12, 13, 14, 16, 17, 0xFFFFF):
            with self.subTest(label=value):
                with collect_protocol_warnings() as messages:
                    data = entry(value) + follow.get(value, b'') + entry(0, s=1) + IPV4
                    label = self._mpls(data).info.stack[0].label
                self.assertEqual(messages, [])
                self.assertEqual(label, value)
                if value < 16:
                    self.assertIsInstance(label, Label)
                else:
                    self.assertIs(type(label), int)

    def test_the_label_after_an_extension_label_is_an_extended_one(self) -> None:
        """Only the one label after it: the label after that is read as usual (RFC 7274 Section 3.1)."""
        from pcapkit.const.mpls.extended_label import ExtendedLabel
        from pcapkit.const.mpls.label import Label

        layer = self._mpls(entry(15) + entry(16) + entry(15) + entry(17) + entry(2, s=1) + IPV6)
        labels = [item.label for item in layer.info.stack]
        self.assertEqual(labels, [15, 16, 15, 17, 2])
        self.assertEqual([type(label) for label in labels], [Label, ExtendedLabel, Label, ExtendedLabel, Label])
        self.assertIs(labels[1], ExtendedLabel.Metadata_Label_Indicator)
        self.assertIs(layer.protocol, Label.IPv6_Explicit_NULL_Label)
        self.assertEqual(layer.protochain.chain, 'MPLS:IPv6:UDP')
        self._assert_chain_rebuilds(layer)

    ##########################################################################
    # The hand-off.
    ##########################################################################

    def test_an_explicit_null_label_at_the_bottom_hands_the_payload_on(self) -> None:
        for data, chain in ((entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
                            (entry(2, s=1) + IPV6, 'MPLS:IPv6:UDP'),
                            (entry(100) + entry(200) + entry(0, s=1) + IPV4, 'MPLS:IPv4:UDP'),
                            (entry(0) + entry(2, s=1) + IPV6, 'MPLS:IPv6:UDP')):
            with self.subTest(stack=data[:-len(IPV4 if 'IPv4' in chain else IPV6)].hex()):
                layer = self._mpls(data)
                self.assertEqual(layer.protochain.chain, chain)
                self._assert_chain_rebuilds(layer)

    def test_any_other_payload_is_kept_raw(self) -> None:
        """Only the binding of the label at the bottom names the payload, so its first nibble is no guide."""
        from pcapkit.const.mpls.label import Label
        from pcapkit.protocols.misc.raw.protocol import Raw

        ach = bytes.fromhex('10000007') + bytes(4)
        for stack, payload, protocol in ((entry(100, s=1), IPV4, 100),
                                         (entry(0) + entry(100, s=1), IPV4, 100),
                                         (entry(16, s=1), IPV6, 16),
                                         (entry(13, s=1), ach, Label.Generic_Associated_Channel_Label),
                                         (entry(15) + entry(16, s=1), IPV4, None)):
            with self.subTest(stack=stack.hex()):
                layer = self._mpls(stack + payload)
                self.assertEqual(layer.protocol, protocol)
                self.assertIsInstance(layer.payload, Raw)
                self.assertEqual(layer.payload.data, payload)
                self._assert_rebuilds(layer)

    ##########################################################################
    # Rules.
    ##########################################################################

    def test_each_rule_under_each_mimic(self) -> None:
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        for label, data, message in RULES:
            for value in VALUES:
                expected = [] if value else [f'MPLS: {message}']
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
                    if value:
                        with collect_protocol_warnings() as made:
                            self.assertEqual(MPLS.from_fields(**fields).data, data)
                        self.assertEqual(made, [])
                    else:
                        with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
                            MPLS.from_fields(**fields)
                        self.assertEqual(str(context.exception), f'MPLS: {message}')

    def test_a_stack_keeping_to_the_rules_reads_and_builds_silently(self) -> None:
        from pcapkit.protocols.link.mpls.protocol import MPLS

        for label, data, chain in CONFORMING:
            with self.subTest(case=label):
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
        from pcapkit.const.mpls.extended_label import ExtendedLabel
        from pcapkit.const.mpls.label import Label
        from pcapkit.protocols.link.mpls.protocol import MPLS

        flow = entry(15, ttl=0) + entry(18, ttl=0) + entry(0, s=1, ttl=0) + IPV4
        for fields, data, chain in (
                ({'stack': [{'label': 100, 'tc': 7, 'ttl': 255}, {'label': 2, 'ttl': 64}], 'payload': IPV6},
                 entry(100, tc=7, ttl=255) + entry(2, s=1) + IPV6, 'MPLS:IPv6:UDP'),
                ({'stack': [{'label': Label.Extension_Label}, {'label': ExtendedLabel.Flow_ID_Label_Indicator},
                            {'label': Label.IPv4_Explicit_NULL_Label, 's': True}], 'payload': IPV4},
                 flow, 'MPLS:IPv4:UDP'),
                ({'stack': [{'label': 15}, {'label': 18}, {'label': 0}], 'payload': IPV4}, flow, 'MPLS:IPv4:UDP'),
        ):
            with self.subTest(fields=fields):
                made = MPLS.from_fields(**fields)
                self.assertEqual(made.data, data)
                parsed = self._mpls(made.data)
                self.assertEqual(parsed.protochain.chain, chain)
                self.assertEqual(parsed.info.stack, made.info.stack)
                self._assert_chain_rebuilds(parsed)

    def test_make_defaults_each_entry_to_an_ipv4_explicit_null(self) -> None:
        """Label, TC and TTL zero, and the S bit set on the last entry alone."""
        from pcapkit.const.mpls.label import Label
        from pcapkit.protocols.link.mpls.protocol import MPLS

        made = MPLS.from_fields()
        self.assertEqual(made.data, entry(0, s=1, ttl=0))
        self.assertEqual([(item.label, item.tc, item.s, item.ttl) for item in made.info.stack],
                         [(Label.IPv4_Explicit_NULL_Label, 0, True, 0)])
        self.assertEqual(MPLS.from_fields(stack=[{}, {}]).data, entry(0, ttl=0) + entry(0, s=1, ttl=0))

    def test_make_refuses_a_stack_it_cannot_build(self) -> None:
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        for stack, message in (
                ([], 'the label stack has no entry'),
                (['x'], "label stack entry 0 is not a mapping: 'x'"),
                ([{'label': True}], 'invalid label: True'),
                ([{'label': 2.0}], 'invalid label: 2.0'),
                ([{'label': -1}], 'invalid label: -1'),
                ([{'label': 1 << 20}], 'invalid label: 1048576'),
                ([{'label': 'IPv4_Explicit_NULL_Label'}], "invalid label: 'IPv4_Explicit_NULL_Label'"),
                ([{'tc': 8}], 'invalid TC: 8'),
                ([{'s': 2}], 'invalid S: 2'),
                ([{'ttl': 256}], 'invalid TTL: 256'),
                ([{'s': True}, {}], 'label stack entry 0 has its S bit set, but is not the bottom of the stack'),
                ([{'s': False}], 'label stack entry 0 is the bottom of the stack, but has its S bit clear'),
                ([{}, {'s': 0}], 'label stack entry 1 is the bottom of the stack, but has its S bit clear'),
        ):
            with self.subTest(stack=stack):
                with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
                    MPLS.from_fields(stack=stack)
                self.assertEqual(str(context.exception), f'MPLS: {message}')

    ##########################################################################
    # Cuts.
    ##########################################################################

    def test_on_its_own_a_stack_the_data_ends_inside_is_a_short_read(self) -> None:
        """Its rebuild keeps the last entry's S bit clear, which a construction refuses (#2880)."""
        for data in (entry(100), entry(100) + entry(0, s=1)[:2], entry(15), b'\x00', b'\x00\x01',
                     entry(0, s=1)[:3]):
            with self.subTest(data=data.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._mpls(data)
                self.assertEqual(messages, [])
                self.assertEqual(layer.info.get('__short_read__'), ('stack', len(data)))
                self.assertEqual(layer.data, data)
                self._assert_rebuilds(layer)

    def test_a_cut_before_a_rule_reads_it_is_not_checked(self) -> None:
        """A cut ending before the S bit leaves a zero; one after it still reads the rule."""
        for data, expected in ((entry(1, s=1)[:2], []), (entry(15)[:2], []),
                               (entry(1, s=1)[:3], ['MPLS: a Router Alert Label is at the bottom of the stack'])):
            with self.subTest(data=data.hex()):
                with collect_protocol_warnings() as messages:
                    layer = self._mpls(data)
                self.assertEqual(messages, expected)
                self.assertIsNotNone(layer.info.get('__short_read__'))

    def test_in_a_frame_a_stack_the_data_ends_inside_is_refused(self) -> None:
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.contextvars import frame_depth
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        for data in (entry(100), entry(100) + b'\x00\x00', b'\x00\x01'):
            with self.subTest(data=data.hex()):
                token = frame_depth.set(1)
                try:
                    # In a frame the payload's length goes below zero, which the schema warns of.
                    with warnings.catch_warnings(), CaughtByCaller(ProtocolError), \
                            self.assertRaises(ProtocolError) as context:
                        warnings.simplefilter('ignore')
                        MPLS(data, len(data))
                finally:
                    frame_depth.reset(token)
                self.assertEqual(str(context.exception),
                                 f'MPLS: the label stack runs past the end of the data ({len(data)} octets)')

    def test_the_layer_before_keeps_a_stack_the_data_ends_inside(self) -> None:
        """Quietly, as Raw holding the refusal, even with no frame around it (#1404)."""
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.raw.protocol import Raw

        for data in (entry(100), entry(100) + b'\x00\x00', b'\x00\x01'):
            frame = MACS + b'\x88\x47' + data
            with self.subTest(data=data.hex()):
                with self.assertNoLogs('pcapkit', level='DEBUG'), collect_protocol_warnings() as messages:
                    ethernet = Ethernet(frame, len(frame))
                self.assertEqual(messages, [])
                self.assertIsInstance(ethernet.payload, Raw)
                self.assertEqual(ethernet.payload.info.error,
                                 f'MPLS: the label stack runs past the end of the data ({len(data)} octets)')
                self.assertEqual(ethernet.data, frame)
                self._assert_rebuilds(ethernet)

    def test_no_octet_holds_no_stack(self) -> None:
        """No entry is zero-filled from no octet, so even on its own the parse is refused."""
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
            MPLS(b'', 0)
        self.assertEqual(str(context.exception), 'MPLS: the label stack runs past the end of the data (0 octets)')

    ##########################################################################
    # Dispatch.
    ##########################################################################

    def test_ethertypes_0x8847_and_0x8848(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for ethertype in (b'\x88\x47', b'\x88\x48'):
            for body, chain in ((entry(0, s=1) + IPV4, 'Ethernet:MPLS:IPv4:UDP'),
                                (entry(100) + entry(2, s=1) + IPV6, 'Ethernet:MPLS:IPv6:UDP')):
                frame = MACS + ethertype + body
                with self.subTest(ethertype=ethertype.hex(), chain=chain):
                    ethernet = Ethernet(frame, len(frame))
                    self.assertEqual(ethernet.protochain.chain, chain)
                    self._assert_chain_rebuilds(ethernet)

    def test_ppp_protocols_0x0281_and_0x0283(self) -> None:
        """RFC 5332 Section 5 sends both on 0x0281, but 0x0283 is still assigned, and read."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for number in (b'\x02\x81', b'\x02\x83'):
            frame = b'\xff\x03' + number + entry(0, s=1) + IPV4
            with self.subTest(protocol=number.hex()):
                ppp = PPP(frame, len(frame))
                self.assertEqual(ppp.protochain.chain, 'PPP:MPLS:IPv4:UDP')
                self._assert_chain_rebuilds(ppp)

    def test_a_vlan_tag_and_gre_dispatch_it_as_ethernet_does(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.link.gre.protocol import GRE

        tagged = MACS + b'\x81\x00' + b'\x00\x01' + b'\x88\x47' + entry(0, s=1) + IPV4
        ethernet = Ethernet(tagged, len(tagged))
        self.assertEqual(ethernet.protochain.chain, 'Ethernet:C-Tag:MPLS:IPv4:UDP')
        self._assert_chain_rebuilds(ethernet)
        data = struct.pack('!HH', 0, 0x8847) + entry(2, s=1) + IPV6
        gre = GRE(data, len(data))
        self.assertEqual(gre.protochain.chain, 'GRE:MPLS:IPv6:UDP')
        self._assert_chain_rebuilds(gre)

    def test_captures_read_it_on_ethernet_and_ppp_links(self) -> None:
        records = {
            1: ((MACS + b'\x88\x47' + entry(0, s=1) + IPV4, 'Ethernet:MPLS:IPv4:UDP'),
                (MACS + b'\x88\x48' + entry(100) + entry(2, s=1) + IPV6, 'Ethernet:MPLS:IPv6:UDP'),
                (MACS + b'\x88\x47' + entry(100, s=1) + IPV4, 'Ethernet:MPLS:Raw'),
                # the stack the data ends inside is the Ethernet payload, as Raw named for its EtherType
                (MACS + b'\x88\x47' + entry(100), 'Ethernet:MPLS')),
            9: ((b'\xff\x03\x02\x81' + entry(0, s=1) + IPV4, 'PPP:MPLS:IPv4:UDP'),
                (b'\xff\x03\x02\x83' + entry(2, s=1) + IPV6, 'PPP:MPLS:IPv6:UDP')),
        }
        for linktype, frames in records.items():
            for build, suffix in ((pcap, '.pcap'), (pcapng, '.pcapng')):
                with self.subTest(linktype=linktype, format=suffix):
                    extracted = self._extract(build(linktype, tuple(frame for frame, _ in frames)), suffix)
                    self.assertEqual([frame.protochain.chain for frame in extracted], [chain for _, chain in frames])
                    for frame in extracted:
                        self._assert_chain_rebuilds(frame.payload)

    ##########################################################################
    # Registry.
    ##########################################################################

    def test_the_registries_hold_it(self) -> None:
        from pcapkit.const.mpls.label import Label
        from pcapkit.const.ppp.protocol import Protocol
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.protocols.misc.raw.protocol import Raw

        self.assertEqual(MPLS.__proto_key__, (Label, True))
        self.assertEqual(dict(MPLS._shipped_proto), {  # pylint: disable=protected-access
            Label.IPv4_Explicit_NULL_Label: ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
            Label.IPv6_Explicit_NULL_Label: ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
        })
        for code, klass in ((Label.IPv4_Explicit_NULL_Label, IPv4), (2, IPv6), (100, Raw),
                            (Label.Router_Alert_Label, Raw), (None, Raw)):
            with self.subTest(label=code):
                self.assertIs(MPLS._lookup_next_layer(MPLS.__proto__, code), klass)  # pylint: disable=protected-access
        self.assertNotIn(None, MPLS.__proto__)
        descriptor = ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS')
        for cls, codes in ((Link, (EtherType.MPLS, EtherType.MPLS_with_upstream_assigned_label)),
                           (PPP, (Protocol.MPLS_Unicast, Protocol.MPLS_Multicast))):
            for code in codes:
                with self.subTest(table=cls.__name__, code=code):
                    self.assertEqual(cls.__proto__[code], descriptor)
                    self.assertIs(cls._lookup_next_layer(cls.__proto__, code), MPLS)  # pylint: disable=protected-access
        self.assertIs(MPLS.index_member(), EtherType.MPLS)
        self.assertEqual(MPLS.__index__(), 0x8847)

    def test_register_mpls_binds_a_label_and_restores_one(self) -> None:
        from pcapkit.const.mpls.label import Label
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry import register_mpls
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.warnings import RegistryWarning

        ipv4 = ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4')
        shipped = MPLS.__proto__[Label.IPv4_Explicit_NULL_Label]
        table = dict(MPLS.__proto__)
        try:
            register_mpls(16, ipv4)
            self.assertEqual(self._mpls(entry(16, s=1) + IPV4).protochain.chain, 'MPLS:IPv4:UDP')
            with self.assertWarnsRegex(RegistryWarning, r'^label .+ already registered, overwriting '):
                register_mpls(Label.IPv4_Explicit_NULL_Label, IPv6)
            self.assertEqual(self._mpls(entry(0, s=1) + IPV6).protochain.chain, 'MPLS:IPv6:UDP')
            with self.assertWarns(RegistryWarning):
                register_mpls(Label.IPv4_Explicit_NULL_Label, ipv4)
            self.assertIs(MPLS.__proto__[Label.IPv4_Explicit_NULL_Label], shipped)
        finally:
            MPLS.__proto__.clear()
            MPLS.__proto__.update(table)

    def test_registering_the_entry_a_label_holds_changes_nothing(self) -> None:
        """The same class, or a descriptor equal to the one held, is kept as it is, quietly (#1364)."""
        from pcapkit.const.mpls.label import Label
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.warnings import RegistryWarning

        ipv4 = ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4')
        table = dict(MPLS.__proto__)
        try:
            MPLS.register(16, IPv4)
            for code, protocol in ((16, IPv4), (Label.IPv4_Explicit_NULL_Label, ipv4)):
                held = dict(MPLS.__proto__)
                with self.subTest(label=code), warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    MPLS.register(code, protocol)
                    self.assertEqual([str(item.message) for item in caught
                                      if issubclass(item.category, RegistryWarning)], [])
                    self.assertEqual(dict(MPLS.__proto__), held)
                    self.assertIs(MPLS.__proto__[code], held[code])
        finally:
            MPLS.__proto__.clear()
            MPLS.__proto__.update(table)

    def test_register_mpls_refuses_what_is_no_label(self) -> None:
        from pcapkit.const.mpls.extended_label import ExtendedLabel
        from pcapkit.foundation.registry import register_mpls
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.utilities.exceptions import RegistryError

        table = dict(MPLS.__proto__)
        for code, shown in ((True, 'True'), ('16', "'16'"), (16.0, '16.0'),
                            (ExtendedLabel.Metadata_Label_Indicator, 'a member of ExtendedLabel: ')):
            with self.subTest(code=code):
                with self.assertRaisesRegex(RegistryError, '^MPLS: code must be an int or a member of Label, '
                                                           f'not {re.escape(shown)}'):
                    register_mpls(code, IPv4)  # type: ignore[arg-type]
                self.assertEqual(dict(MPLS.__proto__), table)


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads each stack as the ``scapy`` rows have it: every entry, checking no rule."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_reads_each_entry_as_mpls_does(self) -> None:
        from scapy.contrib.mpls import MPLS as ScapyMPLS

        from pcapkit.protocols.link.mpls.protocol import MPLS

        for label, data, _ in RULES + CONFORMING:
            with self.subTest(case=label), mimic('scapy'), collect_protocol_warnings() as messages:
                stack = [(int(item.label), item.tc, int(item.s), item.ttl) for item in MPLS(data, len(data)).info.stack]
            entries = []
            layer = ScapyMPLS(data)
            while isinstance(layer, ScapyMPLS):
                entries.append((layer.label, layer.cos, layer.s, layer.ttl))
                layer = layer.payload
            with self.subTest(case=label):
                self.assertEqual(messages, [])
                self.assertEqual(entries, stack)

    def test_scapy_guesses_the_payload_mpls_keeps_raw(self) -> None:
        """The departure: Scapy reads IPv4 off the first nibble under label 100 (RFC 3032 Section 2.2)."""
        from scapy.contrib.mpls import MPLS as ScapyMPLS
        from scapy.layers.inet import IP

        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.protocols.misc.raw.protocol import Raw

        data = entry(100, s=1) + IPV4
        self.assertIsInstance(ScapyMPLS(data).payload, IP)
        with mimic('scapy'):
            self.assertIsInstance(MPLS(data, len(data)).payload, Raw)


if __name__ == '__main__':
    unittest.main()
