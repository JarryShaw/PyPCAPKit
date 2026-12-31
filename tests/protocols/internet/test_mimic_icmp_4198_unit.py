# -*- coding: utf-8 -*-
"""ICMP, ICMPv4 and ICMPv6 pick each Mimic Mode verdict through ``engine_verdict``. C.f. #4198.

Each member's ``MIMIC_RULES`` maps its sites to their engines' verdicts, read through
:func:`~pcapkit.utilities.conformance.engine_verdict`; a verdict worked out from the octets
is a callable, and a structural refusal, as of the RFC 4884 extension header the octets past
an original datagram do not hold, refuses on every path but under the engine reading it.

"""
import importlib
import io
import re
import types
import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Classes of the RFC 4884 objects a sub-object or piece site is called with.
MPLS, IIO, IDENT = 1, 2, 3


def aro(length: int, short: bool) -> 'tuple[Any, Any]':
    """A layer and an ARO schema of ``length``, whose EUI-64 the layer finds ``short``."""
    return types.SimpleNamespace(_aro_eui64_short=lambda schema: short), types.SimpleNamespace(length=length)


def nd_option(declared: int, fields: int) -> 'tuple[Any, Any]':
    """A Source Link-Layer Address option, its Length declaring ``declared`` octets, its fields ``fields`` (#4356)."""
    from pcapkit.const.icmpv6.nd_option import NDOption
    from pcapkit.corekit.fields.collections import LengthMismatch

    return (types.SimpleNamespace(type=NDOption.Source_Link_layer_Address),
            LengthMismatch(declared, fields, False, 0, 64))


def report(records: bytes, data: bytes, count: int) -> 'Any':
    """An MLDv2 Report schema of ``count`` records, holding ``records`` and then ``data``."""
    return types.SimpleNamespace(__buffer__={'records': records}, data=data, num_records=count)


#: Each site's calls, as ``(args, {engine: verdict})``, by the module holding its table.
EXPECTED = {
    'pcapkit.protocols.internet.icmp.mimic': {
        'interface_identification': [((), {'wireshark': 'accept'})],
        'interface_probe': [((), {'wireshark': 'accept'})],
        'original_datagram_short': [
            (('ICMPv4', 3), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('ICMPv6', 1), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('ICMPv4', 42), {'wireshark': 'accept'}),
            (('ICMPv6', 4), {'wireshark': 'accept'}),
        ],
        'original_datagram_tail': [((), {'wireshark': 'accept'})],
        'extension_header_short': [((), {'wireshark': 'accept'})],
        'extension_header': [
            (('ICMPv4', 11), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('ICMPv6', 3), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('ICMPv4', 42), {'wireshark': 'accept'}),
            (('ICMPv6', 160), {'wireshark': 'accept'}),
        ],
        'extension_excess': [((), {'wireshark': 'accept'})],
        'extension_version': [((0,), {'wireshark': 'undecoded'}), ((1,), {}), ((2,), {}),
                              ((3,), {'wireshark': 'undecoded'})],
        'object_pieces': [((MPLS,), {'wireshark': 'accept'}), ((IIO,), {'wireshark': 'accept'}),
                          ((IDENT,), {})],
        'sub_object_afi': [((IIO,), {'wireshark': 'accept'}), ((IDENT,), {})],
        'sub_object_family': [((IIO,), {'wireshark': 'accept', 'scapy': 'accept'}), ((IDENT,), {})],
        'sub_object_name_length': [
            ((IIO, 3), {'wireshark': 'accept', 'scapy': 'accept'}),
            ((IIO, 0), {'scapy': 'accept'}),
            ((IDENT, 3), {}),
            ((IDENT, 0), {}),
        ],
    },
    'pcapkit.protocols.internet.icmpv4.mimic': {
        'reserved': [(('TimeExceeded',), {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
                     (('SourceQuench',), {'dpkt': 'accept', 'scapy': 'accept'}),
                     (('EchoReply',), {'scapy': 'accept'})],
        'router_advertisement_code': [((), {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'})],
        'router_advertisement_addresses': [((), {'wireshark': 'accept'})],
        'router_advertisement_entry_size': [((), {'wireshark': 'accept'})],
        'router_solicitation_code': [((), {'dpkt': 'accept', 'scapy': 'accept'})],
        'fmipv4_code': [((), {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'})],
        'fmipv4_checksum': [((), {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'})],
    },
    'pcapkit.protocols.internet.icmpv6.mimic': {
        'reserved': [(('TimeExceeded',), {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
                     (('UsePrefixPart',), {'wireshark': 'accept'}),
                     (('NDPSignatureOption',), {})],
        'fixed_part_short': [((), {'scapy': 'refuse'})],
        'node_information_short': [((), {'scapy': 'refuse'})],
        'fixed_part_declared': [((), {'wireshark': 'flag'})],
        'nonce_declared': [((), {'scapy': 'cut'})],
        'nd_code': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'prefix_control': [((), {'wireshark': 'accept'})],
        'use_prefix_part': [((), {'wireshark': 'refuse'})],
        'node_information_ttl': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'node_addresses': [((), {'wireshark': 'refuse', 'scapy': 'accept'})],
        'subject_pointer': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'node_name_limit': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'node_information_qtype': [((), {'scapy': 'refuse'})],
        'node_information_code': [((), {'scapy': 'refuse'})],
        'subject_short': [((0,), {'wireshark': 'accept'}), ((8,), {})],
        'ttl_short': [((), {'scapy': 'accept'})],
        'ind_options': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'haad_addresses': [((), {'wireshark': 'refuse', 'scapy': 'accept'})],
        'cp_code': [((), {'wireshark': 'accept', 'dpkt': 'accept'})],
        'cps_identifier': [((), {'wireshark': 'accept'})],
        'ipv4_pseudo': [((), {'wireshark': 'accept'})],
        'mra_interval': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'fmipv6_subtype': [((), {'wireshark': 'accept'})],
        'ilnp_locators': [((), {'wireshark': 'accept'})],
        'duplicate_address': [((), {'wireshark': 'accept'})],
        'edar': [((), {'wireshark': 'status'})],
        'duplicate_address_options': [((), {'wireshark': 'absent'})],
        'mps_options': [((), {'wireshark': 'absent', 'scapy': 'absent'})],
        'mpl_code': [((), {'wireshark': 'flag'})],
        'nd_captured': [((), {'scapy': 'captured'})],
        'link_layer_address': [((), {'scapy': 'fixed'})],
        'nd_address_list': [((), {'scapy': 'whole'})],
        'nd_signature_short': [((), {'scapy': 'unknown'})],
        'dnssl_names': [((), {'wireshark': 'cut'})],
        'haad_address_list': [((), {'scapy': 'captured'})],
        'address_list_length': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'trust_anchor_pad': [((), {'wireshark': 'refuse'})],
        'rdnss_length': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
        'dnssl_name_length': [((), {'scapy': 'accept'})],
        'mld_query_version': [((), {'scapy': 'captured'})],
        'mld_sources': [((), {'scapy': 'whole'})],
        'mld_aux_data': [((), {'scapy': 'octets'})],
        'mld_records': [((), {'scapy': 'raw'})],
        'mld_num_sources': [((), {'wireshark': 'refuse', 'scapy': 'accept'})],
        # NOTE: As (start, end, length): a record at octet 4 past the 8 ahead of the records, its field ending at 6.
        'mld_record_overrun': [((4, 6, 11), {'wireshark': 'accept'}), ((4, 6, 12), {'wireshark': 'accept'}),
                               ((4, 6, 13), {'wireshark': 'refuse'}), ((4, 6, 14), {'wireshark': 'accept'}),
                               ((4, 6, 20), {'wireshark': 'accept'})],
        'mld_records_built': [((36, 36), {'wireshark': 'accept'}), ((36, 37), {})],
        'mld_additional_data': [((report(b'', bytes(4), 0),), {'wireshark': 'flag'}),
                                ((report(bytes(20), bytes(4), 1),), {'wireshark': 'flag'}),
                                ((report(b'', bytes(20), 0),), {})],
        'cga_pad': [((), {'wireshark': 'refuse'})],
        'cga_extensions': [((), {'wireshark': 'accept'})],
        'cga_parameters': [((bytes(26),), {'wireshark': 'refuse'}),
                           ((bytes(25) + b'\x30\x09' + bytes(3),), {'wireshark': 'refuse'}),
                           ((bytes(25) + b'\x30\x05' + bytes(5),), {})],
        'cga_collision_count': [((), {'wireshark': 'accept'})],
        'cga_public_key': [((0x30,), {'wireshark': 'accept'}), ((0x31,), {})],
        'trust_anchor_der': [((), {'wireshark': 'refuse'})],
        'trust_anchor_sequence': [((), {'wireshark': 'accept'})],
        'trust_anchor_domain_name': [((b'\x03foo\x00',), {'wireshark': 'accept'}),
                                     ((b'\x03foo\x00ab',), {'wireshark': 'flag'}),
                                     ((b'\x03f\xffo',), {'wireshark': 'accept'})],
        'trust_anchor_ski': [((), {'wireshark': 'accept'})],
        'trust_anchor_name_type': [((), {'wireshark': 'accept'})],
        'certificate_der': [((), {'wireshark': 'refuse'})],
        'certificate_length': [((), {'wireshark': 'accept'})],
        'aro_prefix_length': [((), {'wireshark': 'accept'})],
        'aro_status': [((), {'wireshark': 'accept'})],
        'aro_i_field': [((), {'wireshark': 'accept'})],
        'aro_length': [(aro(1, True), {'wireshark': 'refuse'}), (aro(1, False), {}), (aro(3, True), {})],
        'context_length': [((), {'wireshark': 'accept'})],
        'context_option_length': [((), {'wireshark': 'accept'})],
        'capability_bits': [((1,), {'wireshark': 'accept'}), ((2,), {})],
        'capability_length': [((), {'wireshark': 'flag'})],
        'nd_trial_parse': [((), {'scapy': 'trial'})],
        'nd_option_length': [(nd_option(8, 16), {'wireshark': 'accept', 'scapy': 'fields'}),
                             (nd_option(16, 8), {'scapy': 'fields'})],
        'rr_layout': [((), {'wireshark': 'tshark'})],
        'rr_oplength': [((), {'wireshark': 'unchecked'})],
        'ni_data': [((), {'scapy': 'octets'})],
        'ni_name_padding': [((), {'wireshark': 'padding'})],
        'ni_name': [((), {'wireshark': 'tshark'})],
        'mld_report_extra': [((), {'scapy': 'raw', 'wireshark': 'records'})],
        'mld_aux_fill': [((), {'scapy': 'given'})],
        'mpl_entries': [((), {'wireshark': 'unread'})],
        'cga_read': [((), {'wireshark': 'tshark'})],
        'certificate_read': [((), {'wireshark': 'tshark'})],
        'aro_layout': [((), {'wireshark': 'tshark'})],
        'dnssl_read': [((), {'wireshark': 'tshark', 'scapy': 'octets'})],
        'mps_engine': [((), {'wireshark': 'wireshark', 'scapy': 'scapy'})],
    },
}


class TestTables(unittest.TestCase):
    """Each site gives its engines' verdicts, and nothing else, through ``engine_verdict``."""

    def test_sites(self) -> 'None':
        from pcapkit.utilities.conformance import RuleSet

        for module, sites in EXPECTED.items():
            table = importlib.import_module(module).MIMIC_RULES
            with self.subTest(module=module):
                self.assertEqual(sorted({rule.site for rule in table} if isinstance(table, RuleSet) else table),
                                 sorted(sites))

    def test_verdicts(self) -> 'None':
        from pcapkit.utilities.conformance import engine_verdict

        for module, sites in EXPECTED.items():
            table = importlib.import_module(module).MIMIC_RULES
            for site, calls in sites.items():
                for args, verdicts in calls:
                    for value in VALUES:
                        with self.subTest(module=module, site=site, args=args, value=value), mimic(value):
                            self.assertEqual(engine_verdict(table[site], *args),
                                             None if value is None else verdicts.get(value))

    def test_no_picker(self) -> 'None':
        from pcapkit.protocols.internet.icmp.protocol import ICMP

        self.assertFalse(hasattr(ICMP, '_mimic'))


#: A Destination Unreachable whose 32-word original datagram two octets follow, short of an
#: extension header (RFC 4884 section 7).
SHORT_HEADER = bytes([3, 0, 0, 0, 0, 32, 0, 0]) + bytes(128) + b'\x20\x00'
SHORT_MESSAGE = 'ICMPv4: [TypeNo 3] invalid format: 2 octet(s) past the original datagram hold no extension header'


def extension(class_num: int, c_type: int, body: bytes, kind: int = 11) -> bytes:
    """An ICMPv4 message of ``kind`` whose 128-octet original datagram one RFC 4884 object follows."""
    obj = (4 + len(body)).to_bytes(2, 'big') + bytes([class_num, c_type]) + body
    return bytes([kind, 0, 0, 0, 0, 32, 0, 0]) + bytes(128) + b'\x20\x00\x00\x00' + obj


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own as ICMPv4."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4(io.BytesIO(packet), len(packet))


def outcome(packet: bytes, value: 'Optional[str]') -> 'tuple[Optional[str], list[str]]':
    """What a parse of ``packet`` under ``value`` refuses, and what it warns of."""
    from pcapkit.utilities.exceptions import ProtocolError

    refused = None  # type: Optional[str]
    with mimic(value), collect_protocol_warnings() as messages:
        try:
            parse(packet)
        except ProtocolError as error:
            refused = str(error)
    return refused, messages


class TestSites(unittest.TestCase):
    """A moved site reports as its engine's verdict has it, on a parse."""

    def test_extension_header_short(self) -> 'None':
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        for value in VALUES:
            with self.subTest(value=value):
                refused, messages = outcome(SHORT_HEADER, value)
                if value == 'wireshark':
                    self.assertEqual((refused, messages), (None, []))
                    with mimic(value):
                        layer = parse(SHORT_HEADER)
                        self.assertEqual(bytes(ICMPv4.from_data(layer.info)), SHORT_HEADER)
                else:
                    self.assertEqual(refused, SHORT_MESSAGE)

    def test_sub_object_afi(self) -> 'None':
        # NOTE: An AFI of 3 in the IP Address Sub-Object of an Interface Information Object, then in an
        # Interface Identification Object, which no engine reads sub-objects of.
        afi = b'\x00\x03\x00\x00' + bytes(4)
        for class_num, c_type, quiet in ((IIO, 0x04, {'wireshark'}), (IDENT, 0x03, set())):
            for value in VALUES:
                with self.subTest(class_num=class_num, value=value):
                    refused, messages = outcome(extension(class_num, c_type, afi), value)
                    found = any('invalid IP Address Sub-Object AFI: 3' in item for item in messages)
                    self.assertEqual(found, value not in quiet and class_num == IIO)
                    self.assertIsNone(refused)

    def test_sub_object_name_length(self) -> 'None':
        # NOTE: Wireshark flags a zero Name Sub-Object length alone; Scapy 2.8.0 reads any silently.
        for length, quiet in ((3, {'wireshark', 'scapy'}), (0, {'scapy'})):
            body = bytes([length]) + b'n' * max(length - 1, 0)
            for value in VALUES:
                with self.subTest(length=length, value=value):
                    _, messages = outcome(extension(IIO, 0x02, body), value)
                    found = any('invalid Name Sub-Object length' in item for item in messages)
                    self.assertEqual(found, value not in quiet)

    def test_router_advertisement(self) -> 'None':
        # NOTE: Code 7, no address, and an entry size of 1 (RFC 1256 section 3).
        packet = bytes([9, 7, 0, 0, 0, 1, 0x07, 0x08])
        rules = {'invalid code: 7': {'wireshark', 'dpkt', 'scapy'}, 'invalid number of addresses': {'wireshark'},
                 'invalid address entry size': {'wireshark'}}
        for value in VALUES:
            with self.subTest(value=value):
                _, messages = outcome(packet, value)
                for rule, quiet in rules.items():
                    self.assertEqual(any(rule in item for item in messages), value not in quiet, rule)

    def test_prefix_control(self) -> 'None':
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # NOTE: A Router Renumbering Command whose Prefix Control Operation has an OpCode of 0 (RFC 2894 section 3).
        packet = (bytes([138, 0, 0, 0]) + bytes(12) + bytes([0, 3, 1, 64, 0, 128, 0, 0])
                  + bytes.fromhex('20010db8000000000000000000000001'))
        for value in VALUES:
            with self.subTest(value=value), mimic(value), collect_protocol_warnings() as messages:
                ICMPv6(io.BytesIO(packet), len(packet))
            self.assertEqual(messages, [] if value == 'wireshark' else
                             ['ICMPv6: [TypeNo 138] invalid OpCode: 0, not 1 to 3'])


#: A Router Advertisement's fixed part, ahead of its options (RFC 4861 section 4.2).
RA = bytes([134, 0, 0, 0, 0x40, 0, 7, 8]) + bytes(8)


def nd_option(kind: int, body: bytes) -> bytes:
    """An ND option of ``kind`` holding ``body``, zero-padded to a multiple of 8 octets."""
    size = 2 + len(body)
    return bytes([kind, (size + 7) // 8]) + body + bytes(-size % 8)


def trust_anchor(name: bytes) -> bytes:
    """A Router Advertisement with a Trust Anchor option of Name Type 2, its Pad Length covering the padding."""
    return RA + nd_option(15, bytes([2, -(4 + len(name)) % 8]) + name)


def outcome6(packet: bytes, value: 'Optional[str]') -> 'tuple[Optional[str], list[str]]':
    """What a parse of ``packet`` as ICMPv6 under ``value`` refuses, and what it warns of."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.utilities.exceptions import ProtocolError

    refused = None  # type: Optional[str]
    with mimic(value), collect_protocol_warnings() as messages:
        try:
            ICMPv6(io.BytesIO(packet), len(packet))
        except ProtocolError as error:
            refused = str(error)
    return refused, messages


class TestSitesICMPv6(unittest.TestCase):
    """A moved ICMPv6 site reports as its engine's verdict has it, on a parse."""

    def test_mld_num_sources(self) -> 'None':
        # NOTE: An MLDv2 Query of three sources holding one; Wireshark throws at the second (#3418).
        packet = bytes([130, 0, 0, 0, 0, 0x10, 0, 0]) + bytes.fromhex('ff02' + '00' * 13 + '01') + b'\x02\x7d\x00\x03' \
            + bytes(16)
        message = 'ICMPv6: [TypeNo 130] invalid num_sources: 3 source(s) run past the 44 octet(s) of the message'
        for value in VALUES:
            with self.subTest(value=value):
                refused, messages = outcome6(packet, value)
                self.assertEqual(refused, message if value == 'wireshark' else None)
                if value == 'scapy':
                    self.assertEqual(messages, [])

    def test_mld_record_overrun(self) -> 'None':
        # NOTE: A Report of two records holding one whole, then none or 3 octets of the second (#3444).
        record = b'\x01\x00\x00\x01' + bytes.fromhex('ff02' + '00' * 13 + '01') + bytes(16)
        message = 'ICMPv6: [TypeNo 143] invalid num_records: 2 record(s) run past the 47 octet(s) of the message'
        for tail, refused in ((b'', None), (b'\x01\x00\x00', message)):
            packet = bytes([143, 0, 0, 0, 0, 0, 0, 2]) + record + tail
            for value in VALUES:
                with self.subTest(tail=tail, value=value):
                    self.assertEqual(outcome6(packet, value)[0], refused if value == 'wireshark' else None)

    def test_trust_anchor_domain_name(self) -> 'None':
        # NOTE: A Name with a nonzero octet past its first zero is as unset under Wireshark, which flags it (#3316).
        rules = {
            b'\x03foo\x00ab': ('invalid name: 7 octet(s), not one domain name', set()),
            b'\x03foo\x00\x00\x00': ('invalid name: 7 octet(s), not one domain name', {'wireshark'}),
            b'\x03f\x00o\x00': ('name: a nonzero octet past its first zero', {None, 'dpkt', 'scapy'}),
        }
        for name, (rule, quiet) in rules.items():
            for value in VALUES:
                with self.subTest(name=name, value=value):
                    refused, messages = outcome6(trust_anchor(name), value)
                    self.assertIsNone(refused)
                    self.assertEqual(any(rule in item for item in messages), value not in quiet)

    def test_capability_length(self) -> 'None':
        # NOTE: A 6CIO of Length 2, which RFC 7400 section 3.4 has a receiver accept and Wireshark flags (#3354).
        packet = RA + bytes([36, 2]) + bytes(14)
        for value in VALUES:
            with self.subTest(value=value):
                self.assertEqual(outcome6(packet, value), (None, [
                    'ICMPv6: [OptNo 36] 8 octets past the Capability Bits, which Wireshark flags',
                ] if value == 'wireshark' else []))


def node(kind: int, qtype: int, data: bytes) -> bytes:
    """A Node Information message of ``kind``, Code 0 and ``qtype``, then ``data`` (RFC 4620 section 4)."""
    return bytes([kind, 0, 0, 0, 0, qtype, 0, 0]) + bytes(range(1, 9)) + data


#: An RFC 4884 structure of one MPLS Label Stack Object, then 2 octets short of an object header
#: (RFC 4884 section 7).
EXCESS = b'\x20\x00\x00\x00' + bytes.fromhex('00080101' '00010101') + b'\x00\x00'

#: ``(class, packet, engine, refusal)``: each structural site moved to a table, on a packet the
#: engine alone reads, and what refuses it elsewhere.
STRUCTURAL = (
    ('ICMPv4', bytes([3, 0, 0, 0, 0, 32, 0, 0]) + bytes(128) + EXCESS, 'wireshark',
     'ICMPv4: [TypeNo 3] invalid format: 2 trailing octet(s), short of an extension object header'),
    ('ICMPv6', bytes([3, 0, 0, 0, 16, 0, 0, 0]) + bytes(128) + EXCESS, 'wireshark',
     'ICMPv6: [TypeNo 3] invalid format: 2 trailing octet(s), short of an extension object header'),
    ('ICMPv4', bytes([42, 0, 0, 0, 0x12, 0x34, 1, 1]) + EXCESS, 'wireshark',
     'ICMPv4: [TypeNo 42] invalid format: 2 trailing octet(s), short of an extension object header'),
    ('ICMPv6', node(139, 3, b''), 'wireshark',
     'ICMPv6: [TypeNo 139] invalid format: 0 octet(s) hold no 16-octet Subject Address'),
    ('ICMPv6', node(140, 2, b'\x00\x00'), 'scapy',
     'ICMPv6: [TypeNo 140] invalid format: 2 octet(s) hold no TTL'),
)

#: An MLDv2 Query's and a Report's fields, and a Report's record of one source (RFC 9777 section 5).
SOURCE = bytes.fromhex('20010db8000000000000000000000001')
QUERY = {'version': 2, 'max_resp_code': 0x8123, 'multicast_address': 'ff02::1:3', 's_flag': True, 'qrv': 2,
         'qqic': 125, 'num_sources': 3, 'sources': [SOURCE]}
RECORD = {'multicast_address': 'ff02::1:3', 'sources': [SOURCE]}

#: ``(type, body, engines, refusal)``: each structural site of a construction moved to a table,
#: the engines that build it, and what refuses it elsewhere.
BUILT = (
    (130, QUERY, {'scapy'}, 'ICMPv6: [TypeNo 130] invalid num_sources: 3 source(s) run past the 16 octet(s) built'),
    (143, {'num_records': 2, 'records': [RECORD]}, {'wireshark', 'scapy'},
     'ICMPv6: [TypeNo 143] invalid num_records: 2 record(s) run past the 36 octet(s) built'),
    (143, {'num_records': 2, 'records': [RECORD], 'data': b'\x01'}, {'scapy'},
     'ICMPv6: [TypeNo 143] invalid num_records: 2 record(s) run past the 37 octet(s) built'),
)


def protocol(alias: str) -> 'Any':
    """The class ``alias`` names."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return {'ICMPv4': ICMPv4, 'ICMPv6': ICMPv6}[alias]


class TestPins(unittest.TestCase):
    """What a mutant of the #4198 tables survived in #4322's tests."""

    def test_reserved_members(self) -> 'None':
        from pcapkit.protocols.internet.icmpv6.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        for name in ('DestinationUnreachable', 'TimeExceeded', 'PacketTooBig'):
            for value in VALUES:
                with self.subTest(name=name, value=value), mimic(value):
                    expected = {'scapy': 'accept'} if name == 'PacketTooBig' else {'dpkt': 'accept', 'scapy': 'accept'}
                    self.assertEqual(engine_verdict(MIMIC_RULES.reserved, name),
                                     {**expected, 'wireshark': 'accept'}.get(value) if value else None)

    def test_use_prefix_part_structural(self) -> 'None':
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # NOTE: An operation of OpLength 4 holds 8 octets past its Match-Prefix Part, which Wireshark reads as a
        # Use-Prefix Part past the message (RFC 2894 section 3.2).
        packet = (bytes([138, 0, 0, 0]) + bytes(12) + bytes([1, 4, 1, 64, 0, 128, 0, 0])
                  + bytes.fromhex('20010db8000000000000000000000001') + bytes(8))
        refusal = ('ICMPv6: [TypeNo 138] invalid Use-Prefix Part: the one at octet 24 runs past the 32 octet(s) '
                   'after the header')
        with collect_protocol_warnings():
            info = ICMPv6(io.BytesIO(packet), len(packet)).info
        paths = {
            'parse': lambda: ICMPv6(io.BytesIO(packet), len(packet)),
            'rebuild': lambda: ICMPv6.from_data(info),
            'construction': lambda: ICMPv6.from_fields(type=info.type, code=info.code, checksum=info.checksum,
                                                       body=info),
        }
        for path, call in paths.items():
            with self.subTest(path=path), mimic('wireshark'), collect_protocol_warnings() as messages, \
                    self.assertRaisesRegex(ProtocolError, f'^{re.escape(refusal)}$'):
                call()
            self.assertEqual(messages, [])


class TestStructuralSites(unittest.TestCase):
    """A structural site refuses under every value but the engine reading it, on every path."""

    def test_read(self) -> 'None':
        from pcapkit.utilities.exceptions import ProtocolError

        for alias, packet, engine, refusal in STRUCTURAL:
            cls = protocol(alias)
            with mimic(engine), collect_protocol_warnings():
                info = cls(io.BytesIO(packet), len(packet)).info
            paths = {
                'parse': lambda: cls(io.BytesIO(packet), len(packet)),
                'rebuild': lambda: cls.from_data(info),
                'construction': lambda: cls.from_fields(type=info.type, code=info.code, checksum=info.checksum,
                                                        body=info),
            }
            for value in VALUES:
                for path, call in paths.items():
                    with self.subTest(packet=packet.hex(), value=value, path=path), mimic(value), \
                            collect_protocol_warnings() as messages:
                        if value == engine:
                            self.assertEqual(call().data, packet)
                        else:
                            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refusal)}$'):
                                call()
                    self.assertEqual(messages, [])

    def test_subject_held(self) -> 'None':
        # NOTE: Wireshark reads no Subject of a Query with no Data, and refuses one the Data runs short of.
        packet = node(139, 3, bytes(8))
        for value in VALUES:
            with self.subTest(value=value):
                self.assertEqual(outcome6(packet, value)[0], 'ICMPv6: [TypeNo 139] invalid format: 8 octet(s) '
                                 'hold no 16-octet Subject Address')

    def test_built(self) -> 'None':
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, body, engines, refusal in BUILT:
            for value in VALUES:
                with self.subTest(kind=kind, body=body, value=value), mimic(value), collect_protocol_warnings():
                    if value in engines:
                        ICMPv6.from_fields(type=kind, checksum=b'\xab\xcd', body=body)
                    else:
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refusal)}$'):
                            ICMPv6.from_fields(type=kind, checksum=b'\xab\xcd', body=body)


if __name__ == '__main__':
    unittest.main()
