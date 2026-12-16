# -*- coding: utf-8 -*-
"""A message, block or nested-entry field its builder does not take is refused, not dropped (#3600).

The check of #3572 covers the ``(code, {...})`` pairs of an option, parameter or
record list. A message, frame or block body given as a :obj:`dict`, a DNS
question or record, an IGMPv3 or MLDv2 record, a HIP locator, a radiotap field,
and an entry nested in a checked option, as a DHCP relay-agent sub-option,
reached a builder that takes ``**kwargs`` or reads a mapping, so a misspelt
field was dropped and the item built from its default. Each case below misspells
one field, and expects the :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`
the top-level check raises.

A parsed item still rebuilds from its data model or its ``to_dict()``.

Every case builds its own packet in memory, so this belongs to the unit tier.

"""
from __future__ import annotations

import importlib.util
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Test tier (#1958): one case per dispatch site, no sweep.
__tier__ = 'LATEST'

MH_BASE = {'next': 59, 'checksum': b'\x00\x00', 'payload': b''}
HIP_BASE = {'next': 6, 'packet': 1, 'version': 2, 'checksum': b'\x00\x00', 'controls_anonymous': False,
            'shit': 0, 'rhit': 0, 'payload': b'', 'extension': True}
DHCP_BASE = {'xid': 0x3D1D, 'chaddr': '00:0b:82:01:fc:42'}


def _dhcp(*options: 'Any', **kwargs: 'Any') -> 'Any':
    """A DHCPDISCOVER carrying ``options``."""
    from pcapkit.const.dhcp.option import Option
    from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

    fields = {'file': b'', **DHCP_BASE, **kwargs}
    return DHCPv4.from_fields(options=({'code': Option.DHCP_Msg_Type, 'data': {'type': 1}}, *options,
                                       {'code': Option.End}), **fields)


def _pcapng_context() -> 'Any':
    """A section to read a block other than a Section Header Block in."""
    from pcapkit.const.pcapng.block_type import BlockType
    from pcapkit.foundation.engines.pcapng import Context
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

    section = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block={})
    return Context(section.info)  # type: ignore[arg-type]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class BodyKeywordTests(unittest.TestCase):
    """Each body, record or nested entry refuses a field its builder does not take."""

    def assertRefused(self, pattern: 'str', build: 'Any', *args: 'Any', **kwargs: 'Any') -> 'None':
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, pattern):
            build(*args, **kwargs)

    def test_mh_message_of_the_issue(self) -> 'None':
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH

        self.assertRefused(r"^MH: \[Type 0\] unexpected keyword\(s\): 'resrved'", MH.from_fields,
                           next=TransType.UDP, type=Packet.Binding_Refresh_Request, data={'resrved': 1})
        self.assertRefused(r"\[Type 0\] .*'msg_reservd' \(did you mean 'msg_reserved'\?\)$", MH.from_fields,
                           type=Packet.Binding_Refresh_Request, data={'msg_reservd': 1}, **MH_BASE)

    def test_icmp_message_bodies(self) -> 'None':
        from pcapkit.const.icmp.type import Type as ICMPv4_Type
        from pcapkit.const.icmpv6.type import Type as ICMPv6_Type
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for cls, kind in ((ICMPv4, ICMPv4_Type.Echo), (ICMPv6, ICMPv6_Type.Echo_Request)):
            with self.subTest(cls=cls.__name__):
                self.assertRefused(rf"\[TypeNo {int(kind)}\] .*'sqe' \(did you mean 'seq'\?\)$", cls.from_fields,
                                   type=kind, code=0, body={'id': 1, 'sqe': 2})

    def test_igmpv3_and_mldv2_records(self) -> 'None':
        from pcapkit.const.icmpv6.type import Type as ICMPv6_Type
        from pcapkit.const.igmp.type import Type as IGMP_Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        self.assertRefused(r"\[Record 1\] .*'aux_dat' \(did you mean 'aux_data'\?\)$", IGMPv3.from_fields,
                           type=IGMP_Type.IGMPv3_Membership_Report,
                           records=[{'multicast_address': '224.0.0.251'},
                                    {'multicast_address': '224.0.0.252', 'aux_dat': b''}])
        self.assertRefused(r"\[Record 0\] .*'sorces' \(did you mean 'sources'\?\)$", ICMPv6.from_fields,
                           type=ICMPv6_Type.Version_2_Multicast_Listener_Report, code=0,
                           body={'records': [{'record_type': 4, 'multicast_address': 'ff02::1:3', 'sorces': []}]})

    def test_pcapng_block_bodies(self) -> 'None':
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        self.assertRefused(r"^PCAP-NG: \[Type 168627466\] .*'major_versoin' \(did you mean 'major_version'\?\)$",
                           PCAPNG.from_fields, num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block,
                           block={'major_versoin': 1})
        self.assertRefused(r"\[Type 1\] .*'snaplne' \(did you mean 'snaplen'\?\)$", PCAPNG.from_fields,
                           num=1, sct=1, ctx=_pcapng_context(), type=BlockType.Interface_Description_Block,
                           block={'linktype': LinkType.ETHERNET, 'snaplne': 0x40000})

    def test_httpv2_frame(self) -> 'None':
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        self.assertRefused(r"\[Type 6\] .*'opaque' \(did you mean 'opaque_data'\?\)$", HTTPv2.from_fields,
                           type=Frame.PING, sid=0, frame={'opaque': bytes(8)})

    def test_a_next_layer_name_of_the_callers_own_takes_nothing(self) -> 'None':
        """``__next_name__`` naming a misspelt field does not take it, as a parsed ``to_dict()``'s does."""
        from pcapkit.const.http.frame import Frame
        from pcapkit.const.icmp.type import Type as ICMPv4_Type
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        with self.subTest('ICMPv4'):
            self.assertRefused(r"\[TypeNo 8\] .*'sqe' \(did you mean 'seq'\?\)$", ICMPv4.from_fields,
                               type=ICMPv4_Type.Echo, code=0, body={'id': 1, 'sqe': 2, '__next_name__': 'sqe'})
        with self.subTest('HTTPv2'):
            self.assertRefused(r"\[Type 6\] .*'opaque' \(did you mean 'opaque_data'\?\)$", HTTPv2.from_fields,
                               type=Frame.PING, sid=0, frame={'opaque': bytes(8), '__next_name__': 'opaque'})
        for kind, data in ((0, {'ip': ['2001:db8::1']}), (2, {'ip': '2001:db8::1'}), (1, {'data': bytes(4)}),
                           (4, {'segments': ['2001:db8::1']}), (5, {'sids': [1]})):
            with self.subTest('IPv6_Route', type=kind):
                self.assertRefused(rf"^IPv6-Route: \[TypeNo {kind}\] unexpected keyword\(s\): 'typo'",
                                   IPv6_Route.from_fields, next=6, type=kind, seg_left=1,
                                   data={**data, 'typo': 1, '__next_name__': 'typo'})

    def test_hip_locator(self) -> 'None':
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        locators = [{'ip': '2001:db8::1'}, {'ip': '2001:db8::2', 'lifetme': 5}]
        self.assertRefused(r"^HIPv2: \[ParamNo 193\] \[Locator 1\] .*'lifetme' \(did you mean 'lifetime'\?\)$",
                           HIP.from_fields, parameters=[(Parameter.LOCATOR_SET, {'locator_set': locators})],
                           **HIP_BASE)

    def test_radiotap_fields_and_tlvs(self) -> 'None':
        from pcapkit.const.radiotap.field_type import FieldType
        from pcapkit.protocols.link.radiotap.protocol import Radiotap

        tlv = FieldType.TLV_fields_in_radiotap
        vendor = {'oui': b'\x00\x11\x22', 'subtype': 0, 'presence_type': 0}
        for pattern, present, fields in (
            (r"\[Field 0\] .*'mactim' \(did you mean 'mactime'\?\)$",
             (1 << FieldType.TSFT,), [(FieldType.TSFT, {'mactime': 1, 'mactim': 2})]),
            (r"\[Field 29\] .*'tpye' \(did you mean 'type'\?\)$",
             (1 << FieldType.Radiotap_Namespace | 1 << 31, 1),
             [(FieldType.Radiotap_Namespace, {'tpye': 29}), (FieldType.TSFT, {'mactime': 1})]),
            (r"\[Field 30\] .*'skip_lenght' \(did you mean 'skip_length'\?\)$",
             (1 << FieldType.Vendor_Namespace | 1 << 31, 0),
             [(FieldType.Vendor_Namespace, {'oui': b'\x00\x11\x22', 'sub_namespace': 0, 'skip_lenght': 0})]),
            (r"\[Field 28\] .*'tvls' \(did you mean 'tlvs'\?\)$", (1 << tlv,), [(tlv, {'tvls': []})]),
            (r"\[TLV 0\] .*'lenght' \(did you mean 'length'\?\)$", (1 << tlv,),
             [(tlv, {'tlvs': [{'type': FieldType.TSFT, 'data': {'mactime': 1}, 'lenght': 8}]})]),
            (r"\[TLV 0\] data .*'mactme' \(did you mean 'mactime'\?\)$", (1 << tlv,),
             [(tlv, {'tlvs': [{'type': FieldType.TSFT, 'data': {'mactime': 1, 'mactme': 1}}]})]),
            (r"\[TLV 30\] data .*'reservd' \(did you mean 'reserved'\?\)$", (1 << tlv,),
             [(tlv, {'tlvs': [{'type': FieldType.Vendor_Namespace, 'data': dict(vendor, reservd=0)}]})]),
        ):
            with self.subTest(pattern=pattern):
                self.assertRefused(pattern, Radiotap.from_fields, present=present, fields=fields)

    def test_dns_questions_records_options_and_names(self) -> 'None':
        from pcapkit.const.dns.option import Option
        from pcapkit.const.dns.rr_type import RRType
        from pcapkit.protocols.application.dns.protocol import DNS

        record = {'name': 'example.com', 'type': RRType.A, 'ttl': 60, 'rdata': {'address': '192.0.2.1'}}
        for pattern, fields in (
            (r"\[Question 0\] .*'tpye' \(did you mean 'type'\?\)$",
             {'question': ({'name': 'example.com', 'tpye': RRType.A},)}),
            (r"\[Answer 0\] .*'tll' \(did you mean 'ttl'\?\)$", {'answer': (dict(record, tll=1),)}),
            (r"\[Authority 0\] .*'clas' \(did you mean 'class'\?\)$", {'authority': (dict(record, clas=1),)}),
            (r"\[Additional 0\] .*'udp_payload_sise' \(did you mean 'udp_payload_size'\?\)$",
             {'additional': ({'type': RRType.OPT, 'udp_payload_sise': 1232},)}),
            (r"\[Option 10\] .*'lenght' \(did you mean 'length'\?\)$",
             {'additional': ({'type': RRType.OPT, 'options': ({'code': Option.COOKIE, 'lenght': 8,
                                                              'data': {'client': bytes(8)}},)},)}),
            (r"\[Name\] .*'pointr' \(did you mean 'pointer'\?\)$",
             {'question': ({'name': {'labels': (b'example', b'com'), 'pointr': None}},)}),
        ):
            with self.subTest(pattern=pattern):
                self.assertRefused(pattern, DNS.from_fields, id=1, **fields)

    def test_dhcp_option_containers_and_nested_entries(self) -> 'None':
        from pcapkit.const.dhcp.option import Option

        vendor = Option.V_I_Vendor_Specific_Information
        for pattern, option in (
            (r"\[Option 12\] unexpected .*'lenght' \(did you mean 'length'\?\)$",
             {'code': Option.Hostname, 'data': {'text': 'x'}, 'lenght': 1}),
            (r"\[Option 81\] flags unexpected keyword\(s\): 'z'$",
             {'code': Option.Client_FQDN, 'data': {'flags': {'e': True, 'z': 1}, 'name': 'a.example'}}),
            (r"\[Option 82\] sub-option .*'dat' \(did you mean 'data'\?\)$",
             {'code': Option.Relay_Agent_Information, 'data': {'suboptions': [{'code': 1, 'dat': b'x'}]}}),
            (r"\[Option 119\] name .*'pointr' \(did you mean 'pointer'\?\)$",
             {'code': Option.Domain_Search, 'data': {'names': [{'labels': (b'a', b'b'), 'pointr': None}]}}),
            (r"\[Option 121\] route .*'routr' \(did you mean 'router'\?\)$",
             {'code': Option.Classless_Static_Route_Option,
              'data': {'routes': [{'destination': '10.0.0.0/8', 'routr': '192.0.2.1'}]}}),
            (r"\[Option 124\] vendor .*'clases' \(did you mean 'classes'\?\)$",
             {'code': Option.V_I_Vendor_Class, 'data': {'vendors': [{'enterprise': 9, 'clases': [b'a']}]}}),
            (r"\[Option 125\] vendor .*'enterprse' \(did you mean 'enterprise'\?\)$",
             {'code': vendor, 'data': {'vendors': [{'enterprse': 9, 'options': []}]}}),
            (r"\[Option 125\] sub-option .*'dta' \(did you mean 'data'\?\)$",
             {'code': vendor, 'data': {'vendors': [{'enterprise': 9, 'options': [{'code': 1, 'dta': b'a'}]}]}}),
            (r"\[Option 21\] pair .*'msk' \(did you mean 'mask'\?\)$",
             {'code': Option.Policy_Filter, 'data': {'filters': [{'address': '192.0.2.1', 'msk': '255.0.0.0'}]}}),
            (r"\[Option 33\] pair .*'ruoter' \(did you mean 'router'\?\)$",
             {'code': Option.Static_Route, 'data': {'routes': [{'destination': '192.0.2.1', 'ruoter': '0.0.0.0'}]}}),
        ):
            with self.subTest(pattern=pattern):
                self.assertRefused(pattern, _dhcp, option)

    def test_dhcp_overloaded_areas(self) -> 'None':
        from pcapkit.const.dhcp.option import Option

        overload = {'code': Option.Overload, 'data': {'file': True}}
        self.assertRefused(r"\[file\] .*'paddng' \(did you mean 'padding'\?\)$", _dhcp, overload,
                           file={'options': ({'code': Option.End},), 'paddng': b''})

    def test_icmpv6_dnssl_names(self) -> 'None':
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for pattern, name in (
            (r"\[OptNo 31\] name .*'pointr' \(did you mean 'pointer'\?\)$", {'labels': (b'example',), 'pointr': 0}),
            (r"\[OptNo 31\] name .*'nmae' \(did you mean 'name'\?\)$", {'data': b'\x01a\x00', 'nmae': 'a'}),
        ):
            with self.subTest(pattern=pattern):
                self.assertRefused(pattern, ICMPv6.from_fields, type=Type.Router_Advertisement, code=0,
                                   body={'options': [(NDOption.DNS_Search_List_Option, {'domain_names': [name]})]})


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RebuildTests(unittest.TestCase):
    """A parsed body, record or entry rebuilds from its data model or its ``to_dict()``, as before."""

    def test_a_hip_locator_set_from_its_to_dict(self) -> 'None':
        """The parameter's ``to_dict()`` keeps its locators as data models, which the builder takes."""
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        locators = [{'ip': '2001:db8::1', 'lifetime': 5}, {'ip': '2001:db8::2', 'preferred': True, 'spi': 7}]
        original = HIP.from_fields(parameters=[(Parameter.LOCATOR_SET, {'locator_set': locators})], **HIP_BASE).data
        param = HIP(original, extension=True).info.parameters[Parameter.LOCATOR_SET]
        for form, fields in (('model', param), ('to_dict', param.to_dict())):
            with self.subTest(form=form):
                self.assertEqual(HIP.from_fields(parameters=[(Parameter.LOCATOR_SET, fields)], **HIP_BASE).data,
                                 original)

    def test_igmpv3_and_mldv2_records_from_their_to_dict(self) -> 'None':
        from pcapkit.const.icmpv6.type import Type as ICMPv6_Type
        from pcapkit.const.igmp.type import Type as IGMP_Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        report = IGMP_Type.IGMPv3_Membership_Report
        original = IGMPv3.from_fields(type=report, records=[
            {'record_type': 2, 'multicast_address': '224.0.0.251', 'sources': ['192.0.2.1']},
        ]).data
        records = [record.to_dict() for record in IGMPv3(original).info.records]
        self.assertEqual(IGMPv3.from_fields(type=report, records=records).data, original)

        mldv2 = ICMPv6_Type.Version_2_Multicast_Listener_Report
        original = ICMPv6.from_fields(type=mldv2, code=0, body={'records': [
            {'record_type': 4, 'multicast_address': 'ff02::1:3', 'sources': ['2001:db8::1']},
        ]}).data
        records = [record.to_dict() for record in ICMPv6(original).info.records]
        self.assertEqual(ICMPv6.from_fields(type=mldv2, code=0, body={'records': records}).data, original)

    def test_dhcp_nested_entries_from_their_to_dict(self) -> 'None':
        from pcapkit.const.dhcp.option import Option
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        options = (
            {'code': Option.Client_FQDN, 'data': {'flags': {'e': True, 's': True}, 'name': 'a.example'}},
            {'code': Option.Relay_Agent_Information, 'data': {'suboptions': [{'code': 1, 'data': b'x'}]}},
            {'code': Option.Domain_Search, 'data': {'names': [{'labels': (b'a', b'b')}]}},
            {'code': Option.Classless_Static_Route_Option,
             'data': {'routes': [{'destination': '10.0.0.0/8', 'router': '192.0.2.1'}]}},
            {'code': Option.V_I_Vendor_Class, 'data': {'vendors': [{'enterprise': 9, 'classes': [b'a']}]}},
            {'code': Option.V_I_Vendor_Specific_Information,
             'data': {'vendors': [{'enterprise': 9, 'options': [{'code': 1, 'data': b'a'}]}]}},
            {'code': Option.Policy_Filter, 'data': {'filters': [{'address': '192.0.2.1', 'mask': '255.0.0.0'}]}},
            {'code': Option.Static_Route, 'data': {'routes': [{'destination': '192.0.2.1', 'router': '0.0.0.0'}]}},
        )
        original = _dhcp(*options).data
        parsed = DHCPv4(original).info
        # NOTE: Each entry of an option's data, as its own ``to_dict()``, in place of its data model.
        edited = []
        for option in parsed.options:
            fields = option.to_dict()
            if fields.get('data') is not None:
                fields['data'] = {key: [entry.to_dict() for entry in value] if isinstance(value, tuple) and value
                                  and all(hasattr(entry, 'to_dict') for entry in value) else value
                                  for key, value in fields['data'].items()}
            edited.append(fields)
        for form, given in (('model', parsed.options), ('to_dict', edited)):
            with self.subTest(form=form):
                self.assertEqual(DHCPv4.from_fields(options=given, file=b'', **DHCP_BASE).data, original)

    def test_dhcp_overloaded_area_from_its_to_dict(self) -> 'None':
        from pcapkit.const.dhcp.option import Option
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        hostname = {'code': Option.Hostname, 'data': {'text': 'host'}}
        original = _dhcp({'code': Option.Overload, 'data': {'file': True}},
                         file={'options': (hostname, {'code': Option.End}), 'padding': b''}).data
        parsed = DHCPv4(original).info
        for form, area in (('model', parsed.file), ('to_dict', parsed.file.to_dict())):
            with self.subTest(form=form):
                self.assertEqual(DHCPv4.from_fields(options=parsed.options, file=area, **DHCP_BASE).data, original)

    def test_radiotap_tlvs_from_their_to_dict(self) -> 'None':
        from pcapkit.const.radiotap.field_type import FieldType
        from pcapkit.protocols.link.radiotap.protocol import Radiotap

        tlv = FieldType.TLV_fields_in_radiotap
        tlvs = [{'type': FieldType.TSFT, 'data': {'mactime': 1}}, {'type': FieldType.Flags, 'data': {'flags': 2}},
                {'type': FieldType.Vendor_Namespace,
                 'data': {'oui': b'\x00\x11\x22', 'subtype': 0, 'presence_type': 0, 'data': b'xy'}}]
        original = Radiotap.from_fields(present=(1 << tlv,), fields=[(tlv, {'tlvs': tlvs})]).data
        parsed = Radiotap(original, len(original)).info
        field = parsed.decoded[tlv]
        for form, fields in (('to_dict', [(tlv, field.to_dict())]),
                             ('entries', [(tlv, {'tlvs': [item.to_dict() for item in field.tlvs]})])):
            with self.subTest(form=form):
                self.assertEqual(Radiotap.from_fields(present=parsed.present, fields=fields).data, original)

    def test_a_dnssl_name_from_its_to_dict(self) -> 'None':
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities import config

        def build(names: 'Any') -> 'bytes':
            return ICMPv6.from_fields(type=Type.Router_Advertisement, code=0, body={
                'options': [(NDOption.DNS_Search_List_Option, {'domain_names': names})]}).data

        # NOTE: A pointer is read as such under 'wireshark' only (#3281).
        mimic = config.MIMIC
        self.addCleanup(setattr, config, 'MIMIC', mimic)
        config.MIMIC = 'wireshark'
        original = build(['a.example', {'labels': (b'b',), 'pointer': 0}])
        option = ICMPv6(original).info.options[NDOption.DNS_Search_List_Option]
        self.assertEqual(build([name if isinstance(name, str) else name.to_dict()
                                for name in option.domain_names]), original)

    def test_a_body_from_a_parsed_frame_or_block_keeps_its_next_layer_key(self) -> 'None':
        """A parsed protocol's ``to_dict()`` holds its next layer under the key its ``__next_type__`` names."""
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        original = HTTPv2.from_fields(type=Frame.GOAWAY, sid=0, frame={'debug_data': b'\xde\xad'}).data
        frame = HTTPv2(original, len(original)).info.to_dict()
        self.assertIn(frame['__next_name__'], frame)
        self.assertEqual(HTTPv2.from_fields(type=Frame.GOAWAY, sid=0, frame=frame).data, original)

    def test_a_routing_header_from_its_to_dict_keeps_its_next_layer_key(self) -> 'None':
        """A parsed header's ``to_dict()`` holds its payload's layer under ``__next_name__``, which is taken."""
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        payload = b'\x00\x35\x00\x35\x00\x08\x00\x00'
        original = IPv6_Route.from_fields(next=17, type=2, seg_left=1, data={'ip': '2001:db8::1'},
                                          payload=payload).data
        info = IPv6_Route(original, len(original)).info
        fields = info.to_dict()
        self.assertEqual(fields['__next_name__'], 'udp')
        self.assertEqual(IPv6_Route.from_fields(next=17, type=2, seg_left=1, data=fields, payload=payload).data,
                         original)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class HelperTests(unittest.TestCase):
    """The helper extensions the nested sites need, on what no real builder gives them."""

    def test_an_entry_model_replaces_the_builders(self) -> 'None':
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        class Entry(Info):
            """A model of an entry, holding ``spam``."""

            spam: 'int'

        proto = object.__new__(DHCPv4)
        with proto._read_fields({'spam': 1}, proto._make_dhcp_options, name='[Entry]', model=Entry, alias='DHCP'):
            pass
        with self.assertRaisesRegex(UnexpectedKeyword, r"^DHCP: \[Entry\] unexpected keyword\(s\): 'code'"):
            with proto._read_fields({'code': 1}, proto._make_dhcp_options, name='[Entry]', model=Entry,
                                    alias='DHCP'):
                pass

    def test_the_next_layer_key_is_taken_only_as_a_parse_writes_it(self) -> 'None':
        """The key is taken where ``__next_type__`` is the protocol it names and it holds that layer's fields."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        proto = object.__new__(IPv4)
        declared = {'__next_name__', '__next_type__'}
        proto._check_keywords({'raw': {}, '__next_name__': 'raw', '__next_type__': Raw}, declared,
                              name='[Body]', alias='IPv4')
        for label, keywords in (
            ('no next layer', {'raw': {}}),
            ('no protocol', {'raw': {}, '__next_name__': 'raw'}),
            ('not a class', {'raw': {}, '__next_name__': 'raw', '__next_type__': 'Raw'}),
            ('another protocol', {'raw': {}, '__next_name__': 'raw', '__next_type__': IPv4}),
            ('an abstract protocol', {'raw': {}, '__next_name__': 'raw', '__next_type__': ProtocolBase}),
            ('no layer fields', {'raw': 1, '__next_name__': 'raw', '__next_type__': Raw}),
            ('no name', {'raw': {}, '__next_name__': None, '__next_type__': Raw}),
        ):
            with self.subTest(label), self.assertRaisesRegex(UnexpectedKeyword, r"'raw'"):
                proto._check_keywords(keywords, declared, name='[Body]', alias='IPv4')


if __name__ == '__main__':
    unittest.main()
