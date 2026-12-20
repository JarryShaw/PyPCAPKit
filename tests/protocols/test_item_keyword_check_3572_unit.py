# -*- coding: utf-8 -*-
"""An item field its builder does not take is refused, not dropped (#3572).

The check of #617 covers the keywords given ``from_fields``. The ``(code, {...})``
pairs of an option, sub-option, parameter, extension, chunk, cause or record list,
and the fields of routing data, decryption secrets and a PPP control packet,
reach a builder that takes ``**kwargs`` or reads a mapping, so a misspelt field
was dropped and the item built from its default. Each case below misspells one
field, and expects the :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` the
top-level check raises, naming the field meant.

A parsed item still rebuilds from its data model or its ``to_dict()``, and a
constructor registered as a callable still gets every keyword it is given.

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

TCP_BASE = {
    'srcport': 50000, 'dstport': 80, 'seq_no': 1, 'ack_no': 0, 'syn': True,
    'window': 8192, 'checksum': b'\x00\x00', 'urgent': 0, 'payload': b'',
}
SCTP_BASE = {'srcport': 50000, 'dstport': 80, 'vtag': 0x11223344, 'chksum': b'\x00\x00\x00\x00'}
MH_BASE = {'next': 59, 'checksum': b'\x00\x00', 'payload': b''}


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ItemKeywordTests(unittest.TestCase):
    """Each ``(code, {...})`` dispatch refuses a field its builder does not take."""

    def assertRefused(self, meant: 'str', build: 'Any', *args: 'Any', **kwargs: 'Any') -> 'None':
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, f'did you mean {meant!r}'):
            build(*args, **kwargs)

    def test_mh_option_of_the_issue(self) -> 'None':
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for fields in ({'seconds': 0x83aa7e80, 'fraction': 0x40000000}, {'secnods_typo': 1}):
            with self.subTest(fields=fields), self.assertRaisesRegex(UnexpectedKeyword, r'\[OptNo 10\]'):
                MH.from_fields(type=Packet.Binding_Refresh_Request,
                               data={'options': [(Option.MESG_ID_OPTION_TYPE, fields)]}, **MH_BASE)

    def test_mh_sub_option_through_its_option(self) -> 'None':
        from pcapkit.const.mh.ani_suboption import ANISuboption
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH

        sub = (ANISuboption.Network_Identifier, {'net_name': b'wifi', 'ap_nmae': b'\x00' * 6})
        self.assertRefused('ap_name', MH.from_fields, type=Packet.Binding_Refresh_Request,
                           data={'options': [(Option.Access_Network_Identifier, {'suboptions': [sub]})]},
                           **MH_BASE)

    def test_mh_sub_option_makers(self) -> 'None':
        from pcapkit.const.mh.ani_suboption import ANISuboption
        from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
        from pcapkit.const.mh.lma_mag_suboption import LMAControlledMAGSuboption
        from pcapkit.const.mh.qos_attribute import QoSAttribute
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)
        self.assertRefused('bid', proto._make_fid_suboption, FlowIDSuboption.BID_Reference, bids=[1])
        self.assertRefused('net_name', proto._make_ani_suboption, ANISuboption.Network_Identifier,
                           net_nmae=b'wifi')
        self.assertRefused('rate', proto._make_qos_attribute, QoSAttribute.Per_MN_Agg_Max_DL_Bit_Rate,
                           rates=1)
        self.assertRefused('interval', proto._make_lcmp_suboption, LMAControlledMAGSuboption.Heartbeat_Control,
                           intervl=60)

        # The fields read are accepted, given as keywords as before.
        self.assertEqual(proto._make_qos_attribute(QoSAttribute.Per_MN_Agg_Max_DL_Bit_Rate, rate=7).rate, 7)

    def test_mh_cga_extension(self) -> 'None':
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.protocols.internet.mh.protocol import MH

        self.assertRefused('prefixes', object.__new__(MH)._make_cga_extensions,
                           [(CGAExtension.Multi_Prefix, {'prefix': [1]})])

    def test_ipv4_option(self) -> 'None':
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        self.assertRefused('alert', IPv4.from_fields, options=[(OptionNumber.RTRALT, {'alret': 0})],
                           protocol=6, src='192.0.2.1', dst='198.51.100.1', payload=b'')

    def test_ipv6_extension_options(self) -> 'None':
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        for cls in (HOPOPT, IPv6_Opts):
            with self.subTest(cls=cls.__name__):
                self.assertRefused('alert', cls.from_fields, options=[(Option.Router_Alert, {'alret': 0})],
                                   next=TransType.UDP, payload=b'')

    def test_padding_and_end_items(self) -> 'None':
        """An item the dispatcher skips, to pad or to write once at the end, is checked before it is skipped."""
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.const.pcapng.record_type import RecordType
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.engines.pcapng import Context
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        ipv4 = {'protocol': 6, 'src': '192.0.2.1', 'dst': '198.51.100.1', 'payload': b''}
        for code in (OptionNumber.EOOL, OptionNumber.NOP):
            with self.subTest(code=code):
                self.assertRefused('length', IPv4.from_fields, options=[(code, {'lenght': 1})], **ipv4)
        for cls in (HOPOPT, IPv6_Opts):
            for code in (Option.Pad1, Option.PadN):
                with self.subTest(cls=cls.__name__, code=code):
                    self.assertRefused('length', cls.from_fields, options=[(code, {'lenght': 1})],
                                       next=TransType.UDP, payload=b'')

        with self.subTest(code=OptionType.opt_endofopt):
            self.assertRefused('length', PCAPNG.from_fields, num=0, sct=1, ctx=None,
                               type=BlockType.Section_Header_Block,
                               block={'options': [(OptionType.opt_comment, {'comment': 'x'}),
                                                  (OptionType.opt_endofopt, {'lenght': 0})]})
        section = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block={})
        context = Context(section.info)  # type: ignore[arg-type]
        records = [(RecordType.nrb_record_ipv4, {'ip': '192.0.2.1', 'names': ['v4.example']}),
                   (RecordType.nrb_record_end, {'lenght': 0})]
        with self.subTest(code=RecordType.nrb_record_end):
            self.assertRefused('length', PCAPNG.from_fields, num=1, sct=1, ctx=context,
                               type=BlockType.Name_Resolution_Block, block={'records': records})

    def test_icmpv6_nd_option(self) -> 'None':
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertRefused('mtu', ICMPv6.from_fields, type=Type.Router_Advertisement, code=0,
                           body={'cur_hop_limit': 64, 'options': [(NDOption.MTU, {'mut': 1500})]})

    def test_hip_parameter(self) -> 'None':
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        base = {'next': 6, 'packet': 1, 'version': 2, 'checksum': b'\x00\x00', 'controls_anonymous': False,
                'shit': 0, 'rhit': 0, 'payload': b'', 'extension': True}
        self.assertRefused('lifetime', HIP.from_fields, parameters=[(Parameter.PUZZLE, {'lifetim': 1})], **base)
        # SOLUTION has no lifetime (RFC 7401 section 5.2.5); the sample generator gave it one.
        with self.assertRaisesRegex(UnexpectedKeyword, r"^HIPv2: \[ParamNo 321\] .*'lifetime'"):
            HIP.from_fields(parameters=[(Parameter.SOLUTION, {'lifetime': 1})], **base)

    def test_tcp_option(self) -> 'None':
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP

        self.assertRefused('mss', TCP.from_fields, options=[(Option.Maximum_Segment_Size, {'mms': 1460})],
                           **TCP_BASE)

    def test_mptcp_subtypes(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP

        # MP_JOIN forwards on once more, to the builder the segment's SYN flag picks.
        for subtype, fields, meant in ((MPTCPOption.MP_PRIO, {'addrid': 1}, 'addr_id'),
                                       (MPTCPOption.MP_JOIN, {'tokn': 1}, 'token')):
            with self.subTest(subtype=subtype):
                self.assertRefused(meant, TCP.from_fields,
                                   options=[(Option.Multipath_TCP, {'subtype': subtype, **fields})], **TCP_BASE)

    def test_dccp_option(self) -> 'None':
        from pcapkit.const.dccp.option import Option
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        self.assertRefused('timestamp', DCCP.from_fields, options=[(Option.Timestamp, {'timestmp': 1})],
                           srcport=50000, dstport=5001, type=3, x=True, seq=1, ack=1,
                           checksum=b'\x00\x00', payload=b'')

    def test_sctp_chunk_parameter_and_cause(self) -> 'None':
        from pcapkit.const.sctp.cause_code import CauseCode
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.parameter import Parameter
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for meant, chunk in (
            ('parameters', (Chunk.Heartbeat_Request, {'parameter': []})),
            ('info', (Chunk.Heartbeat_Request, {'parameters': [(Parameter.Heartbeat_Info, {'inf': b'x'})]})),
            ('stream_id', (Chunk.Operation_Error, {'error': [(CauseCode.Invalid_Stream_Identifier,
                                                              {'stream': 1})]})),
        ):
            with self.subTest(meant=meant):
                self.assertRefused(meant, SCTP.from_fields, chunks=[chunk], **SCTP_BASE)

    def test_pcapng_option_and_record(self) -> 'None':
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.const.pcapng.record_type import RecordType
        from pcapkit.foundation.engines.pcapng import Context
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        self.assertRefused('comment', PCAPNG.from_fields, num=0, sct=1, ctx=None,
                           type=BlockType.Section_Header_Block,
                           block={'options': [(OptionType.opt_comment, {'coment': 'x'})]})

        section = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block={})
        context = Context(section.info)  # type: ignore[arg-type]
        records = [(RecordType.nrb_record_ipv4, {'ip': '192.0.2.1', 'name': ['v4.example']}),
                   (RecordType.nrb_record_end, {})]
        self.assertRefused('names', PCAPNG.from_fields, num=1, sct=1, ctx=context,
                           type=BlockType.Name_Resolution_Block, block={'records': records})

        # ``padding`` is the caller's own, so an option may carry it.
        block = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block,
                                   block={'options': [(OptionType.opt_comment,
                                                       {'comment': 'x', 'padding': b'\x00' * 3})]})
        self.assertEqual(block.info.options[OptionType.opt_comment].comment, 'x')

    def test_dhcp_option_data(self) -> 'None':
        from pcapkit.const.dhcp.option import Option
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        self.assertRefused('type', DHCPv4.from_fields, xid=0x3D1D, chaddr='00:0b:82:01:fc:42', file=b'',
                           options=({'code': Option.DHCP_Msg_Type, 'data': {'tpye': 1}}, {'code': Option.End}))

    def test_dhcpv6_option_data(self) -> 'None':
        from pcapkit.const.dhcpv6.option import Option
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        self.assertRefused('value', DHCPv6.from_fields,
                           options=({'code': Option.OPTION_PREFERENCE, 'data': {'valeu': 255}},))
        # An option an identity association carries is checked by the same dispatch.
        address = {'code': Option.OPTION_IAADDR, 'data': {'adress': '2001:db8::1'}}
        self.assertRefused('address', DHCPv6.from_fields,
                           options=({'code': Option.OPTION_IA_NA, 'data': {'iaid': 1, 'options': (address,)}},))
        # A DUID's reader names the base model, so the fields its builder reads are taken.
        duid = {'type': 1, 'hardware': 1, 'time': 7, 'address': '00:11:22:33:44:55'}
        built = DHCPv6.from_fields(options=({'code': Option.OPTION_CLIENTID, 'data': duid},))
        parsed = DHCPv6(built.data, len(built.data)).info.options[0]
        self.assertEqual(DHCPv6.from_fields(options=(parsed.to_dict(),)).data, built.data)
        self.assertRefused('time', DHCPv6.from_fields,
                           options=({'code': Option.OPTION_CLIENTID, 'data': {**duid, 'tiem': 7}},))

    def test_dns_rdata_and_edns_option(self) -> 'None':
        from pcapkit.const.dns.option import Option
        from pcapkit.const.dns.rr_type import RRType
        from pcapkit.protocols.application.dns.protocol import DNS

        self.assertRefused('address', DNS.from_fields, id=1, qr=True,
                           answer=({'name': 'example.com', 'type': RRType.A, 'rdata': {'adress': '192.0.2.1'}},))
        self.assertRefused('client', DNS.from_fields, id=1, question=({'name': 'example.com'},),
                           additional=({'type': RRType.OPT, 'udp_payload_size': 1232,
                                        'options': ({'code': Option.COOKIE, 'data': {'clinet': bytes(8)}},)},))

    def test_ipv6_route_type_data(self) -> 'None':
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        self.assertRefused('ip', IPv6_Route.from_fields, type=Routing.Source_Route, data={'ips': ['2001:db8::1']},
                           next=TransType.UDP, payload=b'')

    def test_pcapng_dsb_secrets(self) -> 'None':
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.secrets_type import SecretsType
        from pcapkit.foundation.engines.pcapng import Context
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        section = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block={})
        context = Context(section.info)  # type: ignore[arg-type]
        self.assertRefused('entries', PCAPNG.from_fields, num=1, sct=1, ctx=context,
                           type=BlockType.Decryption_Secrets_Block,
                           block={'secrets_type': SecretsType.TLS_Key_Log, 'secrets_data': {'entires': {}}})

    def test_ppp_control_packet(self) -> 'None':
        from pcapkit.const.ppp.protocol import Protocol
        from pcapkit.protocols.link.ppp.protocol import PPP

        self.assertRefused('identifier', PPP.from_fields, protocol=Protocol.Link_Control_Protocol,
                           control_packet={'code': 1, 'identifer': 2, 'data': b''})


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RegisteredConstructorTests(unittest.TestCase):
    """A constructor registered as a callable gets every keyword it is given, unchecked."""

    def test_an_option_constructor_taking_kwargs(self) -> 'None':
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp import data as tcp_data
        from pcapkit.protocols.transport.tcp import schema as tcp_schema
        from pcapkit.protocols.transport.tcp.protocol import TCP

        given = []  # type: list[dict[str, Any]]

        def read_option(schema: 'Any', *, options: 'Any') -> 'Any':
            return tcp_data.UnassignedOption(kind=schema.kind, length=schema.length, data=schema.data)

        def make_option(code: 'Any', option: 'Any' = None, **kwargs: 'Any') -> 'Any':
            given.append(kwargs)
            return tcp_schema.UnassignedOption(kind=code, length=len(kwargs['payload']) + 2, data=kwargs['payload'])

        code = Option.get(250)
        self.assertNotIn(code, TCP.__option__)
        self.addCleanup(TCP.__option__.pop, code, None)
        TCP.register_option(code, (read_option, make_option))
        packet = TCP.from_fields(srcport=1, dstport=2, syn=True, options=[(code, {'payload': b'yy'})])
        self.assertEqual(given, [{'payload': b'yy'}])
        self.assertIn(b'\xfa\x04yy', packet.data)

    def test_a_maker_reading_a_mapping(self) -> 'None':
        from pcapkit.const.dhcp.option import Option
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        code = Option.get(224)
        self.assertNotIn(code, DHCPv4.__option__)
        self.addCleanup(DHCPv4.__option__.pop, code, None)
        DHCPv4.register_option(code, (lambda code, data: data, lambda code, data: b'\x01'))
        packet = DHCPv4.from_fields(xid=0x3D1D, chaddr='00:0b:82:01:fc:42', file=b'',
                                    options=({'code': Option.DHCP_Msg_Type, 'data': {'type': 1}},
                                             {'code': code, 'data': {'unread': 1}}, {'code': Option.End}))
        self.assertIn(b'\xe0\x01\x01', packet.data)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RebuildTests(unittest.TestCase):
    """A parsed item rebuilds from its data model, or the fields its ``to_dict()`` holds, as before."""

    def assertRebuilds(self, build: 'Any', items: 'list[tuple[Any, Any]]', parse: 'Any') -> 'None':
        original = build(items)
        parsed = list(parse(original).items(multi=True))
        for form, convert in (('model', lambda model: model), ('to_dict', lambda model: model.to_dict())):
            with self.subTest(form=form):
                self.assertEqual(build([(code, convert(model)) for code, model in parsed]), original)

    def test_tcp_options(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP

        def parse(data: 'bytes') -> 'Any':
            return TCP(data, len(data)).info.options

        self.assertRebuilds(lambda items: TCP.from_fields(options=items, **TCP_BASE).data,
                            [(Option.Maximum_Segment_Size, {'mss': 1460})], parse)
        # A Multipath TCP builder hands its fields on to the subtype's, which takes the model's too.
        ack = {**TCP_BASE, 'syn': False, 'ack': True}
        self.assertRebuilds(lambda items: TCP.from_fields(options=items, **ack).data,
                            [(Option.Multipath_TCP, {'subtype': MPTCPOption.MP_PRIO, 'backup': True, 'addr_id': 1})],
                            parse)

    def test_internet_options_and_parameters(self) -> 'None':
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        self.assertRebuilds(lambda items: IPv4.from_fields(options=items, protocol=6, src='192.0.2.1',
                                                           dst='198.51.100.1', payload=b'').data,
                            [(OptionNumber.RTRALT, {'alert': 0})], lambda data: IPv4(data).info.options)
        for cls in (HOPOPT, IPv6_Opts):
            with self.subTest(cls=cls.__name__):
                self.assertRebuilds(lambda items, cls=cls: cls.from_fields(options=items, next=TransType.UDP,
                                                                           payload=b'').data,
                                    [(Option.Router_Alert, {'alert': 0})],
                                    lambda data, cls=cls: cls(data, extension=True).info.options)
        hip = {'next': 6, 'packet': 1, 'version': 2, 'checksum': b'\x00\x00', 'controls_anonymous': False,
               'shit': 0, 'rhit': 0, 'payload': b'', 'extension': True}
        self.assertRebuilds(lambda items: HIP.from_fields(parameters=items, **hip).data,
                            [(Parameter.PUZZLE, {'lifetime': 1, 'index': 0x55, 'opaque': b'\x00\x01'})],
                            lambda data: HIP(data, extension=True).info.parameters)

    def test_dccp_option_and_sctp_chunk(self) -> 'None':
        from pcapkit.const.dccp.option import Option
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.parameter import Parameter
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        dccp = {'srcport': 50000, 'dstport': 5001, 'type': 3, 'x': True, 'seq': 1, 'ack': 1,
                'checksum': b'\x00\x00', 'payload': b''}
        self.assertRebuilds(lambda items: DCCP.from_fields(options=items, **dccp).data,
                            [(Option.Timestamp, {'timestamp': 7})], lambda data: DCCP(data).info.options)
        # A chunk's builder takes the model's fields as keywords, its parameters among them.
        self.assertRebuilds(lambda items: SCTP.from_fields(chunks=items, **SCTP_BASE).data,
                            [(Chunk.Heartbeat_Request, {'parameters': [(Parameter.Heartbeat_Info, {'info': b'xy'})]})],
                            lambda data: SCTP(data).info.chunks)

    def test_ipv6_route_data_from_a_parsed_header(self) -> 'None':
        """A header's ``to_dict()``, its own fields aside, rebuilds as routing data, and a misspelt key is refused."""
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        def build(data: 'Any', payload: 'bytes' = b'') -> 'bytes':
            return IPv6_Route.from_fields(type=Routing.Source_Route, data=data, next=TransType.UDP,
                                          payload=payload).data

        original = build({'ip': ['2001:db8::1']})
        # The parsed header keeps its payload under the name ``__next_name__`` holds, beside ``packet``.
        for payload, layer in ((b'', 'nopayload'), (bytes.fromhex('c35000350008b1c6'), 'udp')):
            header = IPv6_Route(build({'ip': ['2001:db8::1']}, payload)).info.to_dict()
            data = {key: value for key, value in header.items() if key not in ('next', 'length', 'type', 'seg_left')}
            with self.subTest(payload=layer):
                self.assertEqual((header['__next_name__'], 'packet' in data), (layer, True))
                self.assertEqual(build(data), original)
                with self.assertRaisesRegex(UnexpectedKeyword, r"\[TypeNo 0\] unexpected keyword\(s\): 'ips' "
                                                               r"\(did you mean 'ip'\?\)$"):
                    build(dict(data, ips=['2001:db8::2']))

    def test_a_caa_record_from_its_to_dict(self) -> 'None':
        """``critical``, which the builder derives from ``flags`` and never reads, is taken, and ``flags`` wins."""
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        record = {'name': 'example.com', 'type': 257, 'class': 1, 'ttl': 60,
                  'rdata': {'flags': 128, 'tag': b'issue', 'value': b'ca.example.net'}}
        original = DNS.from_fields(answer=(record,)).data
        fields = DNS(original).info.answer[0].to_dict()
        self.assertIs(fields['rdata']['critical'], True)
        for critical in (True, False):
            with self.subTest(critical=critical):
                rdata = dict(fields['rdata'], critical=critical)
                self.assertEqual(DNS.from_fields(answer=(dict(fields, rdata=rdata),)).data, original)
        with self.assertRaisesRegex(UnexpectedKeyword, r"\[RR 257\] unexpected keyword\(s\): 'flag' "
                                                       r"\(did you mean 'flags'\?\)$"):
            DNS.from_fields(answer=(dict(record, rdata={'flag': 128, 'tag': b'issue', 'value': b'x'}),))

    def test_a_calipso_option_with_a_bitmap_from_its_to_dict(self) -> 'None':
        """``cmpt_bitmap``, a field only the type checkers see, is taken, and a misspelt one is refused."""
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        calipso = {'domain': 1, 'level': 1, 'bitmap': b'\xaa\xbb\xcc\xdd'}
        for cls in (HOPOPT, IPv6_Opts):
            with self.subTest(cls=cls.__name__):
                def build(fields: 'Any', cls: 'Any' = cls) -> 'bytes':
                    return cls.from_fields(options=[(Option.CALIPSO, fields)], next=TransType.UDP, payload=b'').data

                fields = cls(build(calipso), extension=True).info.options[Option.CALIPSO].to_dict()
                self.assertEqual(bytes(fields['cmpt_bitmap']), calipso['bitmap'])
                build(fields)
                with self.assertRaisesRegex(UnexpectedKeyword, r"unexpected keyword\(s\): 'cmpt_bitmapp' "
                                                               r"\(did you mean 'cmpt_bitmap'\?\)$"):
                    build(dict(fields, cmpt_bitmapp=fields['cmpt_bitmap']))

    def test_a_misspelt_field_beside_a_parsed_one_is_still_refused(self) -> 'None':
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        built = TCP.from_fields(options=[(Option.Maximum_Segment_Size, {'mss': 1460})], **TCP_BASE).data
        fields = dict(TCP(built, len(built)).info.options[Option.Maximum_Segment_Size].to_dict(), msss=1)
        with self.assertRaisesRegex(UnexpectedKeyword, r"\[OptNo .*\] unexpected keyword\(s\): 'msss' "
                                                       r"\(did you mean 'mss'\?\)$"):
            TCP.from_fields(options=[(Option.Maximum_Segment_Size, fields)], **TCP_BASE)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class HelperTests(unittest.TestCase):
    """The helpers the dispatch sites share, on what no real builder gives them."""

    def test_a_builder_walking_its_fields_reads_them_all(self) -> 'None':
        from pcapkit.protocols.protocol import _FieldReader

        reader = _FieldReader({'spam': 1, 'ham': 2})
        self.assertEqual(len(reader), 2)
        self.assertEqual(reader.asked, set())
        self.assertEqual(dict(reader), {'spam': 1, 'ham': 2})
        self.assertEqual(reader.asked, {'spam', 'ham'})

    def test_octets_pass_through_and_a_plain_info_is_checked(self) -> 'None':
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.protocol import _FieldReader
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        proto = object.__new__(IPv4)
        with proto._read_fields(b'\x00', proto._make_opt_eool, name='[Option 1]') as given:
            self.assertIs(given, b'\x00')
        # NOTE: A plain Info names no type, so it is read and checked as a mapping is (#4056).
        model = Info(spam=1)
        with self.assertRaisesRegex(UnexpectedKeyword, "'spam'"):
            with proto._read_fields(model, proto._make_opt_eool, name='[Option 1]') as given:
                self.assertIsInstance(given, _FieldReader)
        with self.assertRaisesRegex(UnexpectedKeyword, "'spam'"):
            proto._check_builder(proto._make_opt_eool, model, name='[Option 1]')

    def test_a_builder_pcapkit_does_not_ship_is_left_unchecked(self) -> 'None':
        import types

        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.protocol import _ships_builder

        def _make_opt_custom(self: 'Any', kind: 'Any', **kwargs: 'Any') -> 'None':
            """A builder a subclass outside pcapkit adds, reading whatever it is given."""

        proto, other = object.__new__(IPv4), object.__new__(IPv4)
        self.assertTrue(_ships_builder(proto, proto._make_opt_eool))
        for func in (types.MethodType(_make_opt_custom, proto), other._make_opt_eool,
                     proto._make_ipv4_options.__func__):
            with self.subTest(func=func):
                self.assertFalse(_ships_builder(proto, func))
                proto._check_builder(func, {'spam': 1}, name='[Option 1]')

    def test_a_model_name_naming_no_model_adds_no_field(self) -> 'None':
        """Of the ``Data_*`` names an annotation holds, only one naming an :class:`Info` subclass adds fields."""
        import types

        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.protocol import _model_fields

        def builder(code: 'Any', item: 'Optional[Data_Spam | Data_Ham | Data_Eggs]' = None) -> 'None':
            """A builder whose model is missing from its module, not a class, or a model."""

        class Model(Info):
            """The one model the annotation names."""

            eggs: 'int'

        for namespace, fields in (({'Data_Ham': 1}, frozenset()),
                                  ({'Data_Ham': int, 'Data_Eggs': Model}, frozenset({'eggs', *Model.__included__}))):
            func = types.FunctionType(builder.__code__, namespace, builder.__name__, builder.__defaults__)
            func.__annotations__ = builder.__annotations__
            with self.subTest(namespace=sorted(namespace)):
                self.assertEqual(_model_fields(func), fields)

    def test_a_builder_naming_no_model_takes_its_readers(self) -> 'None':
        """A builder that takes a mapping takes the fields of the model its paired ``_read_*`` returns."""
        import types

        from pcapkit.protocols.application.dns.data import CAA
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.protocols.protocol import _model_fields

        class Owner:
            """A class whose attribute of the reader's name is no reader."""

            _read_rdata_caa = None

        fields = frozenset({'flags', 'critical', 'tag', 'value', *CAA.__included__})
        self.assertEqual(_model_fields(object.__new__(DNS)._make_rdata_caa), fields)
        # Unbound, or bound to a class without the reader, its mapping names no model.
        for func in (DNS._make_rdata_caa, types.MethodType(DNS._make_rdata_caa, Owner())):
            with self.subTest(func=func):
                self.assertEqual(_model_fields(func), frozenset())

    def test_an_alias_a_builder_records_is_taken(self) -> 'None':
        """Another name a builder records for one of its keywords is taken by the check, and nowhere else."""
        import types

        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.protocol import _model_fields
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        def _make_opt_spam(self: 'Any', kind: 'Any', *, spam: 'int' = 0, **kwargs: 'Any') -> 'None':
            """A builder taking ``spam`` under a second name too."""

        # NOTE: #3602 records the second name on the builder, mapped to the keyword it stands for; the
        # module makes the builder one pcapkit ships, which is the only kind checked.
        setattr(_make_opt_spam, '__keyword_aliases__', {'eggs': 'spam'})
        _make_opt_spam.__module__ = IPv4.__module__
        proto = object.__new__(IPv4)
        builder = types.MethodType(_make_opt_spam, proto)
        self.assertEqual(_model_fields(builder), frozenset({'eggs'}))
        proto._check_builder(builder, {'spam': 1, 'eggs': 1}, name='[Option 1]')
        with self.assertRaisesRegex(UnexpectedKeyword, r"unexpected keyword\(s\): 'egsg' \(did you mean 'eggs'\?\)$"):
            proto._check_builder(builder, {'egsg': 1}, name='[Option 1]')

    def test_type_checking_blocks_are_read_however_spelt(self) -> 'None':
        """``typing.TYPE_CHECKING`` counts as ``TYPE_CHECKING`` does, in a nested class too, and nothing else."""
        import sys
        import types
        from unittest import mock

        from pcapkit.protocols.protocol import _typing_only_fields

        source = '\n'.join((
            'import typing',
            'class Outer:',
            '    spam: int',
            '    if typing.TYPE_CHECKING:',
            '        ham: int',
            '    if DEBUG:',
            '        beans: int',
            '    class Inner:',
            '        if TYPE_CHECKING:',
            '            eggs: int',
            '            def method(self) -> None: ...',
            '        else:',
            '            bacon: int',
            'def function() -> None: ...',
        ))
        with mock.patch.dict(sys.modules, {'_spam_3572': types.ModuleType('_spam_3572')}), \
                mock.patch('inspect.getsource', return_value=source):
            found = _typing_only_fields.__wrapped__('_spam_3572')
        self.assertEqual(found, {'Outer': frozenset({'ham'}), 'Outer.Inner': frozenset({'eggs'})})

    def test_a_model_whose_source_cannot_be_read_takes_every_key(self) -> 'None':
        """Without the source, the fields only the type checkers see are unknown, so no key is refused."""
        from unittest import mock

        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.protocol import (_builder_fields, _fields_of, _model_fields,
                                                _typing_only_fields)

        def clear() -> 'None':
            for cache in (_typing_only_fields, _fields_of, _builder_fields):
                cache.cache_clear()

        clear()
        self.addCleanup(clear)
        ipv4, dns = object.__new__(IPv4), object.__new__(DNS)
        with mock.patch('inspect.getsource', side_effect=OSError('could not get source code')):
            self.assertIsNone(_model_fields(ipv4._make_opt_rtralt))
            ipv4._check_builder(ipv4._make_opt_rtralt, {'alret': 0}, name='[OptNo 148]')
            with dns._read_fields({'flag': 128}, dns._make_rdata_caa, name='[RR 257]') as fields:
                self.assertEqual(fields.get('flags'), None)
        # A module no longer imported is no source either.
        self.assertIsNone(_typing_only_fields.__wrapped__('_no_such_module_3572'))

    def test_a_key_that_is_no_name_is_listed_without_a_suggestion(self) -> 'None':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, r"^IPv4: \[Option 1\] unexpected keyword\(s\): 1, 'spma' "
                                                       r"\(did you mean 'spam'\?\)$"):
            object.__new__(IPv4)._check_keywords({'spma': 0, 1: 0}, ('spam',), name='[Option 1]')

    def test_a_bound_builder_keeps_the_keywords_after_its_args(self) -> 'None':
        """Binding leaves ``*args`` in place, ``self`` going into it, so a keyword after it is still taken."""
        from pcapkit.protocols.protocol import _signature_keywords

        self.assertEqual(_signature_keywords(lambda *args, x=1: None, 1, True), {'x'})


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ModelFieldTests(unittest.TestCase):
    """Every field of a builder's data model is taken, however the model declares it."""

    @staticmethod
    def _protocols() -> 'list[type]':
        """Every protocol class pcapkit ships, its modules all imported."""
        import importlib
        import pkgutil

        import pcapkit.protocols
        from pcapkit.protocols.protocol import ProtocolBase

        for info in pkgutil.walk_packages(pcapkit.protocols.__path__, 'pcapkit.protocols.'):
            if info.name.endswith('.protocol'):
                importlib.import_module(info.name)
        found, pending = set(), [ProtocolBase]  # type: set[type], list[type]
        while pending:
            for cls in pending.pop().__subclasses__():
                if cls not in found and cls.__module__.startswith('pcapkit.'):
                    found.add(cls)
                    pending.append(cls)
        return sorted(found, key=lambda cls: f'{cls.__module__}.{cls.__qualname__}')

    def test_every_model_name_a_builder_or_reader_annotates_resolves(self) -> 'None':
        """A ``Data_*`` name only the type checkers import would leave its model's fields out, unnoticed."""
        import inspect
        import re

        from pcapkit.corekit.infoclass import Info

        unresolved = set()  # type: set[str]
        for cls in self._protocols():
            for name, func in vars(cls).items():
                if not name.startswith(('_make_', '_read_')) or not callable(func):
                    continue
                function = inspect.unwrap(func)
                signature = inspect.signature(function)
                for note in (*(param.annotation for param in signature.parameters.values()),
                             signature.return_annotation):
                    for model in re.findall(r'\bData_\w+', note) if isinstance(note, str) else ():
                        value = function.__globals__.get(model)
                        if not (isinstance(value, type) and issubclass(value, Info)):
                            unresolved.add(f'{function.__module__}: {model}')
        self.assertEqual(sorted(unresolved), [])

    def test_every_field_of_a_builders_model_is_taken(self) -> 'None':
        """Each annotated field, at run time, under ``if TYPE_CHECKING:``, or named by a keyword, is taken."""
        import ast
        import inspect
        import re
        import textwrap

        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.protocol import _model_fields

        def own(base: 'type') -> 'set[str]':
            """What the body of ``base`` annotates, read off its own source, with what it holds at run time."""
            node = ast.parse(textwrap.dedent(inspect.getsource(base))).body[0]
            assert isinstance(node, ast.ClassDef)
            names = set(getattr(base, '__annotations__', {}))
            for stmt in node.body:
                # NOTE: ``TYPE_CHECKING`` is a Name, ``typing.TYPE_CHECKING`` an Attribute.
                block = (stmt.body if isinstance(stmt, ast.If)
                         and getattr(stmt.test, 'id', getattr(stmt.test, 'attr', None)) == 'TYPE_CHECKING'
                         else [stmt])
                names.update(sub.target.id for sub in block
                             if isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name))
            return names

        def fields(model: 'type') -> 'set[str]':
            names = set().union(*map(own, model.__mro__[:model.__mro__.index(Info)]))
            return {name for name in names if not (name.startswith('__') and name.endswith('__'))}

        def models(cls: 'type', function: 'Any') -> 'list[type]':
            found = []  # type: list[type]
            for param in inspect.signature(function).parameters.values():
                names = re.findall(r'\bData_\w+', str(param.annotation))
                found = [value for value in map(function.__globals__.get, names)
                         if isinstance(value, type) and issubclass(value, Info)]
                if found:
                    break
            reader = getattr(cls, f'_read_{function.__name__[len("_make_"):]}', None)
            if callable(reader):
                reader = inspect.unwrap(reader)
                note = str(inspect.signature(reader).return_annotation)
                found += [value for value in map(reader.__globals__.get, re.findall(r'\bData_\w+', note))
                          if isinstance(value, type) and issubclass(value, Info)]
            return found

        missing, checked = {}, set()  # type: dict[str, list[str]], set[str]
        for cls in self._protocols():
            if inspect.isabstract(cls):
                continue
            proto = object.__new__(cls)  # type: Any
            for name in dir(cls):
                if not name.startswith('_make_') or not inspect.isfunction(inspect.getattr_static(cls, name, None)):
                    continue
                builder = getattr(proto, name)
                taken = _model_fields(builder)
                self.assertIsNotNone(taken, name)
                for model in models(cls, inspect.unwrap(builder.__func__)):
                    checked.add(model.__qualname__)
                    lost = sorted(fields(model) - set(taken or ()))
                    if lost:
                        missing[f'{cls.__name__}.{name} ({model.__name__})'] = lost
        self.assertEqual(missing, {})
        self.assertGreater(len(checked), 300)

    def test_fields_the_runtime_annotations_lack(self) -> 'None':
        """The fields that motivated reading the source and annotating keyword names at import."""
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.protocol import _model_fields

        for builder, field in ((object.__new__(HOPOPT)._make_opt_calipso, 'cmpt_bitmap'),
                               (object.__new__(PCAPNG)._make_option_comment, 'padding'),
                               (object.__new__(IPv4)._make_opt_tr, 'return')):
            with self.subTest(builder=builder.__name__):
                self.assertIn(field, _model_fields(builder) or ())


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class FreshProcessTests(unittest.TestCase):
    """A field named by a Python keyword is taken whether or not an instance of its model exists.

    Each such field is annotated at import, not by the first instance, so a check
    in a process that has parsed nothing yet takes it too. The process runs from
    the repository root, so it imports the tree under test; it reports
    ``pcapkit.__file__``, and that is asserted.

    """

    SCRIPT = '\n'.join((
        'import json, warnings',
        "warnings.simplefilter('ignore')",
        'import pcapkit',
        'from pcapkit.const.dns.rr_type import RRType',
        'from pcapkit.const.ipv4.option_number import OptionNumber',
        'from pcapkit.protocols.application.dns.data import Question, ResourceRecord',
        'from pcapkit.protocols.application.dns.protocol import DNS',
        'from pcapkit.protocols.internet.ipv4.data import OptionType, ToSField, TROption',
        'from pcapkit.protocols.internet.ipv4.protocol import IPv4',
        'from pcapkit.protocols.internet.ipv6.data import IPv6 as Data_IPv6',
        'from pcapkit.protocols.internet.ipv6.protocol import IPv6',
        'from pcapkit.protocols.protocol import _model_fields',
        'from pcapkit.utilities.compat import get_annotations',
        'def taken():',
        "    found = {'TROption.return': 'return' in (_model_fields(object.__new__(IPv4)._make_opt_tr) or ())}",
        "    for model, key in ((TROption, 'return'), (ToSField, 'del'), (OptionType, 'class'),",
        "                       (Data_IPv6, 'class'), (Question, 'class'), (ResourceRecord, 'class')):",
        "        found[f'{model.__name__}.{key} annotated'] = key in get_annotations(model)",
        '    return found',
        'before = taken()',
        "IPv4(IPv4.from_fields(options=[(OptionNumber.TR, {'id': 1, 'out': 2, 'ret': 3, 'origin': '192.0.2.1'})],",
        "                      protocol=17, src='192.0.2.1', dst='198.51.100.1', payload=b'').data)",
        "IPv6(IPv6.from_fields(src='2001:db8::1', dst='2001:db8::2', payload=b'').data)",
        "record = {'name': 'example.com', 'type': RRType.A, 'rdata': {'address': '192.0.2.1'}}",
        "DNS(DNS.from_fields(id=1, qr=True, question=({'name': 'example.com'},), answer=(record,)).data)",
        "print(json.dumps({'file': pcapkit.__file__, 'before': before, 'after': taken()}))",
    ))

    def test_before_and_after_the_first_instance(self) -> 'None':
        import json
        import pathlib
        import subprocess  # nosec: B404
        import sys

        from tests._support import scale_timeout
        from tests._tiers import ROOT

        proc = subprocess.run([sys.executable, '-c', self.SCRIPT], cwd=ROOT,  # nosec: B603
                              capture_output=True, text=True, timeout=scale_timeout(120), check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout.splitlines()[-1])
        self.assertEqual(pathlib.Path(result['file']).resolve().parents[1], ROOT)
        self.assertEqual(result['before'], dict.fromkeys(result['before'], True))
        self.assertEqual(result['after'], result['before'])
        self.assertEqual(len(result['before']), 7)


if __name__ == '__main__':
    unittest.main()
