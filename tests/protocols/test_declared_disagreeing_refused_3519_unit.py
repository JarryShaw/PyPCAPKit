# -*- coding: utf-8 -*-
"""GitHub issue #3519: a construction whose hand-set ``__declared__`` disagrees with its data's fields is refused.

After #3474 and #3495. A maker writes the octets an item's data keeps as ``__declared__`` in place
of the item its fields would build (#3258).
:func:`~pcapkit.corekit.schema.declared_length.check_declared` now reads them again on a
construction, through the item's own reader, under every ``PCAPKIT_MIMIC`` value, as #3529 refuses
an IPv6 Payload Length. For each maker that writes them, an item of each list it builds is
checked here, in each value:

* octets reading as the data's own fields build as the fields do;
* octets reading as other fields, as a field the data lacks, or as one item and more, are
  refused;
* ``from_data`` writes the octets kept, whatever they read as, as before.

The helper itself is checked last. Every octet string is built here.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING, NamedTuple

from tests._support import VALUES, mimic, reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Literal, Optional

#: Test tier (#1958): one process variable's switch and pure-Python round trips, interpreter-independent.
__tier__ = 'LATEST'

#: What a refused construction says, after the item's alias and code.
REFUSED = r'__declared__ [0-9a-f]* (reads|rebuilds as|fails to read)'

#: What PCAP-NG warns of a Packet Block, on a parse and a construction alike.
OBSOLETE = 'PCAP-NG: Packet Block has been obsolete!'


def warned(messages: 'list[str]') -> 'list[str]':
    """The warnings among ``messages`` but :data:`OBSOLETE`."""
    return [message for message in messages if message.startswith('warned: ') and OBSOLETE not in message]


def first(items: 'Any') -> 'Any':
    """The first value of an :class:`~pcapkit.corekit.multidict.OrderedMultiDict`."""
    return next(value for _, value in items.items(multi=True))


class Item(NamedTuple):
    """An item of a list one maker builds, as a layer holds it."""

    #: The item's list, and its protocol.
    name: str
    #: The layer's octets, the item among them once.
    raw: bytes
    #: The item's octets.
    octets: bytes
    #: Octets of as many, reading as the item with another value in a field.
    other: bytes
    #: Parses a layer.
    read: 'Callable[[bytes], Any]'
    #: The item's data in a layer's.
    item: 'Callable[[Any], Any]'
    #: Constructs a layer from a layer's data.
    build: 'Callable[[Any], Any]'
    #: Rebuilds a layer from its data, or :data:`None` where ``from_data`` alone does.
    rebuild: 'Optional[Callable[[Any], Any]]' = None


def tcp_items() -> 'Iterator[Item]':
    """A TCP option (RFC 9293 Section 3.2), a DCCP option (RFC 4340 Section 5.8), an IPv4 option
    (RFC 791 Section 3.1), and an ICMPv6 Neighbor Discovery option (RFC 4861 Section 4.6)."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.protocols.transport.dccp.protocol import DCCP
    from pcapkit.protocols.transport.tcp.protocol import TCP

    # Maximum Segment Size, 1460 (RFC 9293 Section 3.2).
    def tcp(options: 'Any') -> 'Any':
        return TCP.from_fields(srcport=1234, dstport=80, syn=True, options=options)

    mss = bytes.fromhex('020405b4')
    yield Item('TCP option', bytes(tcp([mss])), mss, bytes.fromhex('020405b5'),
               lambda raw: TCP(raw, len(raw)), lambda info: first(info.options), lambda info: tcp(info.options))

    # Timestamp, 1 (RFC 4340 Section 13.1), in a DCCP-Request.
    def dccp(options: 'Any') -> 'Any':
        return DCCP.from_fields(srcport=5000, dstport=80, options=options)

    stamp = bytes.fromhex('2906' '00000001')
    yield Item('DCCP option', bytes(dccp([stamp])), stamp, bytes.fromhex('2906' '00000002'),
               lambda raw: DCCP(raw, len(raw)), lambda info: first(info.options), lambda info: dccp(info.options))

    # Router Alert (RFC 2113 Section 2.1).
    def ipv4(options: 'Any') -> 'Any':
        return IPv4.from_fields(protocol=253, src='1.2.3.4', dst='5.6.7.8', options=options, payload=b'')

    alert = bytes.fromhex('94040000')
    yield Item('IPv4 option', bytes(ipv4([alert])), alert, bytes.fromhex('94040001'),
               lambda raw: IPv4(raw, len(raw)), lambda info: first(info.options), lambda info: ipv4(info.options))

    # MTU, 1500 (RFC 4861 Section 4.6.4), in a Router Solicitation.
    def icmpv6(options: 'Any') -> 'Any':
        return ICMPv6.from_fields(type=133, code=0, body={'options': options})

    mtu = bytes.fromhex('0501' '0000' '000005dc')
    yield Item('ICMPv6 option', bytes(icmpv6([mtu])), mtu, bytes.fromhex('0501' '0000' '000005dd'),
               lambda raw: ICMPv6(raw, len(raw)), lambda info: first(info.options),
               lambda info: icmpv6(info.options))


def ipv6_items() -> 'Iterator[Item]':
    """A HOPOPT and an IPv6-Opts option (RFC 8200 Section 4.2), and IPv6-Route routing data."""
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    # Router Alert, an MLD message (RFC 2711 Section 2.1), then a PadN.
    alert = bytes.fromhex('05020000')
    yield Item('HOPOPT option', bytes(HOPOPT.from_fields(next=59, options=[alert], extension=True)), alert,
               bytes.fromhex('05020001'), lambda raw: HOPOPT(raw, len(raw), extension=True),
               lambda info: first(info.options),
               lambda info: HOPOPT.from_fields(next=59, options=info.options, extension=True))

    # Tunnel Encapsulation Limit, 4 (RFC 2473 Section 5.1), then a PadN.
    limit = bytes.fromhex('040104')
    yield Item('IPv6-Opts option', bytes(IPv6_Opts.from_fields(next=59, options=[limit], extension=True)), limit,
               bytes.fromhex('040105'), lambda raw: IPv6_Opts(raw, len(raw), extension=True),
               lambda info: first(info.options),
               lambda info: IPv6_Opts.from_fields(next=59, options=info.options, extension=True))

    # A Type 2 Routing header's reserved octets and home address (RFC 6275 Section 6.4.1).
    home = bytes(4) + bytes.fromhex('20010db8000000000000000000000009')
    raw = bytes(IPv6_Route.from_fields(next=59, type=2, seg_left=1, data=home, extension=True))
    yield Item('IPv6-Route data', raw, home, home[:-1] + b'\x0a',
               lambda raw: IPv6_Route(raw, len(raw), extension=True), lambda info: info,
               lambda info: IPv6_Route.from_fields(next=info.next, type=info.type, seg_left=info.seg_left,
                                                   data=info, extension=True))


def mh_items() -> 'Iterator[Item]':
    """A Mobility Header option (RFC 6275 Section 6.2), and an item of each of its options' lists."""
    from pcapkit.const.mh.ani_suboption import ANISuboption as Enum_ANISuboption
    from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption as Enum_FlowIDSuboption
    from pcapkit.const.mh.lma_mag_suboption import LMAControlledMAGSuboption as Enum_LMAControlledMAGSuboption
    from pcapkit.const.mh.option import Option as Enum_Option
    from pcapkit.const.mh.qos_attribute import QoSAttribute as Enum_QoSAttribute
    from pcapkit.protocols.internet.mh.protocol import MH
    from pcapkit.protocols.internet.mh.schema import CGAParameter as Schema_CGAParameter

    def build(options: 'Any') -> 'Any':
        """A Binding Refresh Request (RFC 6275 Section 6.1.2) of ``options``."""
        return MH.from_fields(next=59, type=0, checksum=b'\x00\x00', extension=True, data={'options': options})

    def item(name: str, option: 'Any', octets: str, other: str, pick: 'Callable[[Any], Any]') -> Item:
        return Item(name, bytes(build([option])), bytes.fromhex(octets), bytes.fromhex(other),
                    lambda raw: MH(raw, len(raw), extension=True), pick, lambda info: build(info.options))

    # Binding Refresh Advice, 10 (RFC 6275 Section 6.2.4).
    yield item('MH option', (Enum_Option.Binding_Refresh_Advice, {'interval': 10}), '0202000a', '0202000b',
               lambda info: first(info.options))
    # A BID Reference sub-option of BID 5 (RFC 6089 Section 4.2.1).
    yield item('MH FID sub-option', (Enum_Option.Flow_Identification_Mobility_Option, {
        'fid': 1, 'fid_pri': 2, 'status': 0, 'suboptions': [(Enum_FlowIDSuboption.BID_Reference, {'bid': [5]})],
    }), '02020005', '02020006', lambda info: first(first(info.options).suboptions))
    # A MAG Group Identifier sub-option of 5 (RFC 8191 Section 3).
    yield item('MH ANI sub-option', (Enum_Option.Access_Network_Identifier, {
        'suboptions': [(Enum_ANISuboption.MAG_Group_Identifier, {'group_id': 5})],
    }), '05020005', '05020006', lambda info: first(first(info.options).suboptions))
    # A Heartbeat Control sub-option (RFC 8127 Section 3.1).
    yield item('MH LCMP sub-option', (Enum_Option.LMA_Controlled_MAG_Parameters, {
        'suboptions': [(Enum_LMAControlledMAGSuboption.Heartbeat_Control,
                        {'interval': 5, 'retransmission_delay': 1, 'max_retransmissions': 3})],
    }), '0206000500010003', '0206000500010004', lambda info: first(first(info.options).suboptions))
    # A Per-MN-Agg-Max-DL-Bit-Rate attribute of 1000 (RFC 7222 Section 4.1).
    yield item('MH QoS attribute', (Enum_Option.Quality_of_Service, {
        'attributes': [(Enum_QoSAttribute.Per_MN_Agg_Max_DL_Bit_Rate, {'rate': 1000})],
    }), '01060000000003e8', '01060000000003e9', lambda info: first(first(info.options).attributes))
    # A Multi-Prefix extension (RFC 5648 Section 3) of a CGA Parameters option (RFC 4866 Section 5.6).
    parameter = Schema_CGAParameter(modifier=0, prefix=0, collision_count=0, public_key=b'\x30\x00',
                                    extensions=[bytes.fromhex('0012000c800000000000000000000007')])
    yield item('MH CGA extension', (Enum_Option.CGA_Parameters, {'parameters': [parameter]}),
               '0012000c800000000000000000000007', '0012000c800000000000000000000006',
               lambda info: first(first(info.options).parameters[0].extensions))


def other_items() -> 'Iterator[Item]':
    """A HIP parameter (RFC 7401 Section 5.2.1), and an SCTP chunk, parameter and error cause (RFC 9260
    Section 3.2)."""
    from pcapkit.const.hip.parameter import Parameter as Enum_Parameter
    from pcapkit.protocols.internet.hip.protocol import HIP
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    # HIP_MAC (RFC 7401 Section 5.2.12), whose status the parse computes and the octets do not hold.
    def hip(parameters: 'Any') -> 'Any':
        return HIP.from_fields(next=59, packet=1, version=2, checksum=b'\x00\x00', shit=1, rhit=2,
                               parameters=parameters, extension=True)

    mac = bytes.fromhex('f0410020') + b'\x11' * 32 + bytes(4)
    yield Item('HIP parameter', bytes(hip([(Enum_Parameter.HIP_MAC, {'hmac': b'\x11' * 32})])), mac,
               mac[:35] + b'\x12' + mac[36:], lambda raw: HIP(raw, len(raw), extension=True),
               lambda info: first(info.parameters), lambda info: hip(info.parameters))

    def sctp(chunks: 'Any') -> 'Any':
        return SCTP.from_fields(srcport=5000, dstport=80, vtag=0x11223344, chksum=bytes(4), chunks=chunks)

    def read(raw: bytes) -> 'Any':
        return SCTP(raw, len(raw))

    # SHUTDOWN, its Cumulative TSN Ack 5 (RFC 9260 Section 3.3.8).
    shutdown = bytes.fromhex('07000008' '00000005')
    yield Item('SCTP chunk', bytes(sctp([shutdown])), shutdown, bytes.fromhex('07000008' '00000006'), read,
               lambda info: first(info.chunks), lambda info: sctp(info.chunks))
    # An IPv4 Address parameter (Section 3.3.2.1) of an INIT.
    address = bytes.fromhex('00050008' 'c0000201')
    init = struct.pack('!BBHIIHHI', 1, 0, 28, 1, 2, 3, 4, 5) + address
    yield Item('SCTP parameter', bytes(sctp([init])), address, bytes.fromhex('00050008' 'c0000202'), read,
               lambda info: first(first(info.chunks).parameters), lambda info: sctp(info.chunks))
    # An Invalid Stream Identifier cause of stream 7 (Section 3.3.10.1) of an ERROR.
    cause = bytes.fromhex('00010008' '00070000')
    error = bytes.fromhex('09000010') + cause + bytes.fromhex('00040004')
    yield Item('SCTP error cause', bytes(sctp([error])), cause, bytes.fromhex('00010008' '00080000'), read,
               lambda info: first(first(info.chunks).error), lambda info: sctp(info.chunks))


def pcapng_items(order: 'Literal["little", "big"]') -> 'Iterator[Item]':
    """In a PCAP-NG section of ``order``, an option of each namespace's block (RFC 9963 Section 3.5),
    and a Name Resolution Block's record (Section 4.3)."""
    from pcapkit.const.pcapng.block_type import BlockType as Enum_BlockType
    from pcapkit.const.pcapng.option_type import OptionType as Enum_OptionType
    from pcapkit.const.pcapng.record_type import RecordType as Enum_RecordType
    from pcapkit.const.pcapng.secrets_type import SecretsType as Enum_SecretsType
    from pcapkit.const.reg.linktype import LinkType
    from pcapkit.foundation.engines.pcapng import Context
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

    section = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=Enum_BlockType.Section_Header_Block,
                                 block={'byteorder': order})
    context = Context(section.info)  # type: Any
    context.interfaces.append(PCAPNG.from_fields(
        num=1, sct=1, ctx=context, type=Enum_BlockType.Interface_Description_Block,
        block={'linktype': LinkType.ETHERNET, 'snaplen': 0x40000}).info)

    def word(value: int) -> bytes:
        return value.to_bytes(2, order)

    def item(name: str, kind: 'Enum_BlockType', data: 'dict[str, Any]', octets: bytes, other: bytes,
             pick: 'Callable[[Any], Any]', ctx: 'Any' = context) -> Item:
        def build(info: 'Any') -> 'Any':
            return PCAPNG.from_fields(num=2, sct=1, ctx=ctx, type=kind, block=info)

        with reported():
            raw = build(data).data
        return Item(f'PCAP-NG {name}, {order}-endian', raw, octets, other,
                    lambda raw: PCAPNG(raw, len(raw), num=2, sct=1, ctx=ctx), pick, build,
                    lambda info: PCAPNG.from_data(info, num=2, sct=1, ctx=ctx))

    def options(info: 'Any') -> 'Any':
        return first(info.options)

    end = (Enum_OptionType.opt_endofopt, {})
    # if_tsresol, of milliseconds (Section 4.2), in an IDB.
    tsresol = word(9) + word(1) + b'\x03' + bytes(3)
    yield item('if_tsresol', Enum_BlockType.Interface_Description_Block, {
        'linktype': LinkType.ETHERNET, 'snaplen': 0x40000,
        'options': [(Enum_OptionType.if_tsresol, {'resolution': 1000}), end],
    }, tsresol, tsresol[:4] + b'\x06' + tsresol[5:], options)
    # nrb_record_ipv4, of 1.2.3.4 named "a" (Section 4.3).
    record = word(1) + word(6) + bytes([1, 2, 3, 4]) + b'a\x00' + bytes(2)
    yield item('nrb_record_ipv4', Enum_BlockType.Name_Resolution_Block, {
        'records': [(Enum_RecordType.nrb_record_ipv4, {'ip': '1.2.3.4', 'names': ['a']}),
                    (Enum_RecordType.nrb_record_end, {})],
    }, record, record[:7] + b'\x05' + record[8:], lambda info: first(info.records))
    # opt_comment (Section 3.5.1), in a block of each namespace.
    comment, remark = word(1) + word(4) + b'hey!', [(Enum_OptionType.opt_comment, {'comment': 'hey!'}), end]
    for kind, data, ctx in (
            (Enum_BlockType.Section_Header_Block, {'byteorder': order, 'options': remark}, None),
            (Enum_BlockType.Packet_Block, {'timestamp': 0, 'packet_data': b'abcd', 'options': remark}, context),
            (Enum_BlockType.Name_Resolution_Block, {'records': [(Enum_RecordType.nrb_record_end, {})],
                                                    'options': remark}, context),
            (Enum_BlockType.Interface_Statistics_Block, {'timestamp': 0, 'options': remark}, context),
            (Enum_BlockType.Enhanced_Packet_Block, {'timestamp': 0, 'packet_data': b'abcd', 'options': remark},
             context),
            (Enum_BlockType.Decryption_Secrets_Block, {'secrets_type': Enum_SecretsType.TLS_Key_Log,
                                                       'secrets_data': b'', 'options': remark}, context),
    ):
        yield item(f'opt_comment in a {kind.name}', kind, data, comment, comment[:-2] + b'z!', options, ctx)


def items() -> 'Iterator[Item]':
    """Every item above."""
    yield from tcp_items()
    yield from ipv6_items()
    yield from mh_items()
    yield from other_items()
    yield from pcapng_items('little')
    yield from pcapng_items('big')


class DeclaredTestCase(unittest.TestCase):
    """Helpers: parse an item's layer, keep octets on its data, and construct or rebuild it."""

    def setUp(self) -> None:
        # A CGA Parameters extension of an unassigned type adds a member to CGAType, which a
        # shared import would keep.
        reimport_once_per_class(self, restore=True)

    def kept(self, item: Item, octets: bytes) -> 'Any':
        """The data of ``item``'s layer, parsed, its item keeping ``octets`` as ``__declared__``."""
        from pcapkit.corekit.schema.declared_length import keep_declared, replay_declared

        self.assertEqual(item.raw.count(item.octets), 1, item.raw.hex())
        with reported() as messages:
            info = item.read(item.raw).info
        self.assertEqual(warned(messages), [])
        self.assertIsNone(replay_declared(item.item(info)))
        keep_declared(item.item(info), octets)
        return info

    def refused(self, build: 'Callable[[], Any]', pattern: str = REFUSED) -> None:
        """``build()`` is refused with ``pattern``, warning nothing first."""
        from pcapkit.utilities.exceptions import ProtocolError

        with reported() as messages, self.assertRaisesRegex(ProtocolError, pattern):
            build()
        self.assertEqual(warned(messages), [])


class ConstructionTests(DeclaredTestCase):
    """A construction reads the octets again, under each value."""

    def test_octets_reading_as_the_fields_build_as_the_fields(self) -> None:
        for item in items():
            for value in VALUES:
                with self.subTest(item=item.name, mimic=value), mimic(value):
                    info = self.kept(item, item.octets)
                    with reported() as messages:
                        self.assertEqual(bytes(item.build(info)).hex(), item.raw.hex())
                    self.assertEqual(warned(messages), [])

    def test_octets_reading_as_other_fields_are_refused(self) -> None:
        for item in items():
            for value in VALUES:
                with self.subTest(item=item.name, mimic=value), mimic(value):
                    info = self.kept(item, item.other)
                    self.refused(lambda: item.build(info), r'__declared__ [0-9a-f]* reads ')

    def test_octets_reading_as_a_field_the_data_lacks_are_refused(self) -> None:
        """Octets padded with other than zeros read as a padding the data lacks, as a parse records
        one only where it is not zeros, and are refused; so is IPv6-Route data holding an octet past
        its fields, which ``scapy`` reads as no field but rebuilds without."""
        padded = {'HIP parameter': b'\x08', 'PCAP-NG if_tsresol': b'\x10', 'PCAP-NG nrb_record_ipv4': b'\x05'}
        for item in items():
            tail = next((tail for name, tail in padded.items() if item.name.startswith(name)), None)
            if item.name == 'IPv6-Route data':
                octets, padding = item.octets + b'\xdc', r"b'\\xdc'"
            elif tail is not None:
                octets, padding = item.octets[:-1] + tail, r"b'(\\x00)*\\x(08|10|05)'"
            else:
                continue
            for value in VALUES:
                with self.subTest(item=item.name, mimic=value), mimic(value):
                    info = self.kept(item, octets)
                    if item.name == 'IPv6-Route data' and value == 'scapy':
                        pattern = f'__declared__ {octets.hex()} rebuilds as {item.octets.hex()}$'
                    else:
                        pattern = f'__declared__ {octets.hex()} reads padding as {padding}, none given$'
                    self.refused(lambda: item.build(info), pattern)

    def test_an_rdnss_option_of_an_even_length_under_scapy(self) -> None:
        """Under ``scapy``, an RDNSS option of an even Length, which RFC 8106 Section 5.1 makes odd,
        keeps its header and whole addresses, silently: they build, and altered are refused."""
        from pcapkit.corekit.schema.declared_length import keep_declared, replay_declared
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        address = bytes.fromhex('20010db8000000000000000000000001')
        option = bytes.fromhex('1904' '0000' '00000e10') + address + address[:8]
        raw = bytes([133, 0]) + bytes(6) + option

        def build() -> 'Any':
            return ICMPv6.from_fields(type=133, code=0, body={'options': info.options})

        with mimic('scapy'):
            with reported() as messages:
                info = ICMPv6(raw, len(raw)).info
                kept = replay_declared(first(info.options))
                self.assertEqual(kept, option[:24])
                self.assertEqual(bytes(build()).hex(), raw.hex())
            self.assertEqual(warned(messages), [])
            keep_declared(first(info.options), option[:23] + b'\x00')
            self.refused(build, r'__declared__ 1904[0-9a-f]* reads addresses as ')

    def test_octets_of_one_item_and_more_are_refused(self) -> None:
        """Octets of an item then a Pad1, End of Option List or NOP, or anything else, are refused,
        as no rebuild writes them in place of the item alone."""
        from pcapkit.protocols.transport.tcp.protocol import TCP

        mss, = (item for item in items() if item.name == 'TCP option')
        for tail in (b'\x01', b'\x00', b'\x01\x01\x01\x01'):
            for value in VALUES:
                with self.subTest(tail=tail.hex(), mimic=value), mimic(value):
                    info = self.kept(mss, mss.octets + tail)
                    self.refused(lambda: mss.build(info), r'__declared__ 020405b4[0-9a-f]+ rebuilds as 020405b4$')
                    self.assertIsInstance(TCP.from_data(info), TCP)

    def test_octets_reading_as_no_item_are_refused(self) -> None:
        for item in items():
            for value in VALUES:
                with self.subTest(item=item.name, mimic=value), mimic(value):
                    info = self.kept(item, item.octets[:1])
                    self.refused(lambda: item.build(info))

    def test_a_rebuild_writes_the_octets_kept(self) -> None:
        """``from_data`` and ``from_data(info.to_dict())`` write whatever octets the data keeps."""
        for item in items():
            for value in VALUES:
                with self.subTest(item=item.name, mimic=value), mimic(value):
                    info = self.kept(item, item.other)
                    rebuild = item.rebuild or type(item.read(item.raw)).from_data
                    for data in (info, info.to_dict()):
                        with reported():
                            built = bytes(rebuild(data))
                        self.assertEqual(built.hex(), item.raw.replace(item.octets, item.other).hex())


class TLSTests(DeclaredTestCase):
    """SSL keeps them on a ``ServerHello``'s ``key_share`` under every value (#3474), and on an
    ``OCSPStatusRequest`` under ``scapy`` (#3351)."""

    @staticmethod
    def hello(data: 'Any') -> 'Any':
        """A TLS record of a ``ServerHello`` selecting TLS 1.3, its ``key_share`` of ``data``."""
        from tests.protocols.application.test_tls_server_share_trailing_octets_3474_unit import StrictTests

        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.tls.protocol import TLS

        return TLS.from_fields(content_type=ContentType(22), version=0x0303,
                               content=(StrictTests.hello_message(data, typed=True),))

    def test_a_key_share(self) -> None:
        """A ``KeyShareServerHello`` keeping the octets of another entry is refused, as is one keeping
        too few for any; under ``dpkt`` and ``scapy``, which read octets after the entry silently, one
        keeping them builds, as a construction from its octets does (#3474)."""
        from tests.protocols.application._tls import ext
        from tests.protocols.application.test_tls_server_share_trailing_octets_3474_unit import (
            P256, SELECT, X25519, server_hello, tls_record)

        from pcapkit.corekit.schema.declared_length import keep_declared
        from pcapkit.protocols.application.ssl.data import KeyShareEntry, KeyShareServerHello

        entry = KeyShareEntry(group=0x1d, key_exchange=X25519[4:])
        for name, octets in (('another group', b'\x00\x17' + X25519[2:]), ('another key', X25519[:-1] + b'\xff'),
                             ('another entry', P256), ('too few', X25519[:-1]), ('none', b'')):
            for value in VALUES:
                with self.subTest(octets=name, mimic=value), mimic(value):
                    self.refused(lambda: self.hello(keep_declared(KeyShareServerHello(server_share=entry), octets)))
        for value in ('dpkt', 'scapy'):
            octets = X25519 + b'\x01\x02'
            with self.subTest(octets='the entry and more', mimic=value), mimic(value), reported() as messages:
                built = self.hello(keep_declared(KeyShareServerHello(server_share=entry), octets)).data
            self.assertEqual(built, tls_record(server_hello(SELECT, ext(51, octets))))
            self.assertEqual(messages, [])

    def test_a_status_request(self) -> None:
        """Under ``scapy``, an ``OCSPStatusRequest`` keeping octets that read as another request is
        refused, and one keeping its own builds; every other value refuses any it keeps (#3351)."""
        from tests.protocols.application._tls import ext
        from tests.protocols.application.test_tls_responder_id_list_scapy_3351_unit import (DECLARED,
                                                                                            _client_hello, model)

        from pcapkit.protocols.application.tls.protocol import TLS

        _, request, responders, extensions = DECLARED[0]
        wire = _client_hello(ext(5, b'\x01' + request))
        with mimic('scapy'):
            content = TLS(wire, len(wire)).info.content

        def build(data: 'Any') -> 'Any':
            hello, = content
            body = hello.body.__class__(**{**hello.body, 'extensions': (
                hello.body.extensions[0].__class__(type=5, data=data),)})
            return TLS.from_fields(content_type=22, version=0x0303, content=(hello.__class__(**{**hello,
                                                                                                'body': body}),))

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                for case, data in (('its own', model(responders, extensions, request)),
                                   ('another list', model(b'\x00\x05\xab', extensions, request)),
                                   ('other extensions', model(responders, b'\x00', request)),
                                   ('more octets', model(responders, extensions, request + b'\x00'))):
                    with self.subTest(octets=case):
                        if value != 'scapy':
                            self.refused(lambda: build(data), 'request_extensions_length disagreeing')
                        elif case == 'its own':
                            with reported() as messages:
                                self.assertEqual(build(data).data.hex(), wire.hex())
                            self.assertEqual(messages, [])
                        else:
                            self.refused(lambda: build(data), r'__declared__ [0-9a-f]* reads ')


class CheckDeclaredTests(unittest.TestCase):
    """:func:`~pcapkit.corekit.schema.declared_length.check_declared` on its own."""

    @staticmethod
    def unused(read: 'Any') -> bytes:
        """A rebuild a check refuses or returns ahead of."""
        raise AssertionError(read)

    def check(self, data: 'Any', reread: 'Callable[[bytes], Any]',
              rebuild: 'Optional[Callable[[Any], bytes]]' = None, *, context: 'Optional[str]' = 'fields',
              outside: 'tuple[str, ...]' = ()) -> 'Optional[bytes]':
        """``check_declared`` of ``data`` in ``context``."""
        from pcapkit.corekit.schema.declared_length import check_declared
        from pcapkit.utilities.contextvars import constructing

        token = constructing.set(context)
        try:
            return check_declared(data, 'X: [OptNo 1]', reread, self.unused if rebuild is None else rebuild,
                                  outside=outside)
        finally:
            constructing.reset(token)

    def test_only_a_construction_reads_them(self) -> None:
        def reread(octets: bytes) -> 'Any':
            raise AssertionError(octets)

        data = {'value': 1, '__declared__': b'\x01\x02'}
        self.assertIsNone(self.check({'value': 1}, reread))
        self.assertIsNone(self.check({'value': 1, '__declared__': 'not octets'}, reread))
        for context in (None, 'data'):
            with self.subTest(context=context):
                self.assertEqual(self.check(data, reread, context=context), b'\x01\x02')

    def test_a_construction(self) -> None:
        from pcapkit.utilities.contextvars import constructing
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning, warn

        def reread(octets: bytes) -> 'Any':
            self.assertIsNone(constructing.get())
            warn('dropped', ProtocolWarning)
            return {'value': octets[1], 'status': 'computed', '__length__': 9}

        def rebuild(read: 'Any') -> bytes:
            return bytes([1, read['value']])

        with reported() as messages:
            self.assertEqual(self.check({'value': 2, 'status': 'given', '__declared__': b'\x01\x02'}, reread,
                                        rebuild, outside=('status',)), b'\x01\x02')
        self.assertEqual(messages, [])
        self.assertEqual(constructing.get(), None)
        for data, pattern in (
                ({'value': 2, '__declared__': b'\x01\x02'}, r"^X: \[OptNo 1\] __declared__ 0102 reads status as "
                                                            r"'computed', none given$"),
                ({'value': 3, '__declared__': b'\x01\x02'}, r'^X: \[OptNo 1\] __declared__ 0102 reads value as 2, '
                                                            r'not the 3 given$'),
                ({'other': 2, '__declared__': b'\x01\x02'}, r'^X: \[OptNo 1\] __declared__ 0102 reads no other, '
                                                            r'given 2$'),
                ({'value': 2, 'status': 'computed', '__declared__': b'\x01\x02\x03'},
                 r'^X: \[OptNo 1\] __declared__ 010203 rebuilds as 0102$'),
        ):
            with self.subTest(data=data), self.assertRaisesRegex(ProtocolError, pattern):
                self.check(data, reread, rebuild)

    def test_octets_reading_as_no_item(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        def unpack(octets: bytes) -> 'Any':
            return struct.unpack('!H', octets)

        def refuse(octets: bytes) -> 'Any':
            raise ProtocolError('invalid format')

        for reread, pattern in ((unpack, r'0102ff fails to read: unpack requires'),
                                (refuse, r'0102ff fails to read: invalid format'),
                                (lambda octets: None, r'0102ff reads as no item$'),
                                (lambda octets: octets, r'0102ff reads as no item$')):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ProtocolError, pattern):
                self.check({'value': 2, '__declared__': b'\x01\x02\xff'}, reread)

    def test_a_read_keeping_its_own_octets(self) -> None:
        """A re-read keeping octets of its own, as one of a Length disagreeing with its fields
        does, is held to them rather than to a rebuild."""
        from pcapkit.utilities.exceptions import ProtocolError

        def reread(octets: bytes) -> 'Any':
            return {'value': octets[1], '__declared__': octets[:2]}

        def rebuild(read: 'Any') -> bytes:
            raise AssertionError(read)

        self.assertEqual(self.check({'value': 2, '__declared__': b'\x01\x02'}, reread, rebuild), b'\x01\x02')
        with self.assertRaisesRegex(ProtocolError, '010203 rebuilds as 0102$'):
            self.check({'value': 2, '__declared__': b'\x01\x02\x03'}, reread, rebuild)


if __name__ == '__main__':
    unittest.main()
