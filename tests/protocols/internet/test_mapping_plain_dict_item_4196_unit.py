# -*- coding: utf-8 -*-
"""A container's item given as a plain dict builds as the same fields given as a pair.

GitHub issue #4196: a mapping item that is no data model, as ``{'length': 6}``, was
handed to its builder as a generic ``Info`` holding only the keyword defaults, so a
builder reading a field of its data model, such as ``type`` or ``value``, escaped
:exc:`AttributeError`. It builds by its fields as keywords, as the list form's pair
does: the same octets, the same warnings and the same refusals.

Every octet string is built here.

"""
from __future__ import annotations

import collections
import datetime
import io
import types
import unittest
import warnings
from typing import TYPE_CHECKING

from pcapkit.const.ipv4.option_number import OptionNumber
from pcapkit.const.ipv6.option import Option
from pcapkit.const.ipv6.routing import Routing
from pcapkit.const.ipv6.srh_tlv import SRHTLV
from pcapkit.const.mh.ani_suboption import ANISuboption
from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
from pcapkit.const.mh.lma_mag_suboption import LMAControlledMAGSuboption
from pcapkit.const.mh.option import Option as MHOption
from pcapkit.const.mh.packet import Packet
from pcapkit.const.mh.qos_attribute import QoSAttribute
from pcapkit.const.pcapng.block_type import BlockType
from pcapkit.const.pcapng.option_type import OptionType
from pcapkit.const.pcapng.record_type import RecordType
from pcapkit.const.reg.transtype import TransType
from pcapkit.const.sctp.chunk import Chunk
from pcapkit.const.tcp.option import Option as TCPOption
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
from pcapkit.protocols.internet.mh.protocol import MH
from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
from pcapkit.protocols.transport.sctp.protocol import SCTP
from pcapkit.protocols.transport.tcp.protocol import TCP
from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): option builders of several protocols, pure Python.
__tier__ = 'LATEST'


def build(cls: type, options: Any) -> tuple[bytes, list[str]]:
    """An options header of ``cls`` holding ``options``, and the warnings it gave."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        octets = cls.from_fields(next=TransType.IPv6_NoNxt, options=options).data
    return octets, [str(item.message) for item in caught]


def first(result: Any) -> bytes:
    """The octets of the first item a container builder returns."""
    items = result[0] if isinstance(result, tuple) else result
    return items[0].pack()


class TestOptionsHeaderPlainDict(unittest.TestCase):
    """HOPOPT and IPv6-Opts build a plain dict item as its pair."""

    CASES = (
        (Option.PadN, {'length': 6}),
        (Option.Router_Alert, {'alert': 0}),
    )

    def test_builds_as_the_pair(self) -> None:
        for cls in (HOPOPT, IPv6_Opts):
            for code, fields in self.CASES:
                with self.subTest(protocol=cls.__name__, option=code):
                    self.assertEqual(build(cls, OrderedMultiDict([(code, dict(fields))])),
                                     build(cls, [(code, dict(fields))]))

    def test_nonzero_padn_is_refused_as_the_pair(self) -> None:
        fields = {'length': 6, 'pad': b'\x01\x02\x03\x04'}
        for cls in (HOPOPT, IPv6_Opts):
            with self.subTest(protocol=cls.__name__):
                with self.assertRaises(ProtocolError) as pair:
                    build(cls, [(Option.PadN, dict(fields))])
                with self.assertRaisesRegex(ProtocolError, 'not zeros') as item:
                    build(cls, OrderedMultiDict([(Option.PadN, dict(fields))]))
                self.assertEqual(str(item.exception), str(pair.exception))


class TestOtherBuildersPlainDict(unittest.TestCase):
    """The other builders taking a container's items build a plain dict item as its pair."""

    def cases(self) -> list[tuple[str, Callable[[Any], Any], Any]]:
        hopopt = HOPOPT.from_fields(next=TransType.IPv6_NoNxt)
        mh, ipv4, tcp = MH.from_fields(), IPv4.from_fields(), TCP.from_fields()
        return [
            ('HOPOPT', hopopt._make_hopopt_options, Option.Jumbo_Payload),
            ('MH options', mh._make_mh_options, MHOption.Binding_Refresh_Advice),
            ('MH FID sub-options', mh._make_fid_suboptions, FlowIDSuboption.BID_Reference),
            ('MH ANI sub-options', mh._make_ani_suboptions, ANISuboption.Network_Identifier),
            ('MH QoS attributes', mh._make_qos_attributes, QoSAttribute.Per_MN_Agg_Max_DL_Bit_Rate),
            ('MH LCMP sub-options', mh._make_lcmp_suboptions, LMAControlledMAGSuboption.Binding_Re_registration_Control),
            ('IPv4', ipv4._make_ipv4_options, OptionNumber.TR),
            ('TCP', tcp._make_tcp_options, TCPOption.Timestamps),
        ]

    def test_builds_as_the_pair(self) -> None:
        for name, maker, code in self.cases():
            with self.subTest(builder=name, code=code):
                self.assertEqual(first(maker(OrderedMultiDict([(code, {})]))), first(maker([(code, {})])))

    def test_srh_padn_builds_as_its_keywords(self) -> None:
        # A listed PadN TLV is dropped, so its builder given the fields as keywords is the reference.
        route = IPv6_Route.from_fields()
        built = route._make_srh_tlvs(OrderedMultiDict([(SRHTLV.PadN_TLV, {'length': 4})]))
        self.assertEqual(first(built), route._make_srh_tlv_pad(SRHTLV.PadN_TLV, length=4).pack())

    def test_sctp_chunk_builds_as_the_pair(self) -> None:
        sctp = SCTP.from_fields()
        for code, fields in ((Chunk.Payload_Data, {'data': b'\x01'}), (Chunk.Abort, {})):
            with self.subTest(code=code):
                self.assertEqual(sctp._make_sctp_chunk(code, dict(fields)).pack(),
                                 sctp._make_sctp_chunk(code, None, **fields).pack())

    def test_pcapng_builds_as_the_pair(self) -> None:
        pcapng = object.__new__(PCAPNG)
        pcapng._byte = 'little'
        pcapng._ctx = types.SimpleNamespace(interfaces=[types.SimpleNamespace(snaplen=4)],
                                            section=types.SimpleNamespace(byteorder='little'))
        pcapng._get_local_timezone = lambda: datetime.timezone.utc
        cases = (
            (BlockType.Interface_Description_Block, OptionType.if_tzone, 'if'),
            (BlockType.Interface_Description_Block, OptionType.if_filter, 'if'),
        )
        for block, code, namespace in cases:
            with self.subTest(code=code):
                pcapng._type, pcapng._opt = block, collections.Counter()
                item = first(pcapng._make_pcapng_options(OrderedMultiDict([(code, {})]), namespace=namespace))
                pcapng._type, pcapng._opt = block, collections.Counter()
                self.assertEqual(item, first(pcapng._make_pcapng_options([(code, {})], namespace=namespace)))
        for code in (RecordType.nrb_record_ipv4, RecordType.nrb_record_ipv6):
            with self.subTest(code=code):
                pcapng._type = BlockType.Name_Resolution_Block
                self.assertEqual(first(pcapng._make_nrb_records(OrderedMultiDict([(code, {})]))),
                                 first(pcapng._make_nrb_records([(code, {})])))


class TestMHSubOptionDataModel(unittest.TestCase):
    """An MH sub-option list builds a plain dict item, and a data model of its fields, as its pair."""

    CASES = (
        (MHOption.Flow_Identification_Mobility_Option, 'suboptions', FlowIDSuboption.BID_Reference,
         '_make_fid_suboptions'),
        (MHOption.Access_Network_Identifier, 'suboptions', ANISuboption.Network_Identifier, '_make_ani_suboptions'),
        (MHOption.Quality_of_Service, 'attributes', QoSAttribute.Per_MN_Agg_Max_DL_Bit_Rate, '_make_qos_attributes'),
        (MHOption.LMA_Controlled_MAG_Parameters, 'suboptions', LMAControlledMAGSuboption.Binding_Re_registration_Control,
         '_make_lcmp_suboptions'),
    )

    @staticmethod
    def build(option: MHOption, key: str, items: Any) -> bytes:
        """A Binding Refresh Request carrying ``option``, whose ``key`` holds ``items``."""
        return bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34', type=Packet.Binding_Refresh_Request,
                                    data={'options': [(option, {key: items})]}))

    def test_plain_dict_and_data_model_build_as_the_pair(self) -> None:
        mh = MH.from_fields()
        for option, key, code, maker in self.CASES:
            with self.subTest(option=option):
                raw = self.build(option, key, [(code, {})])
                self.assertEqual(self.build(option, key, OrderedMultiDict([(code, {})])), raw)
                info = MH(io.BytesIO(raw), len(raw), extension=True).info
                parsed = next(item for name, item in info.options.items(multi=True) if name == option)[key][code]
                # NOTE: Copied by its fields, so that it holds no declared octets to replay.
                fields = {name: parsed[name] for name in parsed.keys()}
                octets = first(getattr(mh, maker)([(code, {})]))
                model = type(parsed).from_dict(fields)
                self.assertEqual(first(getattr(mh, maker)(OrderedMultiDict([(code, model)]))), octets)
                # one holding the octets its Length declared is those octets (#3519)
                declared = type(parsed).from_dict({**fields, '__declared__': octets})
                self.assertEqual(getattr(mh, maker)(OrderedMultiDict([(code, declared)]))[0], octets)
                self.assertEqual(bytes(MH.from_data(info).data), raw)


    def test_to_dict_builds_and_refuses_as_the_pair(self) -> None:
        mh = MH.from_fields()
        for option, key, code, maker in self.CASES:
            with self.subTest(option=option):
                raw = self.build(option, key, [(code, {})])
                info = MH(io.BytesIO(raw), len(raw), extension=True).info
                parsed = next(item for name, item in info.options.items(multi=True) if name == option)[key][code]
                fields = parsed.to_dict()
                build = getattr(mh, maker)
                self.assertEqual(first(build(OrderedMultiDict([(code, dict(fields))]))),
                                 first(build([(code, dict(fields))])))
                # a key naming the maker's type or data model is refused as any other it never reads
                for key in ('bogus', 'code', 'option'):
                    with self.subTest(option=option, key=key):
                        with self.assertRaises(UnexpectedKeyword) as pair:
                            build([(code, {key: 1})])
                        with self.assertRaises(UnexpectedKeyword) as item:
                            build(OrderedMultiDict([(code, {key: 1})]))
                        self.assertEqual(str(item.exception), str(pair.exception))
                        self.assertIn(repr(key), str(item.exception))


def pcapng() -> PCAPNG:
    """A PCAP-NG layer to build and read options and records with, outside a capture."""
    layer = object.__new__(PCAPNG)
    layer._byte = 'little'
    layer._ctx = types.SimpleNamespace(interfaces=[types.SimpleNamespace(snaplen=4)],
                                       section=types.SimpleNamespace(byteorder='little'))
    layer._get_local_timezone = lambda: datetime.timezone.utc
    return layer


class TestToDictParity(unittest.TestCase):
    """A parsed item's ``to_dict()`` builds as a plain dict item as it does as a pair."""

    def test_srh_tlv(self) -> None:
        code = SRHTLV.Reserved_6
        raw = IPv6_Route.from_fields(next=TransType.IPv6_NoNxt, type=Routing.Segment_Routing_Header, seg_left=0,
                                     data={'segments': ['2001:db8::1'], 'tlvs': [(code, {})]}).data
        parsed = IPv6_Route(raw).info.tlvs[code]
        route = IPv6_Route.from_fields()
        pair = first(route._make_srh_tlvs([(code, dict(parsed.to_dict()))]))
        self.assertEqual(first(route._make_srh_tlvs(OrderedMultiDict([(code, dict(parsed.to_dict()))]))), pair)
        self.assertEqual(first(route._make_srh_tlvs(OrderedMultiDict([(code, parsed)]))), pair)
        # the PadN TLV aligning it, which the list form drops, builds as a data model and as its fields
        pad = IPv6_Route(raw).info.tlvs[SRHTLV.PadN_TLV]
        self.assertEqual(first(route._make_srh_tlvs(OrderedMultiDict([(SRHTLV.PadN_TLV, pad)]))),
                         first(route._make_srh_tlvs(OrderedMultiDict([(SRHTLV.PadN_TLV, dict(pad.to_dict()))]))))

    def test_pcapng_option_and_record(self) -> None:
        layer = pcapng()

        def options(items: Any) -> Any:
            layer._type, layer._opt = BlockType.Interface_Description_Block, collections.Counter()
            return layer._make_pcapng_options(items, namespace='if')

        def records(items: Any) -> Any:
            layer._type = BlockType.Name_Resolution_Block
            return layer._make_nrb_records(items)

        for code, make, read in ((OptionType.if_tzone, options, layer._read_pcapng_options),
                                 (RecordType.nrb_record_ipv4, records, layer._read_nrb_records)):
            with self.subTest(code=code):
                built = make([(code, {})])[0][0]
                # NOTE: A fresh packet mapping each time; one shared across them broke the second read.
                schema = type(built).unpack(built.pack({'byteorder': 'little'}), packet={'byteorder': 'little'})
                fields = read([schema])[code].to_dict()
                self.assertEqual(make(OrderedMultiDict([(code, dict(fields))]))[0][0].pack({'byteorder': 'little'}),
                                 make([(code, dict(fields))])[0][0].pack({'byteorder': 'little'}))

    def test_sctp_chunk(self) -> None:
        sctp = SCTP.from_fields()
        for code, fields in ((Chunk.Payload_Data, {'data': b'\x01'}), (Chunk.Abort, {})):
            with self.subTest(code=code):
                raw = bytes(SCTP.from_fields(chunks=[(code, fields)]))
                parsed = SCTP(io.BytesIO(raw), len(raw)).info.chunks[code]
                pair = sctp._make_sctp_chunk(code, None, **parsed.to_dict()).pack()
                self.assertEqual(sctp._make_sctp_chunk(code, dict(parsed.to_dict())).pack(), pair)
                self.assertEqual(sctp._make_sctp_chunk(code, parsed).pack(), pair)


if __name__ == '__main__':
    unittest.main()
