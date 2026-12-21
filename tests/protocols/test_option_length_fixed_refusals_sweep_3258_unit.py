# -*- coding: utf-8 -*-
"""GitHub issue #3258: every TCP, IPv4, IPv6 option, ICMPv6 ND and SCTP item read by a Length it does not take.

Each code :file:`examples/generators/options.py` constructs is built alone, then given
every Length from the shortest its list reads up to one past its own, its contents cut
or zero-filled to match, inside a header framed for it, and followed by none or some of a
well-formed item, whose octets may complete the fields its Length leaves out. For every
such item:

* a parse warns at most once that the Length disagrees with the fields;
* a parse that warns stands, its reader no longer refusing that Length;
* a parse that stands reads the items after it where they begin, never taking their
  octets into it, and rebuilds the octets read, from the data and from its :obj:`dict`;
* a parse that warns is refused as a construction.

The items whose Length the lists report are those of :data:`FIXED`. Every octet string
is built here.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import WARNED, load_source
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): a sweep over every registered option and chunk, at every Length.
__tier__ = 'LATEST'

#: The codes some Length of which each list reports, by family.
FIXED = {
    'tcp-option': {
        'CC', 'CC_ECHO', 'CC_NEW', 'Corruption_experienced', 'Echo', 'Echo_Reply', 'MD5_Signature_Option',
        'Maximum_Segment_Size', 'Partial_Order_Connection_Permitted', 'Partial_Order_Service_Profile',
        'Quick_Start_Response', 'Record_Boundaries', 'SACK_Permitted', 'Selective_Negative_Acknowledgements',
        'TCP_Alternate_Checksum_Request', 'Timestamps', 'User_Timeout_Option', 'Window_Scale',
    },
    'tcp-mptcp': {
        'ADD_ADDR', 'DSS', 'MP_CAPABLE', 'MP_FAIL', 'MP_FASTCLOSE', 'MP_JOIN', 'MP_PRIO', 'MP_TCPRST', 'REMOVE_ADDR',
    },
    'ipv4-option': {
        'E_SEC', 'LSR', 'MTUP', 'MTUR', 'QS', 'RR', 'RTRALT', 'SEC', 'SID', 'SSR', 'TR', 'TS',
    },
    'ipv6-opts-option': {
        'CALIPSO', 'Home_Address', 'IP_DFF', 'Jumbo_Payload', 'Line_Identification_Option', 'MPL_Option',
        'PDM', 'Quick_Start', 'RPL_Option_0x23', 'RPL_Option_0x63', 'Router_Alert', 'SMF_DPD',
        'Tunnel_Encapsulation_Limit',
    },
    'hopopt-option': {
        'CALIPSO', 'Home_Address', 'IP_DFF', 'Jumbo_Payload', 'Line_Identification_Option', 'MPL_Option',
        'PDM', 'Quick_Start', 'RPL_Option_0x23', 'RPL_Option_0x63', 'Router_Alert', 'SMF_DPD',
        'Tunnel_Encapsulation_Limit',
    },
    'icmpv6-nd-option': {
        'Advertisement_Interval_Option', 'Authoritative_Border_Router_Option', 'Home_Agent_Information_Option',
        'MTU', 'PREF64_option', 'Prefix_Information', 'Proxy_Signature', 'RSA_Signature_option',
        'Recursive_DNS_Server_Option', 'Source_Address_List', 'Target_Address_List', 'Timestamp_option',
    },
    'sctp-chunk': {
        'Cookie_Acknowledgement', 'Forward_TSN', 'I_FORWARD_TSN', 'Initiation', 'Initiation_Acknowledgement',
        'Payload_Data', 'Payload_Data_supporting_Interleaving', 'Selective_Acknowledgement', 'Shutdown',
        'Shutdown_Acknowledgement', 'Shutdown_Complete',
    },
}


def _load_generator() -> 'Any':
    """:file:`examples/generators/options.py`, loaded by path."""
    return load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                       register=True)


def _words(area: bytes) -> bytes:
    """``area`` padded with zeros to 4-octet words."""
    return area + bytes(-len(area) % 4)


def _units(area: bytes, fixed: int) -> bytes:
    """``area`` padded with Pad1 or PadN options so that ``fixed`` octets and it fill 8-octet units."""
    pad = -(len(area) + fixed) % 8
    if pad == 1:
        return area + b'\x00'
    if pad:
        return area + bytes([1, pad - 2]) + bytes(pad - 2)
    return area


class Family:
    """How to frame, read and construct one list's items, and an item to follow them."""

    def __init__(self, label: str, items: 'Callable[[Any], list[Any]]', width: int, unit: int,
                 least: int, frame: 'Callable[[Any, bytes], Optional[bytes]]',
                 read: 'Callable[[bytes], Any]', construct: 'Callable[[Any, bytes], Any]',
                 trailer: bytes, codes: 'Callable[[Any], list[int]]') -> None:
        self.label, self.items, self.width, self.unit, self.least = label, items, width, unit, least
        self.frame, self.read, self.construct = frame, read, construct
        #: A well-formed item to follow the one swept, and the codes of a parse's items.
        self.trailer, self.codes = trailer, codes

    def total(self, length: int) -> int:
        """The octets an item declaring ``length`` takes: an IPv6 option's leaves out its type and itself."""
        octets = length * self.unit + (2 if self.label in ('ipv6-opts-option', 'hopopt-option') else 0)
        return octets + -octets % 4 if self.label == 'sctp-chunk' else octets


def _families() -> 'list[Family]':
    from pcapkit.const.icmpv6.type import Type as Enum_Type
    from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber
    from pcapkit.const.ipv6.option import Option as Enum_IPv6Option
    from pcapkit.const.tcp.option import Option as Enum_TCPOption
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
    from pcapkit.protocols.transport.sctp.protocol import SCTP
    from pcapkit.protocols.transport.tcp.protocol import TCP

    generator = _load_generator()
    tcp_base = generator.FAMILY_MAP['tcp-option'].build.__globals__['TCP_BASE']
    ipv4_base = generator.FAMILY_MAP['ipv4-option'].build.__globals__['IPV4_BASE']
    sctp_base = generator.FAMILY_MAP['sctp-chunk'].build.__globals__['SCTP_BASE']

    def options(made: 'Any', skip: 'tuple[Any, ...]', name: str = 'kind') -> 'list[Any]':
        return [item for item in made.__header__.options
                if not isinstance(item, bytes) and getattr(item, name) not in skip]

    def tcp_frame(made: 'Any', item: bytes) -> 'Optional[bytes]':
        raw, area = bytes(made), _words(item)
        if len(area) > 40:
            return None
        return raw[:12] + bytes([(20 + len(area)) // 4 << 4 | raw[12] & 0x0F]) + raw[13:20] + area

    def ipv4_frame(made: 'Any', item: bytes) -> 'Optional[bytes]':
        raw, area = bytes(made), _words(item)
        if len(area) > 40:
            return None
        return bytes([0x40 | (20 + len(area)) // 4, raw[1]]) + struct.pack('!H', 20 + len(area)) + raw[4:20] + area

    def tcp_construct(made: 'Any', item: bytes) -> 'Any':  # pylint: disable=unused-argument
        return TCP.from_fields(options=[item], **tcp_base)

    def keys(listed: 'Any') -> 'list[int]':
        return [int(key) for key, _ in listed.items(multi=True)]

    def ipv6_frame(made: 'Any', item: bytes) -> bytes:
        return bytes([59, (len(_units(item, 2)) + 2) // 8 - 1]) + _units(item, 2)

    tcp_skip = (Enum_TCPOption.No_Operation, Enum_TCPOption.End_of_Option_List)
    ipv6_skip = (Enum_IPv6Option.Pad1, Enum_IPv6Option.PadN)
    return [
        # each followed by No-Operation options
        Family('tcp-option', lambda made: options(made, tcp_skip), 1, 1, 2, tcp_frame,
               lambda raw: TCP(raw, len(raw)), tcp_construct, b'\x01', lambda layer: keys(layer.info.options)),
        Family('tcp-mptcp', lambda made: options(made, tcp_skip), 1, 1, 2, tcp_frame,
               lambda raw: TCP(raw, len(raw)), tcp_construct, b'\x01', lambda layer: keys(layer.info.options)),
        Family('ipv4-option', lambda made: options(made, (Enum_OptionNumber.NOP, Enum_OptionNumber.EOOL), 'type'),
               1, 1, 2, ipv4_frame, lambda raw: IPv4(raw, len(raw)),
               lambda made, item: IPv4.from_fields(options=[item], **ipv4_base),
               b'\x01', lambda layer: keys(layer.info.options)),
        # each followed by Pad1 options
        Family('ipv6-opts-option', lambda made: options(made, ipv6_skip, 'type'), 1, 1, 0, ipv6_frame,
               lambda raw: IPv6_Opts(raw, len(raw), extension=True),
               lambda made, item: IPv6_Opts.from_fields(next=59, options=[item], extension=True),
               b'\x00', lambda layer: keys(layer.info.options)),
        Family('hopopt-option', lambda made: options(made, ipv6_skip, 'type'), 1, 1, 0, ipv6_frame,
               lambda raw: HOPOPT(raw, len(raw), extension=True),
               lambda made, item: HOPOPT.from_fields(next=59, options=[item], extension=True),
               b'\x00', lambda layer: keys(layer.info.options)),
        # each followed by Source Link-layer Address options
        Family('icmpv6-nd-option', lambda made: list(made.__header__.data.options), 1, 8, 1,
               lambda made, item: bytes(made)[:16] + item, lambda raw: ICMPv6(raw, len(raw)),
               lambda made, item: ICMPv6.from_fields(type=Enum_Type.Router_Advertisement, code=0,
                                                     body={'cur_hop_limit': 64, 'options': [item]}),
               bytes([1, 1]) + bytes(6), lambda layer: keys(layer.info.options)),
        # each followed by COOKIE ACK chunks
        Family('sctp-chunk', lambda made: list(made.__header__.chunks), 2, 1, 4,
               lambda made, item: bytes(made)[:12] + item, lambda raw: SCTP(raw, len(raw)),
               lambda made, item: SCTP.from_fields(chunks=[item], **sctp_base),
               bytes.fromhex('0b000004'), lambda layer: keys(layer.info.chunks)),
    ]


class OptionLengthSweepTests(unittest.TestCase):
    """Every item of the lists #3258 wires, at every Length, reads as the list ends it."""

    @staticmethod
    def cases() -> 'Iterator[tuple[Family, str, Any, bytes, int, bytes]]':
        """Each family, code name, construction, item octets, count of items after it and frame."""
        generator = _load_generator()
        for family in _families():
            source = generator.FAMILY_MAP[family.label]
            for case in generator.cases((source,)):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    try:
                        made = source.build(case.code, case.kwargs)
                    except Exception:  # pylint: disable=broad-except
                        continue  # a code that does not construct is the option sweep's (#1203)
                items = family.items(made)
                if not items:
                    continue
                item, offset, width = bytes(items[0]), 1 + family.width // 2, family.width
                length = int.from_bytes(item[offset:offset + width], 'big')
                for declared in range(family.least, length + 2):
                    if declared == length:
                        continue
                    total = family.total(declared)
                    octets = item[:offset] + declared.to_bytes(width, 'big') + item[offset + width:total]
                    octets += bytes(max(total - len(octets), 0))
                    # NOTE: Followed by as many items as would take, and complete, the fields it leaves out.
                    missing = -(-max(len(item) - total, 0) // len(family.trailer))
                    for count in sorted({0, 1, 2, missing, missing + 1}):
                        raw = family.frame(made, octets + family.trailer * count)
                        if raw is not None:
                            yield family, case.name, made, octets, count, raw

    @staticmethod
    def warned(read: 'Callable[[], Any]') -> 'tuple[Optional[Any], int, Optional[str]]':
        """What ``read()`` returns, :data:`None` where it raises, how often it warns of a Length, and its error."""
        from pcapkit.utilities.exceptions import BaseError

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            try:
                value, error = read(), None
            except BaseError as exc:
                value, error = None, str(exc)
        return value, sum(WARNED in str(item.message) for item in caught), error

    def test_every_item_at_every_length(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        reported = {label: set() for label in FIXED}  # type: dict[str, set[str]]
        for family, name, made, octets, after, raw in self.cases():
            with self.subTest(family=family.label, code=name, raw=raw.hex()):
                layer, count, error = self.warned(lambda: family.read(raw))  # pylint: disable=cell-var-from-loop
                self.assertLessEqual(count, 1)
                if count:
                    self.assertIsNone(error)
                if layer is None:
                    continue
                trailer = family.trailer[0]
                self.assertEqual(family.codes(layer)[1:1 + after], [trailer] * after)
                cls = type(layer)
                for data in (layer.info, layer.info.to_dict()):
                    rebuilt, again, _ = self.warned(lambda: cls.from_data(data))  # pylint: disable=cell-var-from-loop
                    self.assertEqual(bytes(rebuilt).hex(), raw.hex())
                    self.assertLessEqual(again, count)
                if count:
                    reported[family.label].add(name)
                    with self.assertRaisesRegex(ProtocolError, WARNED):
                        family.construct(made, octets)
        self.assertEqual(reported, FIXED)


if __name__ == '__main__':
    unittest.main()
