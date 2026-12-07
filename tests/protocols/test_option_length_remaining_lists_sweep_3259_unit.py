# -*- coding: utf-8 -*-
"""GitHub issue #3259: every HOPOPT, MH, HIP and SCTP item read by a Length off by one.

Each code :file:`examples/generators/options.py` constructs is built alone, then given a
Length one octet past and one short of its own, its contents cut or zero-filled to match,
inside a header framed for it. For every such item:

* a parse warns at most once that the Length disagrees with the fields;
* a parse that stands rebuilds the octets read, from the data and from its :obj:`dict`;
* a parse that warns is refused as a construction.

The items whose Length the lists report are those of :data:`FIXED`, whose RFCs fix their
layout; a code whose fields are sized by its Length reports none. Every octet string is
built here.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import load_source, reimport_once_per_class
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): a sweep over every registered option, parameter and cause.
__tier__ = 'LATEST'

#: What a parse of an item whose Length disagrees with its fields warns.
WARNED = 'has an option whose Length disagrees with its fields: '

#: The codes whose Length, one off either way, each list reports, by family.
FIXED = {
    'hopopt-option': {
        'Home_Address', 'IP_DFF', 'Jumbo_Payload', 'Line_Identification_Option', 'PDM', 'Quick_Start',
        'RPL_Option_0x23', 'RPL_Option_0x63', 'Router_Alert', 'Tunnel_Encapsulation_Limit',
    },
    'mh-option': {
        'Access_Technology_Type_Option', 'Alternate_Care_of_Address', 'Alternate_IPv4_Care_of_Address',
        'Anchored_Prefix', 'Binding_Refresh_Advice', 'CGA_Parameters_Request', 'Care_of_Test',
        'Care_of_Test_Init', 'DLIF_Link_Local_Address', 'Delegated_Mobile_Network_Prefix',
        'Flow_Identification_Mobility_Option', 'GRE_Key_Option', 'Handoff_Indicator_Option',
        'Home_Network_Prefix_Option', 'IPv4_Address_Acknowledgement', 'IPv4_Care_of_Address',
        'IPv4_DHCP_Support_Mode', 'IPv4_Default_Router_Address', 'IPv4_Home_Address',
        'IPv4_Home_Address_Reply', 'IPv4_Home_Address_Request', 'IPv4_Traffic_Offload_Selector',
        'Link_local_Address_Option', 'Load_Information_Mobility_Option', 'Local_Prefix', 'MAG_IPv6_Address',
        'MAG_Multipath_Binding', 'MESG_ID_OPTION_TYPE', 'MN_ID_OPTION_TYPE', 'Mobile_Network_Prefix_Option',
        'Mobile_Node_Group_Identifier', 'Mobile_Node_Link_local_Address_Interface_Identifier_Option',
        'Mobility_Header_IPv6_Address_Prefix', 'NAT_Detection', 'Nonce_Indices', 'Previous_MAAR',
        'Quality_of_Service', 'Redirect_Capability_Mobility_Option', 'Redirect_Mobility_Option',
        'Restart_Counter', 'Serving_MAAR', 'Timestamp_Option', 'Transient_Binding',
    },
    'hip-parameter': {
        'DIFFIE_HELLMAN', 'ESP_INFO', 'FROM', 'HOST_ID', 'OVERLAY_TTL', 'R1_COUNTER', 'R1_Counter',
        'REG_FROM', 'RELAY_FROM', 'RELAY_TO', 'ROUTE_DST', 'ROUTE_VIA', 'SEQ', 'SEQ_DATA', 'SOLUTION',
        'TRANSACTION_PACING',
    },
    'sctp-parameter': {'Cookie_Preservative', 'Forward_TSN_supported', 'IPv4_Address', 'IPv6_Address'},
    'sctp-cause': {
        'Cookie_Received_While_Shutting_Down', 'Invalid_Mandatory_Parameter', 'Invalid_Stream_Identifier',
        'Missing_Mandatory_Parameter', 'No_User_Data', 'Out_of_Resource', 'Stale_Cookie',
    },
}


def _load_generator() -> 'Any':
    """:file:`examples/generators/options.py`, loaded by path."""
    return load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                       register=True)


def _opts(area: bytes, fixed: int) -> bytes:
    """``area`` padded with Pad1 or PadN options so that ``fixed`` octets and it fill 8-octet units."""
    pad = -(len(area) + fixed) % 8
    if pad == 1:
        return area + b'\x00'
    if pad:
        return area + bytes([1, pad - 2]) + bytes(pad - 2)
    return area


class Family:
    """How to frame, read and construct one list's items."""

    def __init__(self, label: str, items: 'Callable[[Any], list[Any]]', width: int,
                 total: 'Callable[[Any, int], int]', frame: 'Callable[[bytes, bytes], bytes]',
                 read: 'Callable[[bytes], Any]', construct: 'Callable[[bytes, bytes], Any]') -> None:
        self.label, self.items, self.width, self.total = label, items, width, total
        self.frame, self.read, self.construct = frame, read, construct


def _families() -> 'list[Family]':
    from pcapkit.const.ipv6.option import Option as Enum_IPv6Option
    from pcapkit.const.mh.option import Option as Enum_MHOption
    from pcapkit.protocols.internet.hip.protocol import HIP
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.mh.protocol import MH
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    def mh_total(item: 'Any', length: int) -> int:
        if item.type == Enum_MHOption.Binding_Authorization_Data_for_FMIPv6:
            return length + 6
        if item.type in (Enum_MHOption.Multicast_Mobility_Option, Enum_MHOption.Multicast_Acknowledgement_Option):
            return length * 4 + 4
        return length + 2

    def hip_frame(made: bytes, item: bytes) -> bytes:
        return made[:1] + bytes([(40 + len(item)) // 8 - 1]) + made[2:40] + item

    def sctp_frame(made: bytes, item: bytes) -> bytes:
        return made[:12] + made[12:14] + struct.pack('!H', 4 + len(item)) + item

    return [
        Family('hopopt-option', lambda made: [option for option in made.__header__.options
                                              if option.type not in (Enum_IPv6Option.Pad1, Enum_IPv6Option.PadN)],
               1, lambda item, length: length + 2,
               lambda made, item: bytes([59, (len(_opts(item, 2)) + 2) // 8 - 1]) + _opts(item, 2),
               lambda raw: HOPOPT(raw, len(raw), extension=True),
               lambda made, raw: HOPOPT.from_fields(next=59, options=[raw[2:]], extension=True)),
        Family('mh-option', lambda made: [option for option in made.__header__.data.options
                                          if option.type not in (Enum_MHOption.Pad1, Enum_MHOption.PadN)],
               1, mh_total,
               lambda made, item: bytes([59, (len(_opts(item, 8)) + 8) // 8 - 1]) + bytes(6) + _opts(item, 8),
               lambda raw: MH(raw, len(raw), extension=True),
               lambda made, raw: MH.from_fields(next=59, type=0, checksum=b'\x00\x00',
                                                data={'options': [raw[8:]]}, extension=True)),
        Family('hip-parameter', lambda made: list(made.__header__.param), 2,
               lambda item, length: 4 + length + -(4 + length) % 8, hip_frame,
               lambda raw: HIP(raw, len(raw), extension=True),
               lambda made, raw: HIP.from_fields(next=59, packet=1, version=made.__header__.ver['version'],
                                                 checksum=b'\x00\x00', shit=0, rhit=0,
                                                 parameters=[raw[40:]], extension=True)),
        Family('sctp-parameter', lambda made: list(made.__header__.chunks[0].parameters), 2,
               lambda item, length: length + -length % 4, sctp_frame,
               lambda raw: SCTP(raw, len(raw)),
               lambda made, raw: SCTP.from_fields(srcport=1, dstport=2, vtag=3, chksum=bytes(4),
                                                  chunks=[(raw[12], {'parameters': [raw[16:]]})])),
        Family('sctp-cause', lambda made: list(made.__header__.chunks[0].error), 2,
               lambda item, length: length + -length % 4, sctp_frame,
               lambda raw: SCTP(raw, len(raw)),
               lambda made, raw: SCTP.from_fields(srcport=1, dstport=2, vtag=3, chksum=bytes(4),
                                                  chunks=[(raw[12], {'error': [raw[16:]]})])),
    ]


class OptionLengthSweepTests(unittest.TestCase):
    """Every item of the lists #3259 wires, its Length one off, reads as the list ends it."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def cases(self) -> 'Iterator[tuple[Family, str, Any, bytes]]':
        """Each family, code name, construction and item octets off by one, with its frame."""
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
                item, width = bytes(items[0]), family.width
                length = int.from_bytes(item[width:2 * width], 'big')
                for declared in (length - 1, length + 1):
                    if declared < 0:
                        continue
                    total = family.total(items[0], declared)
                    octets = item[:width] + declared.to_bytes(width, 'big') + item[2 * width:total]
                    octets += bytes(max(total - len(octets), 0))
                    yield family, case.name, made, family.frame(bytes(made), octets)

    @staticmethod
    def warned(read: 'Callable[[], Any]') -> 'tuple[Optional[Any], int]':
        """What ``read()`` returns, :data:`None` where it raises, and how often it warns of a Length."""
        from pcapkit.utilities.exceptions import BaseError

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            try:
                value = read()
            except BaseError:
                value = None
        return value, sum(WARNED in str(item.message) for item in caught)

    def test_every_item_off_by_one(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        reported = {label: set() for label in FIXED}  # type: dict[str, set[str]]
        for family, name, made, raw in self.cases():
            with self.subTest(family=family.label, code=name, raw=raw.hex()):
                layer, count = self.warned(lambda: family.read(raw))  # pylint: disable=cell-var-from-loop
                self.assertLessEqual(count, 1)
                if layer is None:
                    continue
                cls = type(layer)
                for data in (layer.info, layer.info.to_dict()):
                    rebuilt, again = self.warned(lambda: cls.from_data(data))  # pylint: disable=cell-var-from-loop
                    self.assertEqual(bytes(rebuilt).hex(), raw.hex())
                    self.assertLessEqual(again, count)
                if count:
                    reported[family.label].add(name)
                    with self.assertRaisesRegex(ProtocolError, WARNED):
                        family.construct(made, raw)
        self.assertEqual(reported, FIXED)


if __name__ == '__main__':
    unittest.main()
