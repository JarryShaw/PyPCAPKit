# -*- coding: utf-8 -*-
"""The ``ppp-control`` family: the control packets PPP reads (#2817, #2978, #3546).

Each case is one protocol number of ``PPP.__control__``, built as a PPP frame
carrying one control packet of that protocol, then rebuilt from the control
packet its parse read. No capture is written.

A family module of :file:`examples/generators/options.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
# Deferring these is the design, as in options.py -- see its module docstring.
# pylint: disable=import-outside-toplevel

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/options.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any


def _ppp_control_registry() -> 'Any':
    from pcapkit.protocols.link.ppp.protocol import PPP
    return PPP.__control__


def _ppp_control_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol

    # A Configure-Request with Maximum-Receive-Unit 1500 (RFC 1661 Section 6.1),
    # an IP-Address of 10.0.0.1 (RFC 1332 Section 3.3), an Interface-Identifier
    # (RFC 5072 Section 4.1), an Authenticate-Request (RFC 1334 Section 2.2.1),
    # a Success, the Code VSAP's RFC recommends (RFC 3772 Section 4.2), and a
    # Challenge (RFC 1994 Section 4.1). OSINLCP's offer Align-NPDU
    # (RFC 1377 Section 3.1), ATCP's an AppleTalk-Address (RFC 1378 Section
    # 3.1), IPXCP's an IPX-Network-Number (RFC 1552 Section 3.1), BCP's a
    # MAC-Support (RFC 3518 Section 5.3), BVCP's a BV-NS-RTP-Link-Type (RFC
    # 1763 Section 3.1), NBFCP's an IEEE-MAC-Address-Required (RFC 2097
    # Section 3.4), SDCP's a Packet-Format (RFC 1963 Section 4.1), ECP's
    # DESE-bis (RFC 2419), PPPMuxCP's a Default PID of IPv4 (RFC 3153 Section
    # 2), VSNCP's an option under the 3GPP2 OUI, CF0002 (RFC 3772 Section
    # 2.1), CCP's Deflate (RFC 1979) and BACP's a Favored-Peer (RFC 2125
    # Section 4.1), and those of XNSCP, DNCP, SNACP, TNCP and MPLSCP no
    # option, as they define none (RFC 1764 Section 2, RFC 1762 Section 3, RFC
    # 2043 Section 2, RFC 6361 Section 2.1, RFC 3032 Section 4.4); CBCP's is a
    # Callback Request offering a callback to a user-specified number (MS-CBCP
    # section 2.2.4.1), BAP's a Call-Request with a Link-Type (RFC 2125 Section
    # 6.1), and the Link-Quality-Report (RFC 1989 Section 2.6) has no Length to
    # fill in.
    dese = [{'type': 3, 'data': bytes.fromhex('0102030405060708')}]
    deflate = [{'type': 26, 'data': bytes.fromhex('7800')}]
    return {
        Enum_Protocol.Link_Control_Protocol: {'code': 1, 'identifier': 1, 'data': bytes.fromhex('010405dc')},
        Enum_Protocol.Internet_Protocol_Control_Protocol: {'code': 1, 'identifier': 2,
                                                           'data': bytes.fromhex('03060a000001')},
        Enum_Protocol.IPv6_Control_Protocol: {'code': 1, 'identifier': 3,
                                              'data': bytes.fromhex('010a0011223344556677')},
        Enum_Protocol.Password_Authentication_Protocol: {'code': 1, 'identifier': 4,
                                                         'data': bytes.fromhex('01750170')},
        Enum_Protocol.Vendor_Specific_Authentication_Protocol: {'code': 3, 'identifier': 27, 'data': b''},
        Enum_Protocol.Challenge_Handshake_Authentication_Protocol: {'code': 1, 'identifier': 5,
                                                                    'data': bytes.fromhex('0401020304')},
        Enum_Protocol.OSI_Network_Layer_Control_Protocol: {
            'code': 1, 'identifier': 13, 'options': [{'type': 1, 'data': bytes.fromhex('01')}]},
        Enum_Protocol.Xerox_NS_IDP_Control_Protocol: {'code': 1, 'identifier': 14, 'options': []},
        Enum_Protocol.DECnet_Phase_IV_Control_Protocol: {'code': 1, 'identifier': 15, 'options': []},
        Enum_Protocol.Appletalk_Control_Protocol: {
            'code': 1, 'identifier': 16, 'options': [{'type': 1, 'data': bytes.fromhex('00000102')}]},
        Enum_Protocol.Novell_IPX_Control_Protocol: {
            'code': 1, 'identifier': 17, 'options': [{'type': 1, 'data': bytes.fromhex('00000001')}]},
        Enum_Protocol.Bridging_NCP: {'code': 1, 'identifier': 18, 'options': [{'type': 3, 'data': b'\x01'}]},
        Enum_Protocol.Banyan_Vines_Control_Protocol: {'code': 1, 'identifier': 19,
                                                      'options': [{'type': 1, 'data': b''}]},
        Enum_Protocol.NETBIOS_Framing_Control_Protocol: {'code': 1, 'identifier': 20,
                                                         'options': [{'type': 4, 'data': b''}]},
        Enum_Protocol.Serial_Data_Control_Protocol: {'code': 1, 'identifier': 21,
                                                     'options': [{'type': 1, 'data': b'\x01'}]},
        Enum_Protocol.SNA_over_802_2_Control_Protocol: {'code': 1, 'identifier': 22, 'options': []},
        Enum_Protocol.SNA_Control_Protocol: {'code': 1, 'identifier': 23, 'options': []},
        Enum_Protocol.Encryption_Control_Protocol: {'code': 1, 'identifier': 6, 'options': dese},
        Enum_Protocol.Individual_Link_Encryption_Control_Protocol: {'code': 1, 'identifier': 7,
                                                                    'options': dese},
        Enum_Protocol.PPP_Muxing_Control_Protocol: {
            'code': 1, 'identifier': 24, 'options': [{'type': 1, 'data': bytes.fromhex('0021')}]},
        Enum_Protocol.Vendor_Specific_Network_Control_Protocol: {
            'code': 1, 'identifier': 25, 'oui': 0xCF0002, 'options': [{'type': 1, 'data': b'\x01'}]},
        Enum_Protocol.TRILL_Network_Control_Protocol: {'code': 1, 'identifier': 26, 'options': []},
        Enum_Protocol.single_link_compression_in_multilink_control: {'code': 1, 'identifier': 8,
                                                                     'options': deflate},
        Enum_Protocol.Compression_Control_Protocol: {'code': 1, 'identifier': 9, 'options': deflate},
        Enum_Protocol.MPLSCP: {'code': 1, 'identifier': 10, 'options': []},
        Enum_Protocol.Link_Quality_Report: {'magic_number': 0x01020304, 'last_out_lqrs': 1,
                                            'peer_in_packets': 20, 'peer_out_octets': 3000},
        Enum_Protocol.CallBack_Control_Protocol: {
            'code': 1, 'identifier': 28, 'options': [{'type': 2, 'data': bytes.fromhex('000100')}]},
        Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol: {
            'code': 1, 'identifier': 11, 'options': [{'type': 1, 'data': bytes.fromhex('00000001')}]},
        Enum_Protocol.BAP: {'type': 1, 'identifier': 12,
                            'options': [{'type': 1, 'data': bytes.fromhex('004001')}]},
    }


def _ppp_control_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.protocols.link.ppp.protocol import PPP
    return PPP.from_fields(protocol=code, control_packet=dict(kwargs))


def _ppp_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.link.ppp.protocol import PPP
    return PPP(octets, len(octets))


def _ppp_control_extract(parsed: 'Any') -> 'Any':
    return parsed.info.protocol, parsed.info.control_packet


def _ppp_control_rebuild(collection: 'Any') -> 'Any':
    from pcapkit.protocols.link.ppp.protocol import PPP

    protocol, packet = collection
    return PPP.from_fields(protocol=protocol, control_packet=packet)


#: The families this module adds.
FAMILIES = (
    # No capture -- see the module docstring.
    generator.Family('ppp-control', _ppp_control_registry, _ppp_control_overrides,
                     _ppp_control_build, _ppp_parse, _ppp_control_extract,
                     _ppp_control_rebuild, capture=None, envelope=None),
)
