# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.bgp` crawlers render the committed modules (#2981).

Each crawler of an IANA registry is fed rows in the shape IANA's CSV export gives
them, split at its CRLF record separators as :meth:`Vendor.request
<pcapkit.vendor.default.Vendor.request>` splits it. The ORIGIN values and the AS_PATH
segment types have no IANA registry, so their crawlers read ``DATA`` literals
transcribed from RFC 4271, section 4.3, and RFC 5065, section 3. Nothing is fetched
or written.

"""
from __future__ import annotations

import importlib
import pathlib
import unittest

from tests.vendor._crawler import make_crawler, normalize, render

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: IANA's ``bgp-parameters-1.csv``, the BGP Message Types.
MESSAGE_TYPES = [
    'Value,Name,Reference',
    '0,Reserved,',
    '1,OPEN,[RFC 4271]',
    '2,UPDATE,[RFC 4271]',
    '3,NOTIFICATION,[RFC 4271]',
    '4,KEEPALIVE,[RFC 4271]',
    '5,ROUTE-REFRESH,[RFC 2918]',
    '6-255,Unassigned,',
]

#: IANA's ``bgp-parameters-2.csv``, the BGP Path Attributes.
PATH_ATTRIBUTES = [
    'Value,Code,Reference',
    '0,Reserved,',
    '1,ORIGIN,[RFC 4271]',
    '2,AS_PATH,[RFC 4271]',
    '3,NEXT_HOP,[RFC 4271]',
    '4,MULTI_EXIT_DISC,[RFC 4271]',
    '5,LOCAL_PREF,[RFC 4271]',
    '6,ATOMIC_AGGREGATE,[RFC 4271]',
    '7,AGGREGATOR,[RFC 4271]',
    '8,COMMUNITIES,[RFC 1997]',
    '9,ORIGINATOR_ID,[RFC 4456]',
    '10,CLUSTER_LIST,[RFC 4456]',
    '11,DPA (deprecated),"[Chen, E., Bates, T., ""Destination Preference Attribute for '
    'BGP"",\nWork in progress, March 1996.]; [RFC 6938]"',
    '12,ADVERTISER  (historic) (deprecated),[RFC 1863]; [RFC 4223]; [RFC 6938]',
    '13,RCID_PATH / CLUSTER_ID (Historic) (deprecated),[RFC 1863]; [RFC 4223]; [RFC 6938]',
    '14,MP_REACH_NLRI,[RFC 4760]',
    '15,MP_UNREACH_NLRI,[RFC 4760]',
    '16,EXTENDED COMMUNITIES,[Eric_Rosen]; [draft-ramachandra-bgp-ext-communities-00]; '
    '[RFC-ietf-idr-rfc4360-bis-09]',
    '17,AS4_PATH,[RFC 6793]',
    '18,AS4_AGGREGATOR,[RFC 6793]',
    '19,SAFI Specific Attribute (SSA) (deprecated),[Gargi_Nalawade]; '
    '[draft-kapoor-nalawade-idr-bgp-ssa-00]; [draft-nalawade-idr-mdt-safi-00]; '
    '[draft-wijnands-mt-discovery-00]',
    '20,Connector Attribute (deprecated),[RFC 6037]',
    '21,AS_PATHLIMIT (deprecated),[draft-ietf-idr-as-pathlimit-02]',
    '22,PMSI_TUNNEL,[RFC 6514]',
    '23,Tunnel Encapsulation,[RFC 9012]',
    '24,Traffic Engineering,[RFC 5543]',
    '25,IPv6 Address Specific Extended Community,[RFC 5701]',
    '26,AIGP,[RFC 7311]',
    '27,PE Distinguisher Labels,[RFC 6514]',
    '28,BGP Entropy Label Capability Attribute (deprecated),[RFC 6790]; [RFC 7447]',
    '29,BGP-LS Attribute,[RFC 9552]',
    '30,Deprecated,[RFC 8093]',
    '31,Deprecated,[RFC 8093]',
    '32,LARGE_COMMUNITY,[RFC 8092]',
    '33,BGPsec_Path,[RFC 8205]',
    '34,"BGP Community Container Attribute (TEMPORARY - registered 2017-07-28, extension '
    'registered 2024-08-22, expires 2025-07-28)",[draft-ietf-idr-wide-bgp-communities-11]',
    '35,Only to Customer (OTC),[RFC 9234]',
    '36,BGP Domain Path (D-PATH),[RFC 10039]',
    '37,SFP attribute,[RFC 9015]',
    '38,BFD Discriminator,[RFC 9026]',
    '39,Next Hop Dependent Characteristic (NHC),[RFC-ietf-idr-nhc-07]',
    '40,BGP Prefix-SID,[RFC 8669]',
    '41,BIER,[RFC 9793]',
    '42,"Edge Metadata Path Attribute (TEMPORARY - registered 2025-04-23, extension registered '
    '2026-04-03, expires 2027-04-23)",[draft-ietf-idr-5g-edge-service-metadata-27]',
    '43-127,Unassigned,',
    '128,ATTR_SET,[RFC 6368]',
    '129,Deprecated,[RFC 8093]',
    '130-240,Unassigned,',
    '241,Deprecated,[RFC 8093]',
    '242,Deprecated,[RFC 8093]',
    '243,Deprecated,[RFC 8093]',
    '244-254,Unassigned,',
    '255,Reserved for development,[RFC 2042]',
]

#: IANA's ``bgp-parameters-3.csv``, the BGP Error (Notification) Codes.
ERROR_CODES = [
    'Value,Name,Reference',
    '0,Reserved,',
    '1,Message Header Error,[RFC 4271]',
    '2,OPEN Message Error,[RFC 4271]',
    '3,UPDATE Message Error,[RFC 4271]',
    '4,Hold Timer Expired,[RFC 4271]',
    '5,Finite State Machine Error,[RFC 4271]',
    '6,Cease,[RFC 4271]',
    '7,ROUTE-REFRESH Message Error,[RFC 7313]',
    '8,Send Hold Timer Expired,[RFC 9687]',
    '9,Loss of LSDB Synchronization,[RFC 9815]',
    '10-255,Unassigned,',
]

#: IANA's ``bgp-parameters-5.csv``, the Message Header Error subcodes.
MESSAGE_HEADER_ERRORS = [
    'Value,Name,Reference',
    '0,Unspecific,[RFC Errata 4493]',
    '1,Connection Not Synchronized,[RFC 4271]',
    '2,Bad Message Length,[RFC 4271]',
    '3,Bad Message Type,[RFC 4271]',
    '4-255,Unassigned,',
]

#: IANA's ``bgp-parameters-6.csv``, the OPEN Message Error subcodes.
OPEN_MESSAGE_ERRORS = [
    'Value,Name,Reference',
    '0,Unspecific,[RFC Errata 4493]',
    '1,Unsupported Version Number,[RFC 4271]',
    '2,Bad Peer AS,[RFC 4271]',
    '3,Bad BGP Identifier,[RFC 4271]',
    '4,Unsupported Optional Parameter,[RFC 4271]',
    '5,[Deprecated],[RFC 4271]',
    '6,Unacceptable Hold Time,[RFC 4271]',
    '7,Unsupported Capability,[RFC 5492]',
    '8,Deprecated,[RFC 9234]',
    '9,Deprecated,[RFC 9234]',
    '10,Deprecated,[RFC 9234]',
    '11,Role Mismatch,[RFC 9234]',
    '12-255,Unassigned,',
]

#: IANA's ``bgp-parameters-7.csv``, the UPDATE Message Error subcodes.
UPDATE_MESSAGE_ERRORS = [
    'Value,Name,Reference',
    '0,Unspecific,[RFC Errata 4493]',
    '1,Malformed Attribute List,[RFC 4271]',
    '2,Unrecognized Well-known Attribute,[RFC 4271]',
    '3,Missing Well-known Attribute,[RFC 4271]',
    '4,Attribute Flags Error,[RFC 4271]',
    '5,Attribute Length Error,[RFC 4271]',
    '6,Invalid ORIGIN Attribute,[RFC 4271]',
    '7,[Deprecated],[RFC 4271]',
    '8,Invalid NEXT_HOP Attribute,[RFC 4271]',
    '9,Optional Attribute Error,[RFC 4271]',
    '10,Invalid Network Field,[RFC 4271]',
    '11,Malformed AS_PATH,[RFC 4271]',
    '12-255,Unassigned,',
]

#: IANA's ``bgp-finite-state-machine-error-subcodes.csv``, the BGP Finite State Machine Error Subcodes.
FSM_ERRORS = [
    'Value,Name,Reference',
    '0,Unspecified Error,[RFC 6608]',
    '1,Receive Unexpected Message in OpenSent State,[RFC 6608]',
    '2,Receive Unexpected Message in OpenConfirm State,[RFC 6608]',
    '3,Receive Unexpected Message in Established State,[RFC 6608]',
    '4-255,Unassigned,',
]

#: IANA's ``bgp-parameters-8.csv``, the BGP Cease NOTIFICATION message subcodes.
CEASE = [
    'Value,Name,Reference',
    '0,Reserved,',
    '1,Maximum Number of Prefixes Reached,[RFC 4486]',
    '2,Administrative Shutdown,[RFC 4486]; [RFC 9003]',
    '3,Peer De-configured,[RFC 4486]',
    '4,Administrative Reset,[RFC 4486]; [RFC 9003]',
    '5,Connection Rejected,[RFC 4486]',
    '6,Other Configuration Change,[RFC 4486]',
    '7,Connection Collision Resolution,[RFC 4486]',
    '8,Out of Resources,[RFC 4486]',
    '9,Hard Reset,[RFC 8538]',
    '10,BFD Down,[RFC 9384]',
    '11-255,Unassigned,',
]

#: IANA's ``route-refresh-error-subcodes.csv``, the BGP ROUTE-REFRESH Message Error subcodes.
ROUTE_REFRESH_ERRORS = [
    'Value,Name,Reference',
    '0,Reserved,[RFC 7313]',
    '1,Invalid Message Length,[RFC 7313]',
    '2-255,Unassigned,',
]

#: IANA's ``bgp-parameters-11.csv``, the BGP OPEN Optional Parameter Types.
OPTIONAL_PARAMETERS = [
    'Value,Name,Reference',
    '0,Reserved,[RFC 5492]',
    '1,Authentication (deprecated),[RFC 4271]; [RFC 5492]',
    '2,Capabilities,[RFC 5492]',
    '3-254,Unassigned,',
    '255,Extended Length,[RFC 9072]',
]

#: IANA's ``capability-codes-2.csv``, the Capability Codes.
CAPABILITIES = [
    'Value,Description,Reference,Change Controller',
    '0,Reserved,[RFC 5492],IETF',
    '1,Multiprotocol Extensions for BGP-4,[RFC 2858],IETF',
    '2,Route Refresh Capability for BGP-4,[RFC 2918],IETF',
    '3,Outbound Route Filtering Capability,[RFC 5291],IETF',
    '4,Multiple routes to a destination capability (deprecated),[RFC 8277],IETF',
    '5,Extended Next Hop Encoding,[RFC 8950],IETF',
    '6,BGP Extended Message,[RFC 8654],IETF',
    '7,BGPsec Capability,[RFC 8205],IETF',
    '8,Multiple Labels Capability,[RFC 8277],IETF',
    '9,BGP Role,[RFC 9234],IETF',
    '10-63,Unassigned,,',
    '64,Graceful Restart Capability,[RFC 4724],IETF',
    '65,Support for 4-octet AS number capability,[RFC 6793],IETF',
    '66,Deprecated (2003-03-06),,IETF',
    '67,Support for Dynamic Capability (capability specific),[draft-ietf-idr-dynamic-cap-13],IETF',
    '68,Multisession BGP Capability,[draft-ietf-idr-bgp-multisession-03],IETF',
    '69,ADD-PATH Capability,[RFC 7911],IETF',
    '70,Enhanced Route Refresh Capability,[RFC 7313],IETF',
    '71,Long-Lived Graceful Restart (LLGR) Capability,[RFC 9494],IETF',
    '72,Routing Policy Distribution,[draft-ietf-idr-rpd-04],IETF',
    '73,FQDN Capability,[draft-walton-bgp-hostname-capability-01],IETF',
    '74,BFD Strict-Mode Capability,[draft-ietf-idr-bgp-bfd-strict-mode-13],IETF',
    '75,Software Version Capability,[draft-abraitis-bgp-version-capability-11],IETF',
    '76,PATHS-LIMIT Capability,[draft-abraitis-idr-addpath-paths-limit-00],IETF',
    '77,Link-Local Next Hop Capability,[draft-white-linklocal-capability-04],IETF',
    '78,"Edge Metadata Capability (TEMPORARY - registered 2025-05-06, extension registered '
    '2026-04-03, expires 2027-05-06)",[draft-ietf-idr-5g-edge-service-metadata-29],IETF',
    '79-127,Unassigned,,',
    '128,Prestandard Route Refresh (deprecated),[RFC 8810],IETF',
    '129,"Prestandard Outbound Route Filtering (deprecated), prestandard Routing Policy '
    'Distribution (deprecated)",[RFC 8810],IETF',
    '130,Prestandard Outbound Route Filtering (deprecated),[RFC 8810],IETF',
    '131,Prestandard Multisession (deprecated),[RFC 8810],IETF',
    '132-183,Unassigned,,',
    '184,Prestandard FQDN (deprecated),[RFC 8810],IETF',
    '185,Prestandard OPERATIONAL message (deprecated),[RFC 8810],IETF',
    '186-238,Unassigned,,',
    '239-254,Reserved for Experimental Use,[RFC 8810],IETF',
    '255,Reserved,[RFC 8810],IETF',
]

#: IANA's ``route-refresh-subcodes.csv``, the BGP Route Refresh Subcodes.
ROUTE_REFRESH_SUBTYPES = [
    'Value,Code,Reference',
    '0,Route-Refresh,[RFC 2918]; [RFC 5291]',
    '1,BoRR,[RFC 7313]',
    '2,EoRR,[RFC 7313]',
    '3-254,Unassigned,',
    '255,Reserved,[RFC 7313]',
]

#: IANA's ``address-family-numbers-2.csv``, the Address Family Numbers.
AFI = [
    'Number,Description,Reference,Registration Date',
    '0,Reserved,,',
    '1,IP (IP version 4),,',
    '2,IP6 (IP version 6),,',
    '3,NSAP,,',
    '4,HDLC (8-bit multidrop),,',
    '5,BBN 1822,,',
    '6,"802 (includes all 802 media plus Ethernet ""canonical format"")",,',
    '7,E.163,,',
    '8,"E.164 (SMDS, Frame Relay, ATM)",,',
    '9,F.69 (Telex),,',
    '10,"X.121 (X.25, Frame Relay)",,',
    '11,IPX,,',
    '12,Appletalk,,',
    '13,Decnet IV,,',
    '14,Banyan Vines,,',
    '15,E.164 with NSAP format subaddress,[ATM Forum UNI 3.1. October 1995.]; [Andy_Malis],',
    '16,DNS (Domain Name System),,',
    '17,Distinguished Name,[Charles_Lynn],',
    '18,AS Number,[Charles_Lynn],',
    '19,XTP over IP version 4,[Mike_Saul],',
    '20,XTP over IP version 6,[Mike_Saul],',
    '21,XTP native mode XTP,[Mike_Saul],',
    '22,Fibre Channel World-Wide Port Name,[Mark_Bakke],',
    '23,Fibre Channel World-Wide Node Name,[Mark_Bakke],',
    '24,GWID,[Subra_Hegde],',
    '25,AFI for L2VPN information,[RFC 4761]; [RFC 6074],',
    '26,MPLS-TP Section Endpoint Identifier,[RFC 7212],',
    '27,MPLS-TP LSP Endpoint Identifier,[RFC 7212],',
    '28,MPLS-TP Pseudowire Endpoint Identifier,[RFC 7212],',
    '29,MT IP: Multi-Topology IP version 4,[RFC 7307],',
    '30,MT IPv6: Multi-Topology IP version 6,[RFC 7307],',
    '31,BGP SFC,[RFC 9015],',
    '32-16383,Unassigned,,',
    '16384,EIGRP Common Service Family,[Donnie_Savage],2008-05-13',
    '16385,EIGRP IPv4 Service Family,[Donnie_Savage],2008-05-13',
    '16386,EIGRP IPv6 Service Family,[Donnie_Savage],2008-05-13',
    '16387,LISP Canonical Address Format (LCAF),[David_Meyer],2009-11-12',
    '16388,BGP-LS,[RFC 9552],2013-03-20',
    '16389,48-bit MAC,[RFC 7042],2013-05-06',
    '16390,64-bit MAC,[RFC 7042],2013-05-06',
    '16391,OUI,[RFC 7961],2013-09-25',
    '16392,MAC/24,[RFC 7961],2013-09-25',
    '16393,MAC/40,[RFC 7961],2013-09-25',
    '16394,IPv6/64,[RFC 7961],2013-09-25',
    '16395,RBridge Port ID,[RFC 7961],2013-09-25',
    '16396,TRILL Nickname,[RFC 7455],2014-09-02',
    '16397,Universally Unique Identifier (UUID),[Nischal_Sheth],2019-11-04',
    '16398,Routing Policy AFI,[draft-ietf-idr-rpd-02],2020-05-12',
    '16399,MPLS Namespaces,[draft-kaliraj-bess-bgp-sig-private-mpls-labels-03],2021-10-19',
    '16400-65534,Unassigned,,',
    '65535,Reserved,,',
]

#: IANA's ``safi-namespace-2.csv``, the SAFI Values.
SAFI = [
    'Value,Description,Reference',
    '0,Reserved,[RFC 4760]',
    '1,"Network Layer Reachability Information used     \nfor unicast forwarding",[RFC 4760]',
    '2,"Network Layer Reachability Information used     \nfor multicast forwarding",[RFC 4760]',
    '3,Reserved,[RFC 4760]',
    '4,"Network Layer Reachability Information (NLRI)   \nwith MPLS Labels",[RFC 8277]',
    '5,MCAST-VPN,[RFC 6514]',
    '6,"Network Layer Reachability Information used     \nfor Dynamic Placement of Multi-Segment '
    'Pseudowires",[RFC 7267]',
    '7,Encapsulation SAFI (OBSOLETE),[RFC 9012]',
    '8,MCAST-VPLS,[RFC 7117]',
    '9,BGP SFC,[RFC 9015]',
    '10-63,Unassigned,',
    '64,Tunnel SAFI,[Gargi_Nalawade]; [draft-nalawade-kapoor-tunnel-safi-01]',
    '65,Virtual Private LAN Service (VPLS),[RFC 4761]; [RFC 6074]',
    '66,BGP MDT SAFI,[RFC 6037]',
    '67,BGP 4over6 SAFI,[RFC 5747]',
    '68,BGP 6over4 SAFI,[Yong_Cui]',
    '69,Layer-1 VPN auto-discovery information,[RFC 5195]',
    '70,BGP EVPNs,[RFC 7432]',
    '71,BGP-LS,[RFC 9552]',
    '72,BGP-LS-VPN,[RFC 9552]',
    '73,SR Policy SAFI,[RFC 9830]',
    '74,SD-WAN Capabilities,[draft-ietf-idr-sdwan-edge-discovery-03]',
    '75,Routing Policy SAFI,[draft-ietf-idr-rpd-02]',
    '76,Classful Transport (CT),[RFC 9832]',
    '77,Tunneled Traffic Flowspec,[draft-ietf-idr-flowspec-nvo3-10]',
    '78,MCAST-TREE,[draft-ietf-bess-bgp-multicast-03]',
    '79,BGP-DPS (Dynamic Path '
    'Selection),[https://eos.arista.com/eos-4-26-2f/dps-vpn-scaling-using-bgp]; '
    '[Venkit_Kasiviswanathan]',
    '80,BGP-LS-SPF,[RFC 9815]',
    '81,Unreachability Information SAFI,[Jeff_Tantsura]; '
    '[draft-tantsura-idr-unreachability-safi-01]',
    '82,Unassigned,',
    '83,BGP CAR,[RFC 9871]',
    '84,BGP VPN CAR,[RFC 9871]',
    '85,BGP-MUP SAFI,[draft-mpmz-bess-mup-safi-00]',
    '86-127,Unassigned,',
    '128,MPLS-labeled VPN address,[RFC 4364]; [RFC 8277]; [RFC 9252]',
    '129,"Multicast for BGP/MPLS IP Virtual Private       \nNetworks (VPNs)",[RFC 6513]; [RFC 6514]',
    '130-131,Reserved,[RFC 4760]',
    '132,Route Target constrains,[RFC 4684]',
    '133,Dissemination of Flow Specification rules,[RFC 8955]',
    '134,L3VPN Dissemination of Flow Specification rules,[RFC 8955]',
    '135-139,Reserved,[RFC 4760]',
    '140,VPN auto-discovery,[draft-ietf-l3vpn-bgpvpn-auto-08]',
    '141-240,Reserved,[RFC 4760]',
    '241-254,Reserved for Private Use,[RFC 4760]',
    '255,Reserved,[RFC 4760]',
]

#: Each crawler of an IANA registry, by its module, with its class name and the rows it is fed.
CRAWLERS = (
    ('message_type', 'MessageType', MESSAGE_TYPES),
    ('path_attribute', 'PathAttribute', PATH_ATTRIBUTES),
    ('error_code', 'ErrorCode', ERROR_CODES),
    ('message_header_error', 'MessageHeaderError', MESSAGE_HEADER_ERRORS),
    ('open_message_error', 'OpenMessageError', OPEN_MESSAGE_ERRORS),
    ('update_message_error', 'UpdateMessageError', UPDATE_MESSAGE_ERRORS),
    ('fsm_error', 'FSMError', FSM_ERRORS),
    ('cease', 'Cease', CEASE),
    ('route_refresh_error', 'RouteRefreshError', ROUTE_REFRESH_ERRORS),
    ('optional_parameter', 'OptionalParameter', OPTIONAL_PARAMETERS),
    ('capability', 'Capability', CAPABILITIES),
    ('route_refresh_subtype', 'RouteRefreshSubtype', ROUTE_REFRESH_SUBTYPES),
    ('afi', 'AFI', AFI),
    ('safi', 'SAFI', SAFI),
)


def _committed(module: 'str') -> 'str':
    """The committed :mod:`pcapkit.const.bgp` module ``module``."""
    return (ROOT / 'pcapkit' / 'const' / 'bgp' / f'{module}.py').read_text(encoding='utf-8')


def _rendered(crawler: 'type', rows: 'list[str]') -> 'str':
    """The module ``crawler`` writes from ``rows``, as fetched and split, with no fetch and no write."""
    vendor, data = make_crawler(crawler, '\r\n'.join(rows))
    return normalize(vendor.context(data))


class BGPCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        for module, name, rows in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.bgp.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(_rendered(crawler, rows), _committed(module))
        for module, name in (('origin', 'Origin'), ('as_path_segment', 'ASPathSegment')):
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.bgp.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(render(crawler), _committed(module))

    def test_data_is_the_rfcs(self) -> None:
        """RFC 4271, section 4.3, and RFC 5065, section 3; another value is malformed (RFC 7606)."""
        from pcapkit.const.bgp.as_path_segment import ASPathSegment
        from pcapkit.const.bgp.origin import Origin
        from pcapkit.vendor.bgp.as_path_segment import DATA as SEGMENTS
        from pcapkit.vendor.bgp.origin import DATA as ORIGINS

        self.assertEqual({code: name for code, (name, _) in ORIGINS.items()},
                         {0: 'IGP', 1: 'EGP', 2: 'INCOMPLETE'})
        self.assertEqual({code: name for code, (name, _) in SEGMENTS.items()},
                         {1: 'AS_SET', 2: 'AS_SEQUENCE', 3: 'AS_CONFED_SEQUENCE', 4: 'AS_CONFED_SET'})
        for enum, value in ((Origin, 3), (ASPathSegment, 0), (ASPathSegment, 5)):
            with self.subTest(enum=enum.__name__, value=value):
                self.assertEqual(enum.get(value).name, 'Unassigned')
                self.assertEqual(enum.get(value), value)
        for enum in (Origin, ASPathSegment):
            with self.subTest(enum=enum.__name__), self.assertRaises(ValueError):
                enum(256)

    def test_codes_the_dissector_names(self) -> None:
        """The reserved, unassigned and deprecated names the dissector's rules key on."""
        from pcapkit.const.bgp.capability import Capability
        from pcapkit.const.bgp.cease import Cease
        from pcapkit.const.bgp.error_code import ErrorCode
        from pcapkit.const.bgp.message_type import MessageType
        from pcapkit.const.bgp.path_attribute import PathAttribute
        from pcapkit.const.bgp.route_refresh_subtype import RouteRefreshSubtype
        from pcapkit.const.bgp.update_message_error import UpdateMessageError

        for enum, value, name in ((MessageType, 0, 'Reserved_0'), (MessageType, 6, 'Unassigned'),
                                  (ErrorCode, 0, 'Reserved_0'), (ErrorCode, 10, 'Unassigned'),
                                  (UpdateMessageError, 7, 'Deprecated'), (Cease, 99, 'Unassigned'),
                                  (RouteRefreshSubtype, 0, 'Route_Refresh'), (RouteRefreshSubtype, 3, 'Unassigned'),
                                  (RouteRefreshSubtype, 255, 'Reserved_255'), (Capability, 0, 'Reserved_0'),
                                  (Capability, 66, 'Deprecated'), (PathAttribute, 0, 'Reserved_0'),
                                  (PathAttribute, 30, 'Deprecated_30')):
            with self.subTest(enum=enum.__name__, value=value):
                self.assertEqual(enum.get(value).name, name)
                self.assertEqual(enum.get(value), value)
        for enum, value in ((MessageType, 256), (Capability, 256), (PathAttribute, 256)):
            with self.subTest(enum=enum.__name__, value=value), self.assertRaises(ValueError):
                enum(value)

    def test_links(self) -> None:
        base = 'https://www.iana.org/assignments'
        links = {
            'message_type': 'bgp-parameters/bgp-parameters-1.csv',
            'path_attribute': 'bgp-parameters/bgp-parameters-2.csv',
            'error_code': 'bgp-parameters/bgp-parameters-3.csv',
            'message_header_error': 'bgp-parameters/bgp-parameters-5.csv',
            'open_message_error': 'bgp-parameters/bgp-parameters-6.csv',
            'update_message_error': 'bgp-parameters/bgp-parameters-7.csv',
            'fsm_error': 'bgp-parameters/bgp-finite-state-machine-error-subcodes.csv',
            'cease': 'bgp-parameters/bgp-parameters-8.csv',
            'route_refresh_error': 'bgp-parameters/route-refresh-error-subcodes.csv',
            'optional_parameter': 'bgp-parameters/bgp-parameters-11.csv',
            'capability': 'capability-codes/capability-codes-2.csv',
            'route_refresh_subtype': 'bgp-parameters/route-refresh-subcodes.csv',
            'afi': 'address-family-numbers/address-family-numbers-2.csv',
            'safi': 'safi-namespace/safi-namespace-2.csv',
        }
        for module, name, _ in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.bgp.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(crawler.LINK, f'{base}/{links[module]}')

    def test_exports(self) -> None:
        import pcapkit.const.bgp as const
        import pcapkit.vendor.bgp as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
