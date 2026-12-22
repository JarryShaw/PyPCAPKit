# -*- coding: utf-8 -*-
"""constants for PPP protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.ppp.atcp_option import ATCPOption as Enum_ATCPOption
from pcapkit.const.ppp.bacp_option import BACPOption as Enum_BACPOption
from pcapkit.const.ppp.bap_option import BAPOption as Enum_BAPOption
from pcapkit.const.ppp.bap_type import BAPType as Enum_BAPType
from pcapkit.const.ppp.bcp_option import BCPOption as Enum_BCPOption
from pcapkit.const.ppp.bvcp_option import BVCPOption as Enum_BVCPOption
from pcapkit.const.ppp.cbcp_code import CBCPCode as Enum_CBCPCode
from pcapkit.const.ppp.cbcp_option import CBCPOption as Enum_CBCPOption
from pcapkit.const.ppp.ccp_option import CCPOption as Enum_CCPOption
from pcapkit.const.ppp.code import Code as Enum_Code
from pcapkit.const.ppp.ecp_option import ECPOption as Enum_ECPOption
from pcapkit.const.ppp.ipxcp_option import IPXCPOption as Enum_IPXCPOption
from pcapkit.const.ppp.nbfcp_option import NBFCPOption as Enum_NBFCPOption
from pcapkit.const.ppp.osinlcp_option import OSINLCPOption as Enum_OSINLCPOption
from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption as Enum_PPPMuxCPOption
from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol
from pcapkit.const.ppp.sdcp_option import SDCPOption as Enum_SDCPOption

if TYPE_CHECKING:
    from pcapkit.corekit.schema.option_length import EngineRule
    from pcapkit.utilities.conformance import Verdict

__all__ = ['PPP_CONFIGURE_CODES', 'PPP_BAP_RESPONSES', 'PPP_LQR_LENGTH', 'PPP_VSNCP_FIXED_LENGTH',
           'PPP_CBCP_CODES']

#: The Codes of the Configure packets, whose data is Configuration Options
#: (:rfc:`1661#section-5.1`).
PPP_CONFIGURE_CODES = (Enum_Code.Configure_Request, Enum_Code.Configure_Ack,
                       Enum_Code.Configure_Nak, Enum_Code.Configure_Reject)

#: The Types of the BAP Response datagrams, which open their data with a
#: Response Code (:rfc:`2125#section-5.5`).
PPP_BAP_RESPONSES = (Enum_BAPType.Call_Response, Enum_BAPType.Callback_Response,
                     Enum_BAPType.Link_Drop_Query_Response, Enum_BAPType.Call_Status_Response)

#: The octets of a Link-Quality-Report packet, twelve four-octet fields
#: (:rfc:`1989#section-2.6`).
PPP_LQR_LENGTH = 48

#: The octets of a VSNCP packet's Code, Identifier, Length and OUI
#: (:rfc:`3772#section-2.1`).
#:
#: .. versionadded:: 1.13.0
PPP_VSNCP_FIXED_LENGTH = 7

#: The Codes of the CBCP packets, each carrying Callback Configuration Options
#: ([MS-CBCP] section 2.2.4).
#:
#: .. versionadded:: 1.13.0
PPP_CBCP_CODES = (Enum_CBCPCode.Callback_Request, Enum_CBCPCode.Callback_Response,
                  Enum_CBCPCode.Callback_Acknowledgment)

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
#: control packet of a Length below 4, by its protocol, as :ref:`mimic-mode-ppp`
#: has them (:issue:`3761`): Wireshark's ``dissect_cp``, ``dissect_bap``,
#: ``dissect_pap`` and ``dissect_vsncp`` read that Length unflagged, where
#: ``dissect_chap`` labels it invalid and the rest have no dissector, and Scapy
#: 2.8.0 reads it unflagged in those it binds to ``PPP``. Any other is as unset,
#: and a BAP Response short of its Response Code, or a VSNCP packet short of its
#: OUI, is refused under every value.
_MIMIC_SHORT_LENGTH = {
    Enum_Protocol.Internet_Protocol_Control_Protocol: {'wireshark': 'accept', 'scapy': 'accept'},
    Enum_Protocol.OSI_Network_Layer_Control_Protocol: {'wireshark': 'accept'},
    Enum_Protocol.Bridging_NCP: {'wireshark': 'accept'},
    Enum_Protocol.IPv6_Control_Protocol: {'wireshark': 'accept'},
    Enum_Protocol.PPP_Muxing_Control_Protocol: {'wireshark': 'accept'},
    Enum_Protocol.Vendor_Specific_Network_Control_Protocol: {'wireshark': 'accept'},
    Enum_Protocol.Compression_Control_Protocol: {'wireshark': 'accept'},
    Enum_Protocol.MPLSCP: {'wireshark': 'accept'},
    Enum_Protocol.Link_Control_Protocol: {'wireshark': 'accept', 'scapy': 'accept'},
    Enum_Protocol.Password_Authentication_Protocol: {'wireshark': 'accept', 'scapy': 'accept'},
    Enum_Protocol.CallBack_Control_Protocol: {'wireshark': 'accept'},
    Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol: {'wireshark': 'accept'},
    Enum_Protocol.BAP: {'wireshark': 'accept'},
    Enum_Protocol.Encryption_Control_Protocol: {'scapy': 'accept'},
    Enum_Protocol.Challenge_Handshake_Authentication_Protocol: {'scapy': 'accept'},
}  # type: dict[int, dict[str, Verdict]]

#: Each site's verdicts on a frame breaking a rule, ``{site: {engine: verdict}}``.
#: The sites are a Multilink header's reserved bits not zero
#: (``'multilink_reserved'``), which Wireshark's ``dissect_mp`` reads as the
#: :rfc:`2686` Class and two reserved bits, and a CBCP Code other than 1 to 3
#: (``'cbcp_code'``), which its ``dissect_cbcp`` reads through ``dissect_cp``,
#: each unflagged (:file:`dissectors/packet-ppp.c`). DPKT and Scapy are as unset
#: (:ref:`mimic-mode-ppp`).
_MIMIC_RULES = {
    'multilink_reserved': {'wireshark': 'accept'},
    'cbcp_code': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]

#: The option Lengths each option's specification gives, by option registry
#: and type (:issue:`3885`): each ``(length, exact)``, the Length the option
#: takes, exactly or as a minimum, or a :class:`range` (:issue:`3929`) or a
#: :class:`tuple` of the Lengths it takes. ECP's OUI at least 6
#: (:rfc:`1968#section-4.1`), and DESE, 3DESE and DESE-bis 10
#: (:rfc:`1969#section-4`, :rfc:`2420#section-2`,
#: :rfc:`2419#section-4`); CCP's OUI at least 6 (:rfc:`1962#section-4.1`), Stac
#: LZS 5 (:rfc:`1974#section-4`), Microsoft PPC 6 (:rfc:`2118#section-2`),
#: Gandalf FZA at least 3 (:rfc:`1993#section-3`), BSD Compress 3
#: (:rfc:`1977#section-3`), LZS-DCP 6 (:rfc:`1967#section-4`), MVRCA 4
#: (:rfc:`1975`) and Deflate 4 (:rfc:`1979#section-3`, as verified erratum 527
#: corrects its 3); BACP's Favored-Peer 6 (:rfc:`2125#section-4.1`); and BAP's
#: Link-Type and Phone-Delta at least 4, No-Phone-Number-Needed 2, and
#: Link-Discriminator and Call-Status 4 (:rfc:`2125#section-6`). The
#: Vendor-Specific option of OSINLCP, ATCP, IPXCP, BCP, BVCP, NBFCP, SDCP and
#: PPPMuxCP at least 6 (:rfc:`2153#section-2.1`, :issue:`3904`); OSINLCP's
#: Align-NPDU 3 (:rfc:`1377#section-3.1`); ATCP's AppleTalk-Address and
#: Default-Router-Address 6, Routing-Protocol and AT-Compression-Protocol at
#: least 4, Server-information at least 8 and Zone-Information at least 3
#: (:rfc:`1378#section-3`); IPXCP's IPX-Network-Number 6, IPX-Node-Number 8,
#: IPX-Compression-Protocol and IPX-Routing-Protocol at least 4, IPX-Router-Name
#: at least 3 and IPX-Configuration-Complete 2 (:rfc:`1552#section-3`); BCP's
#: Bridge-Identification and Line-Identification 4, MAC-Support,
#: Tinygram-Compression and IEEE-802-Tagged-Frame 3, MAC-Address 8, and
#: Management-Inline and Bridge-Control-Packet-Indicator 2
#: (:rfc:`3518#section-5`); BVCP's options 2 (:rfc:`1763#section-3`); NBFCP's
#: Name-Projection 2 plus 17 per NetBIOS name, Peer-Information at least 8,
#: Multicast-Filtering 5 and IEEE-MAC-Address-Required 2
#: (:rfc:`2097#section-3`); SDCP's Packet-Format, Header-Type,
#: Length-Field-Present, Multi-Port and Allow-Odd-Frames 3, Transport-Mode and
#: FCS-Type 4, Maximum-Frame-Size 7 and Flow-Expiration-Time 5
#: (:rfc:`1963#section-4`); PPPMuxCP's Default-PID 4
#: (:rfc:`3153#section-2`); and CBCP's No Callback 2, User-Specified Number at
#: least 5, its Callback Delay and Address Type before an Address of at least
#: its terminating zero, and Pre-Specified Number 2 or 3, its Callback Delay
#: optional and no Callback Address ([MS-CBCP] sections 2.2.3, 2.2.4.1 and
#: 2.2.4.2, :issue:`3962`), which gives List of Numbers no Length.
_OPTION_LENGTH = {
    Enum_ECPOption: {
        Enum_ECPOption.OUI: (6, False),
        Enum_ECPOption.Deprecated: (10, True),
        Enum_ECPOption.ECPOption_3DESE: (10, True),
        Enum_ECPOption.DESE_bis: (10, True),
    },
    Enum_CCPOption: {
        Enum_CCPOption.OUI: (6, False),
        Enum_CCPOption.Stac_Electronics_LZS: (5, True),
        Enum_CCPOption.Microsoft_PPC: (6, True),
        Enum_CCPOption.Gandalf_FZA: (3, False),
        Enum_CCPOption.BSD_Compress: (3, True),
        Enum_CCPOption.LZS_DCP: (6, True),
        Enum_CCPOption.MVRCA: (4, True),
        Enum_CCPOption.Deflate: (4, True),
    },
    Enum_BACPOption: {Enum_BACPOption.Favored_Peer: (6, True)},
    Enum_BAPOption: {
        Enum_BAPOption.Link_Type: (4, False),
        Enum_BAPOption.Phone_Delta: (4, False),
        Enum_BAPOption.No_Phone_Number_Needed: (2, True),
        Enum_BAPOption.Link_Discriminator: (4, True),
        Enum_BAPOption.Call_Status: (4, True),
    },
    Enum_OSINLCPOption: {
        Enum_OSINLCPOption.Vendor_Specific: (6, False),
        Enum_OSINLCPOption.Align_NPDU: (3, True),
    },
    Enum_ATCPOption: {
        Enum_ATCPOption.Vendor_Specific: (6, False),
        Enum_ATCPOption.AppleTalk_Address: (6, True),
        Enum_ATCPOption.Routing_Protocol: (4, False),
        Enum_ATCPOption.AT_Compression_Protocol: (4, False),
        Enum_ATCPOption.Server_information: (8, False),
        Enum_ATCPOption.Zone_information: (3, False),
        Enum_ATCPOption.Default_Router_Address: (6, True),
    },
    Enum_IPXCPOption: {
        Enum_IPXCPOption.Vendor_Specific: (6, False),
        Enum_IPXCPOption.IPX_Network_Number: (6, True),
        Enum_IPXCPOption.IPX_Node_Number: (8, True),
        Enum_IPXCPOption.IPX_Compression_Protocol: (4, False),
        Enum_IPXCPOption.IPX_Routing_Protocol: (4, False),
        Enum_IPXCPOption.IPX_Router_Name: (3, False),
        Enum_IPXCPOption.IPX_Configuration_Complete: (2, True),
    },
    Enum_BCPOption: {
        Enum_BCPOption.Vendor_Specific: (6, False),
        Enum_BCPOption.Bridge_Identification: (4, True),
        Enum_BCPOption.Line_Identification: (4, True),
        Enum_BCPOption.MAC_Support: (3, True),
        Enum_BCPOption.Tinygram_Compression: (3, True),
        Enum_BCPOption.MAC_Address: (8, True),
        Enum_BCPOption.IEEE_802_Tagged_Frame: (3, True),
        Enum_BCPOption.Management_Inline: (2, True),
        Enum_BCPOption.Bridge_Control_Packet_Indicator: (2, True),
    },
    Enum_BVCPOption: {
        Enum_BVCPOption.Vendor_Specific: (6, False),
        Enum_BVCPOption.BV_NS_RTP_Link_Type: (2, True),
        Enum_BVCPOption.BV_FRP: (2, True),
        Enum_BVCPOption.BV_RTP: (2, True),
        Enum_BVCPOption.BV_Suppress_Broadcast: (2, True),
    },
    Enum_NBFCPOption: {
        Enum_NBFCPOption.Vendor_Specific: (6, False),
        Enum_NBFCPOption.Name_Projection: (range(2, 0x100, 17), True),
        Enum_NBFCPOption.Peer_Information: (8, False),
        Enum_NBFCPOption.Multicast_Filtering: (5, True),
        Enum_NBFCPOption.IEEE_MAC_Address_Required: (2, True),
    },
    Enum_SDCPOption: {
        Enum_SDCPOption.Vendor_Specific: (6, False),
        Enum_SDCPOption.Packet_Format: (3, True),
        Enum_SDCPOption.Header_Type: (3, True),
        Enum_SDCPOption.Length_Field_Present: (3, True),
        Enum_SDCPOption.Multi_Port: (3, True),
        Enum_SDCPOption.Transport_Mode: (4, True),
        Enum_SDCPOption.Maximum_Frame_Size: (7, True),
        Enum_SDCPOption.Allow_Odd_Frames: (3, True),
        Enum_SDCPOption.FCS_Type: (4, True),
        Enum_SDCPOption.Flow_Expiration_Time: (5, True),
    },
    Enum_PPPMuxCPOption: {
        Enum_PPPMuxCPOption.Vendor_Specific: (6, False),
        Enum_PPPMuxCPOption.Default_PID: (4, True),
    },
    Enum_CBCPOption: {
        Enum_CBCPOption.No_Callback: (2, True),
        Enum_CBCPOption.User_Specified_Number: (5, False),
        Enum_CBCPOption.Pre_Specified_Number: ((2, 3), True),
    },
}  # type: dict[type, dict[int, tuple[int | range | tuple[int, ...], bool]]]

#: The option Lengths each engine :data:`~pcapkit.utilities.config.MIMIC` names
#: checks, by the control protocol whose options it reads and the option type,
#: as :ref:`mimic-mode-ppp` has them (:issue:`3885`, :issue:`3874`): each
#: ``(length, exact, allowed)`` or ``(length, exact, allowed, refused)``, the
#: fields of a :class:`~pcapkit.corekit.schema.option_length.Length` -- the Length
#: the engine checks the option against, exactly or as a minimum, the flagged
#: Lengths the option's specification gives, :data:`None` for every one, and
#: those the engine's reading runs past -- or ``'accept'`` where the engine
#: checks none of a type the specification constrains.
#: Wireshark's ``dissect_osinlcp``, ``dissect_bcp_ncp``, ``dissect_pppmuxcp``,
#: ``dissect_ccp``, ``dissect_cbcp``, ``dissect_bacp`` and ``dissect_bap`` check
#: those the specifications give, but a Stac LZS option only below 5, as one of 6
#: is Ascend's, CBCP's No Callback not at all, its User-Specified Number only
#: below 4 and its Pre-Specified Number against 4 (:issue:`3962`), though
#: ``dissect_cbcp`` reads a Callback Address past both at 4, and past a List of
#: Numbers of 4, which are refused (:issue:`3966`), and some no
#: specification constrains, as ``dissect_vsncp`` checks 3GPP2's VSNCP
#: options whatever the OUI, typed by number here, which
#: :rfc:`3772#section-2` leaves to the vendor (:issue:`3928`); Scapy 2.8.0's
#: ``PPP_ECP`` checks none. Any other site is as unset.
_MIMIC_OPTION_LENGTH = {
    (Enum_Protocol.OSI_Network_Layer_Control_Protocol, Enum_OSINLCPOption.Vendor_Specific): {'wireshark': 'accept'},
    (Enum_Protocol.OSI_Network_Layer_Control_Protocol, Enum_OSINLCPOption.Align_NPDU): {'wireshark': (3, True, ())},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.Vendor_Specific): {'wireshark': 'accept'},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.Bridge_Identification): {'wireshark': (4, True, ())},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.Line_Identification): {'wireshark': (4, True, ())},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.MAC_Support): {'wireshark': (3, True, ())},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.Tinygram_Compression): {'wireshark': (3, True, ())},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.LAN_Identification): {'wireshark': (3, True, None)},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.MAC_Address): {'wireshark': (8, True, ())},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.IEEE_802_Tagged_Frame): {'wireshark': (3, True, ())},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.Management_Inline): {'wireshark': (3, True, (2,))},
    (Enum_Protocol.Bridging_NCP, Enum_BCPOption.Bridge_Control_Packet_Indicator): {'wireshark': (3, True, (2,))},
    (Enum_Protocol.PPP_Muxing_Control_Protocol, Enum_PPPMuxCPOption.Vendor_Specific): {'wireshark': 'accept'},
    (Enum_Protocol.PPP_Muxing_Control_Protocol, Enum_PPPMuxCPOption.Default_PID): {'wireshark': (4, True, ())},
    # 3GPP2's PDN Identifier 1, PDN Type 3, PDN Address 4, Error Code 6, Attach Type 7,
    # IPv4 Default Router Address 8, Address Allocation Cause 9, IPv6 HSGW LLA IID 11.
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 1): {'wireshark': (3, True, None)},
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 3): {'wireshark': (3, True, None)},
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 4): {'wireshark': (3, False, None)},
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 6): {'wireshark': (3, False, None)},
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 7): {'wireshark': (3, True, None)},
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 8): {'wireshark': (6, True, None)},
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 9): {'wireshark': (3, True, None)},
    (Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 11): {'wireshark': (10, True, None)},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.OUI): {'wireshark': (6, False, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Stac_Electronics_LZS): {'wireshark': (5, False, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Microsoft_PPC): {'wireshark': (6, True, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Gandalf_FZA): {'wireshark': (3, False, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.BSD_Compress): {'wireshark': (3, True, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.LZS_DCP): {'wireshark': (6, True, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.MVRCA): {'wireshark': (4, True, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Deflate): {'wireshark': (4, True, ())},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Unassigned_25): {'wireshark': (3, True, None)},
    (Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.V_44_LZJH_Compression_Protocol):
        {'wireshark': (4, False, None)},
    (Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.No_Callback): {'wireshark': 'accept'},
    (Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.User_Specified_Number):
        {'wireshark': (4, False, (), (4,))},
    (Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.Pre_Specified_Number):
        {'wireshark': (4, True, (2, 3), (4,))},
    (Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.List_of_Numbers):
        {'wireshark': (4, False, None, (4,))},
    (Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol, Enum_BACPOption.Favored_Peer):
        {'wireshark': (6, True, ())},
    (Enum_Protocol.BAP, Enum_BAPOption.Link_Type): {'wireshark': (5, True, range(4, 0x100))},
    (Enum_Protocol.BAP, Enum_BAPOption.Phone_Delta): {'wireshark': (4, False, ())},
    (Enum_Protocol.BAP, Enum_BAPOption.No_Phone_Number_Needed): {'wireshark': (2, True, ())},
    (Enum_Protocol.BAP, Enum_BAPOption.Link_Discriminator): {'wireshark': (4, True, ())},
    (Enum_Protocol.BAP, Enum_BAPOption.Call_Status): {'wireshark': (4, True, ())},
    (Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.OUI): {'scapy': 'accept'},
    (Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.Deprecated): {'scapy': 'accept'},
    (Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.ECPOption_3DESE): {'scapy': 'accept'},
    (Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.DESE_bis): {'scapy': 'accept'},
}  # type: dict[tuple[int, int], dict[str, EngineRule]]

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a CBCP
#: option of a Length above 4 an Address of which has no terminating zero within
#: it, by the control protocol and the option type, as :ref:`mimic-mode-ppp` has
#: them (:issue:`3972`): Wireshark's ``dissect_cbcp_callback_opt_common`` reads a
#: User-Specified Number's and a List of Numbers' Callback Delay, then each
#: Address Type and its Address with ``tvb_strsize``, which throws there. Any
#: other site is as unset, its data kept as octets.
_MIMIC_CBCP_ADDRESS = {
    (Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.User_Specified_Number): {'wireshark': 'refuse'},
    (Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.List_of_Numbers): {'wireshark': 'refuse'},
}  # type: dict[tuple[int, int], dict[str, Verdict]]

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a CBCP
#: User-Specified Number whose Callback Address [MS-CBCP] does not allow, as
#: :ref:`mimic-mode-ppp` has them (:issue:`3972`): an Address Type other than
#: 0x01, an Address with no terminating zero or octets after it (sections 2.2.2
#: and 2.2.3), one not ASCII (section 2.2.2, :issue:`3983`), or one not empty in
#: a Callback Request (section 2.2.4.1). Wireshark's
#: ``dissect_cbcp_callback_opt_common`` reads any Address Type, any Address as
#: ``ENC_ASCII``, and each further Address unflagged, whatever the Code, refusing
#: only an Address it reads past, as :data:`_MIMIC_CBCP_ADDRESS` has it.
_MIMIC_CBCP_CALLBACK_ADDRESS = {
    (Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.User_Specified_Number): {'wireshark': 'accept'},
}  # type: dict[tuple[int, int], dict[str, Verdict]]
