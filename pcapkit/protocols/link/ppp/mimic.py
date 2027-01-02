# -*- coding: utf-8 -*-
"""Mimic Mode Tables for PPP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for PPP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.ppp.bacp_option import BACPOption as Enum_BACPOption
from pcapkit.const.ppp.bap_option import BAPOption as Enum_BAPOption
from pcapkit.const.ppp.bcp_option import BCPOption as Enum_BCPOption
from pcapkit.const.ppp.cbcp_option import CBCPOption as Enum_CBCPOption
from pcapkit.const.ppp.ccp_option import CCPOption as Enum_CCPOption
from pcapkit.const.ppp.ecp_option import ECPOption as Enum_ECPOption
from pcapkit.const.ppp.osinlcp_option import OSINLCPOption as Enum_OSINLCPOption
from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption as Enum_PPPMuxCPOption
from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES', 'MIMIC_SHORT_LENGTH', 'MIMIC_OPTION_LENGTH', 'MIMIC_CBCP_ADDRESS',
           'MIMIC_CBCP_CALLBACK_ADDRESS']


#: Each site's verdicts on a frame breaking a rule.
#: The sites are a Multilink header's reserved bits not zero
#: (``'multilink_reserved'``), which Wireshark's ``dissect_mp`` reads as the
#: :rfc:`2686` Class and two reserved bits, and a CBCP Code other than 1 to 3
#: (``'cbcp_code'``), which its ``dissect_cbcp`` reads through ``dissect_cp``,
#: each unflagged (:file:`dissectors/packet-ppp.c`). DPKT and Scapy are as unset
#: (:ref:`mimic-mode-ppp`).
MIMIC_RULES = RuleSet(
    Rule('multilink_reserved', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('cbcp_code', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)


#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
#: control packet of a Length below 4, by its protocol, as :ref:`mimic-mode-ppp`
#: has them (:issue:`3761`): Wireshark's ``dissect_cp``, ``dissect_bap``,
#: ``dissect_pap`` and ``dissect_vsncp`` read that Length unflagged, where
#: ``dissect_chap`` labels it invalid and the rest have no dissector, and Scapy
#: 2.8.0 reads it unflagged in those it binds to ``PPP``. Any other is as unset,
#: and a BAP Response short of its Response Code, or a VSNCP packet short of its
#: OUI, is refused under every value.
MIMIC_SHORT_LENGTH = RuleSet(
    Rule(Enum_Protocol.Internet_Protocol_Control_Protocol, (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule(Enum_Protocol.OSI_Network_Layer_Control_Protocol, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.Bridging_NCP, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.IPv6_Control_Protocol, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.PPP_Muxing_Control_Protocol, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.Vendor_Specific_Network_Control_Protocol, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.Compression_Control_Protocol, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.MPLSCP, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.Link_Control_Protocol, (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule(Enum_Protocol.Password_Authentication_Protocol, (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule(Enum_Protocol.CallBack_Control_Protocol, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.BAP, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Protocol.Encryption_Control_Protocol, MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule(Enum_Protocol.Challenge_Handshake_Authentication_Protocol, MimicEngine.SCAPY, Verdict.ACCEPT),
)


#: The option Lengths each engine :data:`~pcapkit.utilities.config.MIMIC` names
#: checks, by the control protocol whose options it reads and the option type,
#: as :ref:`mimic-mode-ppp` has them (:issue:`3885`, :issue:`3874`): each
#: ``(length, exact, allowed)`` or ``(length, exact, allowed, refused)``, the
#: fields of a :class:`~pcapkit.utilities.conformance.Length` -- the Length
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
MIMIC_OPTION_LENGTH = RuleSet(
    Rule((Enum_Protocol.OSI_Network_Layer_Control_Protocol, Enum_OSINLCPOption.Vendor_Specific), MimicEngine.WIRESHARK,
         Verdict.ACCEPT),
    Rule((Enum_Protocol.OSI_Network_Layer_Control_Protocol, Enum_OSINLCPOption.Align_NPDU), MimicEngine.WIRESHARK,
         (3, True, ())),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.Vendor_Specific), MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.Bridge_Identification), MimicEngine.WIRESHARK, (4, True, ())),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.Line_Identification), MimicEngine.WIRESHARK, (4, True, ())),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.MAC_Support), MimicEngine.WIRESHARK, (3, True, ())),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.Tinygram_Compression), MimicEngine.WIRESHARK, (3, True, ())),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.LAN_Identification), MimicEngine.WIRESHARK, (3, True, None)),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.MAC_Address), MimicEngine.WIRESHARK, (8, True, ())),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.IEEE_802_Tagged_Frame), MimicEngine.WIRESHARK, (3, True, ())),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.Management_Inline), MimicEngine.WIRESHARK, (3, True, (2,))),
    Rule((Enum_Protocol.Bridging_NCP, Enum_BCPOption.Bridge_Control_Packet_Indicator), MimicEngine.WIRESHARK,
         (3, True, (2,))),
    Rule((Enum_Protocol.PPP_Muxing_Control_Protocol, Enum_PPPMuxCPOption.Vendor_Specific), MimicEngine.WIRESHARK,
         Verdict.ACCEPT),
    Rule((Enum_Protocol.PPP_Muxing_Control_Protocol, Enum_PPPMuxCPOption.Default_PID), MimicEngine.WIRESHARK,
         (4, True, ())),
    # 3GPP2's PDN Identifier 1, PDN Type 3, PDN Address 4, Error Code 6, Attach Type 7,
    # IPv4 Default Router Address 8, Address Allocation Cause 9, IPv6 HSGW LLA IID 11.
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 1), MimicEngine.WIRESHARK, (3, True, None)),
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 3), MimicEngine.WIRESHARK, (3, True, None)),
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 4), MimicEngine.WIRESHARK, (3, False, None)),
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 6), MimicEngine.WIRESHARK, (3, False, None)),
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 7), MimicEngine.WIRESHARK, (3, True, None)),
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 8), MimicEngine.WIRESHARK, (6, True, None)),
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 9), MimicEngine.WIRESHARK, (3, True, None)),
    Rule((Enum_Protocol.Vendor_Specific_Network_Control_Protocol, 11), MimicEngine.WIRESHARK, (10, True, None)),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.OUI), MimicEngine.WIRESHARK, (6, False, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Stac_Electronics_LZS), MimicEngine.WIRESHARK,
         (5, False, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Microsoft_PPC), MimicEngine.WIRESHARK,
         (6, True, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Gandalf_FZA), MimicEngine.WIRESHARK,
         (3, False, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.BSD_Compress), MimicEngine.WIRESHARK,
         (3, True, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.LZS_DCP), MimicEngine.WIRESHARK, (6, True, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.MVRCA), MimicEngine.WIRESHARK, (4, True, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Deflate), MimicEngine.WIRESHARK, (4, True, ())),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.Unassigned_25), MimicEngine.WIRESHARK,
         (3, True, None)),
    Rule((Enum_Protocol.Compression_Control_Protocol, Enum_CCPOption.V_44_LZJH_Compression_Protocol),
         MimicEngine.WIRESHARK,
         (4, False, None)),
    Rule((Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.No_Callback), MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule((Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.User_Specified_Number), MimicEngine.WIRESHARK,
         (4, False, (), (4,))),
    Rule((Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.Pre_Specified_Number), MimicEngine.WIRESHARK,
         (4, True, (2, 3), (4,))),
    Rule((Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.List_of_Numbers), MimicEngine.WIRESHARK,
         (4, False, None, (4,))),
    Rule((Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol, Enum_BACPOption.Favored_Peer),
         MimicEngine.WIRESHARK,
         (6, True, ())),
    Rule((Enum_Protocol.BAP, Enum_BAPOption.Link_Type), MimicEngine.WIRESHARK, (5, True, range(4, 0x100))),
    Rule((Enum_Protocol.BAP, Enum_BAPOption.Phone_Delta), MimicEngine.WIRESHARK, (4, False, ())),
    Rule((Enum_Protocol.BAP, Enum_BAPOption.No_Phone_Number_Needed), MimicEngine.WIRESHARK, (2, True, ())),
    Rule((Enum_Protocol.BAP, Enum_BAPOption.Link_Discriminator), MimicEngine.WIRESHARK, (4, True, ())),
    Rule((Enum_Protocol.BAP, Enum_BAPOption.Call_Status), MimicEngine.WIRESHARK, (4, True, ())),
    Rule((Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.OUI), MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule((Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.Deprecated), MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule((Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.ECPOption_3DESE), MimicEngine.SCAPY,
         Verdict.ACCEPT),
    Rule((Enum_Protocol.Encryption_Control_Protocol, Enum_ECPOption.DESE_bis), MimicEngine.SCAPY, Verdict.ACCEPT),
)


#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a CBCP
#: option of a Length above 4 an Address of which has no terminating zero within
#: it, by the control protocol and the option type, as :ref:`mimic-mode-ppp` has
#: them (:issue:`3972`): Wireshark's ``dissect_cbcp_callback_opt_common`` reads a
#: User-Specified Number's and a List of Numbers' Callback Delay, then each
#: Address Type and its Address with ``tvb_strsize``, which throws there. Any
#: other site is as unset, its data kept as octets.
MIMIC_CBCP_ADDRESS = RuleSet(
    Rule((Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.User_Specified_Number), MimicEngine.WIRESHARK,
         Verdict.REFUSE),
    Rule((Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.List_of_Numbers), MimicEngine.WIRESHARK,
         Verdict.REFUSE),
)


#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a CBCP
#: User-Specified Number whose Callback Address [MS-CBCP] does not allow, as
#: :ref:`mimic-mode-ppp` has them (:issue:`3972`): an Address Type other than
#: 0x01, an Address with no terminating zero or octets after it (sections 2.2.2
#: and 2.2.3), one not ASCII (section 2.2.2, :issue:`3983`), or one not empty in
#: a Callback Request (section 2.2.4.1). Wireshark's
#: ``dissect_cbcp_callback_opt_common`` reads any Address Type, any Address as
#: ``ENC_ASCII``, and each further Address unflagged, whatever the Code, refusing
#: only an Address it reads past, as :data:`MIMIC_CBCP_ADDRESS` has it.
MIMIC_CBCP_CALLBACK_ADDRESS = RuleSet(
    Rule((Enum_Protocol.CallBack_Control_Protocol, Enum_CBCPOption.User_Specified_Number), MimicEngine.WIRESHARK,
         Verdict.ACCEPT),
)
