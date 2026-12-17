# -*- coding: utf-8 -*-
"""constants for PPP protocol

.. versionadded:: 1.12.0

"""

from pcapkit.const.ppp.bap_type import BAPType as Enum_BAPType
from pcapkit.const.ppp.cbcp_code import CBCPCode as Enum_CBCPCode
from pcapkit.const.ppp.code import Code as Enum_Code
from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol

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

#: The control protocols whose packets each engine
#: :data:`~pcapkit.utilities.config.MIMIC` names reads silently with a Length
#: below 4, as :ref:`mimic-mode-ppp` has them (:issue:`3761`): Wireshark's
#: ``dissect_cp``, ``dissect_bap``, ``dissect_pap`` and ``dissect_vsncp`` read
#: that Length unflagged, where ``dissect_chap`` labels it invalid and the rest
#: have no dissector, and Scapy 2.8.0 reads it unflagged in those it binds to
#: ``PPP``. Any other is as unset, and a BAP Response short of its Response
#: Code, or a VSNCP packet short of its OUI, is refused under every value.
_SILENT_SHORT_LENGTH = {
    'wireshark': frozenset({
        Enum_Protocol.Internet_Protocol_Control_Protocol,
        Enum_Protocol.OSI_Network_Layer_Control_Protocol,
        Enum_Protocol.Bridging_NCP,
        Enum_Protocol.IPv6_Control_Protocol,
        Enum_Protocol.PPP_Muxing_Control_Protocol,
        Enum_Protocol.Vendor_Specific_Network_Control_Protocol,
        Enum_Protocol.Compression_Control_Protocol,
        Enum_Protocol.MPLSCP,
        Enum_Protocol.Link_Control_Protocol,
        Enum_Protocol.Password_Authentication_Protocol,
        Enum_Protocol.CallBack_Control_Protocol,
        Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol,
        Enum_Protocol.BAP,
    }),
    'scapy': frozenset({
        Enum_Protocol.Internet_Protocol_Control_Protocol,
        Enum_Protocol.Encryption_Control_Protocol,
        Enum_Protocol.Link_Control_Protocol,
        Enum_Protocol.Password_Authentication_Protocol,
        Enum_Protocol.Challenge_Handshake_Authentication_Protocol,
    }),
}  # type: dict[str, frozenset[int]]
