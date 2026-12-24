# -*- coding: utf-8 -*-
"""constants for datagram congestion control protocol

.. versionadded:: 1.7.0

"""

from pcapkit.const.dccp.option import Option as Enum_Option
from pcapkit.const.dccp.packet_type import PacketType as Enum_PacketType
from pcapkit.utilities.conformance import Rule, Rules

__all__ = [
    'DCCP_MIN_HEADER_LEN', 'DCCP_MAX_HEADER_LEN', 'DCCP_SINGLE_OCTET_OPTION_MAX',
    'OPTION_LENGTHS',
    'ACK_TYPES', 'SERVICE_TYPES', 'RESET_TYPE',
]

#: Length of the generic header with 24-bit sequence numbers (``X`` clear), the
#: shortest a DCCP header can be, :rfc:`4340#section-5.1`. The one home of this
#: value (:issue:`1739`); it is fixed by the RFC, so it is never configurable.
DCCP_MIN_HEADER_LEN = 12

#: Longest a DCCP header can be -- a Data Offset of 255 words, :rfc:`4340#section-5`.
DCCP_MAX_HEADER_LEN = 1020

#: Option types up to this one are single octets, without a length,
#: :rfc:`4340#section-5.8`.
DCCP_SINGLE_OCTET_OPTION_MAX = 31

#: The Lengths an RFC fixes, by option type. :rfc:`4340#section-5.8` fixes NDP Count, Timestamp,
#: Timestamp Echo, Elapsed Time and Data Checksum, and :rfc:`4342#section-8` CCID 3's Loss Event
#: Rate and Receive Rate, keyed by value as :class:`~pcapkit.const.dccp.option.Option` names
#: neither. Those two are checked whatever CCID was negotiated, which a packet cannot tell, as
#: Wireshark's ``dissect_options`` does; :rfc:`4340#section-10.3` lets another CCID give them
#: another meaning, yet a construction of either at a Length other than 6 is refused under any CCID.
#:
#: .. versionadded:: 1.10.0
OPTION_LENGTHS = {
    Enum_Option.NDP_Count: (3, 4, 5, 6, 7, 8),      # RFC 4340, section 7.7
    Enum_Option.Timestamp: (6,),                    # RFC 4340, section 13.1
    Enum_Option.Timestamp_Echo: (6, 8, 10),         # RFC 4340, section 13.3
    Enum_Option.Elapsed_Time: (4, 6),               # RFC 4340, section 13.2
    Enum_Option.Data_Checksum: (6,),                # RFC 4340, section 9.3
    192: (6,),                                      # Loss Event Rate, RFC 4342, section 8.5
    194: (6,),                                      # Receive Rate, RFC 4342, section 8.3
}

#: The engines' rules for :data:`OPTION_LENGTHS`, by option type, as
#: :func:`~pcapkit.corekit.schema.option_length.check_length` reads them. Wireshark's
#: ``dissect_options`` flags another Length and reads on, but on a protocol tree an NDP
#: Count of no octet throws ``ReportedBoundsError`` from ``get_uint64_value``.
_MIMIC_OPTION_LENGTHS = Rules(
    Rule(Enum_Option.NDP_Count, 'wireshark', (OPTION_LENGTHS[Enum_Option.NDP_Count], True, (), (2,))),
)

#: Packet types carrying an Acknowledgement Number Subheader -- every one
#: :rfc:`4340#section-5` defines but DCCP-Request and DCCP-Data. DCCP-Listen
#: (:rfc:`5596#section-2.2.1`) carries none either.
ACK_TYPES = frozenset({
    Enum_PacketType.DCCP_Response, Enum_PacketType.DCCP_Ack, Enum_PacketType.DCCP_DataAck,
    Enum_PacketType.DCCP_CloseReq, Enum_PacketType.DCCP_Close, Enum_PacketType.DCCP_Reset,
    Enum_PacketType.DCCP_Sync, Enum_PacketType.DCCP_SyncAck,
})

#: Packet types carrying a Service Code -- DCCP-Request, DCCP-Response and
#: DCCP-Listen (:rfc:`4340#section-5.2`, :rfc:`5596#section-2.2.1`).
SERVICE_TYPES = frozenset({
    Enum_PacketType.DCCP_Request, Enum_PacketType.DCCP_Response, Enum_PacketType.DCCP_Listen,
})

#: Packet type of DCCP-Reset, which carries a Reset Code and three Data octets,
#: :rfc:`4340#section-5.6`.
RESET_TYPE = Enum_PacketType.DCCP_Reset
