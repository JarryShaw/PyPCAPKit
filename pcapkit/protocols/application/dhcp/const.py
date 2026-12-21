# -*- coding: utf-8 -*-
"""constants for the BOOTP and DHCP family

.. versionadded:: 1.10.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.dhcp.option import Option as Enum_Option

if TYPE_CHECKING:
    from pcapkit.corekit.schema.option_length import EngineRule

__all__ = ['HEADER_LENGTH', 'MAGIC_COOKIE', 'SNAME_LENGTH', 'FILE_LENGTH', 'CHADDR_LENGTH', 'MINIMUMS', 'SIZES']

#: Length of the fixed header, ``op`` through ``file`` (:rfc:`2131#section-2`).
HEADER_LENGTH = 236
#: Length of the ``chaddr`` field.
CHADDR_LENGTH = 16
#: Length of the ``sname`` field.
SNAME_LENGTH = 64
#: Length of the ``file`` field.
FILE_LENGTH = 128
#: The magic cookie, 99.130.83.99, opening an option area
#: (:rfc:`2132#section-2`).
MAGIC_COOKIE = b'\x63\x82\x53\x63'


#: The least value an integer option takes, where :rfc:`2132` gives one.
MINIMUMS = {
    Enum_Option.Max_DG_Assembly: 576,    # [RFC 2132, section 4.4]
    Enum_Option.Default_IP_TTL: 1,       # [RFC 2132, section 4.5]
    Enum_Option.MTU_Interface: 68,       # [RFC 2132, section 5.1]
    Enum_Option.Default_TCP_TTL: 1,      # [RFC 2132, section 7.1]
    Enum_Option.DHCP_Max_Msg_Size: 576,  # [RFC 2132, section 9.10]
}

#: The octets of data an option of a fixed size carries, as its RFC sets them
#: (:issue:`3946`).
#:
#: .. versionadded:: 1.13.0
SIZES = {
    Enum_Option.Subnet_Mask: 4,              # [RFC 2132, section 3.3]
    Enum_Option.Time_Offset: 4,              # [RFC 2132, section 3.4]
    Enum_Option.Boot_File_Size: 2,           # [RFC 2132, section 3.15]
    Enum_Option.Swap_Server: 4,              # [RFC 2132, section 3.18]
    Enum_Option.Forward_On_Off: 1,           # [RFC 2132, section 4.1]
    Enum_Option.SrcRte_On_Off: 1,            # [RFC 2132, section 4.2]
    Enum_Option.Max_DG_Assembly: 2,          # [RFC 2132, section 4.4]
    Enum_Option.Default_IP_TTL: 1,           # [RFC 2132, section 4.5]
    Enum_Option.MTU_Timeout: 4,              # [RFC 2132, section 4.6]
    Enum_Option.MTU_Interface: 2,            # [RFC 2132, section 5.1]
    Enum_Option.MTU_Subnet: 1,               # [RFC 2132, section 5.2]
    Enum_Option.Broadcast_Address: 4,        # [RFC 2132, section 5.3]
    Enum_Option.Mask_Discovery: 1,           # [RFC 2132, section 5.4]
    Enum_Option.Mask_Supplier: 1,            # [RFC 2132, section 5.5]
    Enum_Option.Router_Discovery: 1,         # [RFC 2132, section 5.6]
    Enum_Option.Router_Request: 4,           # [RFC 2132, section 5.7]
    Enum_Option.Trailers: 1,                 # [RFC 2132, section 6.1]
    Enum_Option.ARP_Timeout: 4,              # [RFC 2132, section 6.2]
    Enum_Option.Ethernet: 1,                 # [RFC 2132, section 6.3]
    Enum_Option.Default_TCP_TTL: 1,          # [RFC 2132, section 7.1]
    Enum_Option.Keepalive_Time: 4,           # [RFC 2132, section 7.2]
    Enum_Option.Keepalive_Data: 1,           # [RFC 2132, section 7.3]
    Enum_Option.NETBIOS_Node_Type: 1,        # [RFC 2132, section 8.7]
    Enum_Option.Address_Request: 4,          # [RFC 2132, section 9.1]
    Enum_Option.Address_Time: 4,             # [RFC 2132, section 9.2]
    Enum_Option.Overload: 1,                 # [RFC 2132, section 9.3]
    Enum_Option.DHCP_Msg_Type: 1,            # [RFC 2132, section 9.6]
    Enum_Option.DHCP_Server_Id: 4,           # [RFC 2132, section 9.7]
    Enum_Option.DHCP_Max_Msg_Size: 2,        # [RFC 2132, section 9.10]
    Enum_Option.Renewal_Time: 4,             # [RFC 2132, section 9.11]
    Enum_Option.Rebinding_Time: 4,           # [RFC 2132, section 9.12]
    Enum_Option.Client_NDI: 3,               # [RFC 4578, section 2.2]
    Enum_Option.UUID_GUID: 17,               # [RFC 4578, section 2.3]
    Enum_Option.IPv6_Only_Preferred: 4,      # [RFC 8925, section 3.1]
    Enum_Option.Auto_Config: 1,              # [RFC 2563, section 2]
    Enum_Option.Subnet_Selection_Option: 4,  # [RFC 3011, section 3]
}

#: The Lengths each engine :data:`~pcapkit.utilities.config.MIMIC` names reads an
#: option of :data:`SIZES` at, by its code, as :ref:`mimic-mode-dhcp` has them
#: (:issue:`3946`, :issue:`3945`): each the fields of a
#: :class:`~pcapkit.corekit.schema.option_length.Length`, or ``'accept'`` where the
#: engine reads every Length silently, as DPKT's ``DHCP.unpack`` and Scapy 2.8.0's
#: ``DHCPOptionsField.m2i`` do. Wireshark's ``dhcp_handle_basic_types`` flags
#: another Length, but its handlers read an Option Overload or a DHCP Message Type
#: of an octet or more, and a Client Machine Identifier of any Length, silently,
#: and refuse a DHCP Message Type of no octets, which they read past.
_MIMIC_SIZES = {
    **{code: {'dpkt': 'accept', 'scapy': 'accept'} for code in SIZES},
    Enum_Option.Overload: {'dpkt': 'accept', 'scapy': 'accept', 'wireshark': (1, False)},
    Enum_Option.DHCP_Msg_Type: {'dpkt': 'accept', 'scapy': 'accept', 'wireshark': (1, False, (), (0,))},
    Enum_Option.UUID_GUID: {'dpkt': 'accept', 'scapy': 'accept', 'wireshark': 'accept'},
}  # type: dict[int, dict[str, EngineRule]]
