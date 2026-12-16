# -*- coding: utf-8 -*-
"""constants for ICMP family

.. versionadded:: 1.13.0

"""

from pcapkit.const.icmp.type import Type as Enum_ICMPv4Type
from pcapkit.const.icmpv6.type import Type as Enum_ICMPv6Type

__all__ = ['MPLS_LABEL_STACK_MESSAGES', 'INTERFACE_INFORMATION_MESSAGES', 'INTERFACE_IDENTIFICATION_MESSAGES']

#: Messages, as ``(alias, type)``, that the MPLS Label Stack Object is appended to
#: (:rfc:`4950#section-5`).
MPLS_LABEL_STACK_MESSAGES = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})

#: Messages, as ``(alias, type)``, that the Interface Information, Node Identification
#: and Extended Interface Information Objects are appended to (:rfc:`5837#section-4`).
INTERFACE_INFORMATION_MESSAGES = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv4', Enum_ICMPv4Type.Parameter_Problem),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})

#: Messages, as ``(alias, type)``, that the Interface Identification Object is
#: appended to (:rfc:`8335#section-2`).
INTERFACE_IDENTIFICATION_MESSAGES = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Extended_Echo_Request), ('ICMPv6', Enum_ICMPv6Type.Extended_Echo_Request),
})

#: Messages, as ``(alias, type)``, whose extension structure Scapy 2.8.0 reads
#: (``ICMP`` in :file:`scapy/layers/inet.py`, ``ICMPv6DestUnreach`` and
#: ``ICMPv6TimeExceeded`` in :file:`scapy/layers/inet6.py`).
_SCAPY_EXTENSIONS = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv4', Enum_ICMPv4Type.Parameter_Problem),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})
