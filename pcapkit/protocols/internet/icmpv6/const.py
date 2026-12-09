# -*- coding: utf-8 -*-
"""constants for ICMPv6 protocol

.. versionadded:: 1.9.0

"""

from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
from pcapkit.const.icmpv6.type import Type as Enum_Type

__all__ = ['PREF64_PREFIX_LENGTH', 'DNSSL_NAME_LIMIT', 'MLDV2_QUERY_SOURCES_OFFSET', 'IND_REQUIRED_OPTIONS',
           'ND_MESSAGE_TYPES', 'ND_OPTIONS_OFFSET']

#: NAT64 prefix length, in bits, by the PREF64 option's Prefix Length Code
#: (:rfc:`8781#section-4`).
PREF64_PREFIX_LENGTH = {
    0: 96,
    1: 64,
    2: 56,
    3: 48,
    4: 40,
    5: 32,
}

#: Longest DNS Search List name, in octets, its label octets and label length
#: octets counted, as :rfc:`8106#section-5.2` encodes it by
#: :rfc:`1035#section-3.1` (:rfc:`1035#section-2.3.4`).
DNSSL_NAME_LIMIT = 255

#: Octets of an MLDv2 Query ahead of its Source Addresses, the ICMPv6 header's
#: included (:rfc:`9777#section-5.1`).
MLDV2_QUERY_SOURCES_OFFSET = 28

#: Options an Inverse Neighbor Discovery message must carry, by its type
#: (:rfc:`3122#section-4.3.1`, :rfc:`3122#section-4.3.2`).
IND_REQUIRED_OPTIONS = {
    Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message: (
        Enum_NDOption.Source_Link_layer_Address,
        Enum_NDOption.Target_Link_layer_Address,
    ),
    Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message: (
        Enum_NDOption.Source_Link_layer_Address,
        Enum_NDOption.Target_Link_layer_Address,
        Enum_NDOption.Target_Address_List,
    ),
}

#: The Neighbor Discovery messages, which close with an option list
#: (:rfc:`4861#section-4`, :rfc:`3122#section-2`).
#:
#: .. versionadded:: 1.10.0
ND_MESSAGE_TYPES = frozenset({
    Enum_Type.Router_Solicitation, Enum_Type.Router_Advertisement, Enum_Type.Neighbor_Solicitation,
    Enum_Type.Neighbor_Advertisement, Enum_Type.Redirect_Message,
    Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message,
    Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message,
})

#: Octets of each Neighbor Discovery message ahead of its options, the ICMPv6
#: header's included, by its type (:rfc:`4861#section-4.1`,
#: :rfc:`4861#section-4.2`, :rfc:`4861#section-4.3`, :rfc:`4861#section-4.4`,
#: :rfc:`4861#section-4.5`, :rfc:`3122#section-2.1`, :rfc:`3122#section-2.2`).
#:
#: .. versionadded:: 1.10.0
ND_OPTIONS_OFFSET = {
    Enum_Type.Router_Solicitation: 8,
    Enum_Type.Router_Advertisement: 16,
    Enum_Type.Neighbor_Solicitation: 24,
    Enum_Type.Neighbor_Advertisement: 24,
    Enum_Type.Redirect_Message: 40,
    Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message: 8,
    Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message: 8,
}

#: Wireshark's ``MAX_DNAME_LEN``, the octets ``expand_dns_name``
#: (:file:`epan/dissectors/packet-dns.c`) writes a name into, its NUL included,
#: and the compression pointers it follows in one name before taking them as looping.
_WIRESHARK_MAX_DNAME_LEN = 255
