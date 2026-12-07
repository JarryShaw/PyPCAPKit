# -*- coding: utf-8 -*-
"""constants for ICMPv6 protocol

.. versionadded:: 1.9.0

"""

__all__ = ['PREF64_PREFIX_LENGTH', 'DNSSL_NAME_LIMIT', 'MLDV2_QUERY_SOURCES_OFFSET']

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

#: Wireshark's ``MAX_DNAME_LEN``, the octets ``expand_dns_name``
#: (:file:`epan/dissectors/packet-dns.c`) writes a name into, its NUL included,
#: and the compression pointers it follows in one name before taking them as looping.
_WIRESHARK_MAX_DNAME_LEN = 255
