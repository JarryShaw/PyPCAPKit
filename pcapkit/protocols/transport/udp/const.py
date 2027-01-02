# -*- coding: utf-8 -*-
"""constants for UDP datagrams

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.udp.option import Option as Enum_Option

__all__ = [
    'EXTENDED_LENGTH', 'UNSAFE_KIND_MIN', 'MUST_SUPPORT',
    'OPTION_LENGTHS', 'EXID_KINDS', 'REPEATABLE', 'NOP_RUN_MAX',
]

#: The Length of an option in the extended format, whose Extended Length
#: follows it (:rfc:`9868#section-10`).
EXTENDED_LENGTH = 255

#: The lowest UNSAFE kind, 192 to 255 being UNSAFE and the rest SAFE
#: (:rfc:`9868#section-10`).
UNSAFE_KIND_MIN = 192

#: The must-support kinds but EOL and NOP, which go before every other SAFE
#: option (:rfc:`9868#section-10`).
MUST_SUPPORT = frozenset(range(Enum_Option.Additional_Payload_Checksum, Enum_Option.Response + 1))

#: The Lengths :rfc:`9868#section-11` gives each kind of a fixed length, in the
#: default format, whose least is its kind's minimum; a SAFE option of another
#: Length is malformed, and read as an unknown one is, which a FRAG option is
#: not, being taken as an unsupported UNSAFE one (:rfc:`9868#section-10`).
OPTION_LENGTHS = {
    Enum_Option.Additional_Payload_Checksum: (6,),
    Enum_Option.Fragmentation: (10, 12),
    Enum_Option.Maximum_Datagram_Size: (4,),
    Enum_Option.Maximum_Reassembled_Datagram_Size: (5,),
    Enum_Option.Request: (6,),
    Enum_Option.Response: (6,),
    Enum_Option.Timestamp: (10,),
}

#: The kinds whose option holds a two-octet ExID after its Length, so is at
#: least 4 octets (:rfc:`9868#section-11.10`, :rfc:`9868#section-12.3`).
EXID_KINDS = frozenset({Enum_Option.RFC_3692_style_experiments, Enum_Option.RFC_3692_style_UNSAFE_experiments})

#: The kinds that may occur more than once in a datagram; of any other, a
#: receiver interprets the first instance alone (:rfc:`9868#section-10`).
REPEATABLE = frozenset({Enum_Option.Fragmentation, Enum_Option.No_Operation,
                        Enum_Option.RFC_3692_style_experiments, Enum_Option.RFC_3692_style_UNSAFE_experiments})

#: The most consecutive NOPs a sender writes, to align an option to eight
#: octets (:rfc:`9868#section-11.2`).
NOP_RUN_MAX = 7
