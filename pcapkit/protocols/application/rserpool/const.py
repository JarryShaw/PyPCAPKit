# -*- coding: utf-8 -*-
"""constants for the RSerPool family

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing_extensions import Literal

__all__ = [
    'RSERPOOL_HEADER_LENGTH', 'RSERPOOL_TLV_LENGTH', 'RSERPOOL_ALIGN', 'RSERPOOL_DEPTH',
    'RSERPOOL_ADDRESS_LENGTHS', 'RSERPOOL_TRANSPORTS', 'RSERPOOL_USER_TRANSPORTS', 'RSERPOOL_TRANSPORT_USES',
    'RSERPOOL_POLICY_FIELDS',
]

#: Octets of the header every ASAP and ENRP message opens with, of the Message
#: Type, the Message Flags and the Message Length (:rfc:`5354#section-4`).
RSERPOOL_HEADER_LENGTH = 4

#: Octets of the Type and Length a parameter opens with (:rfc:`5354#section-2`),
#: as an error cause opens with its Cause Code and Cause Length
#: (:rfc:`5354#section-3.12`).
RSERPOOL_TLV_LENGTH = 4

#: The boundary a message, a parameter and an error cause are padded to with
#: zeros, which their Length does not count (:rfc:`5354#section-2`).
RSERPOOL_ALIGN = 4

#: Levels of parameters read at most, a message's own being the first, a bound
#: for safety alone, which :rfc:`5354` does not set; it is the
#: ``ENRP_MAX_RECURSION_DEPTH`` of Wireshark's :file:`dissectors/packet-enrp.c`.
RSERPOOL_DEPTH = 10

#: Octets of the address an IPv4 Address and an IPv6 Address parameter carry, by
#: Parameter Type (:rfc:`5354#section-3.1`, :rfc:`5354#section-3.2`).
RSERPOOL_ADDRESS_LENGTHS = {
    0x0001: 4,
    0x0002: 16,
}

#: The transport parameters, DCCP, SCTP, TCP, UDP and UDP-Lite, by Parameter
#: Type, each holding address parameters (:rfc:`5354#section-3.3` to
#: :rfc:`5354#section-3.7`).
RSERPOOL_TRANSPORTS = (0x0003, 0x0004, 0x0005, 0x0006, 0x0007)

#: The parameters a Pool Element parameter's User Transport may be, the transport
#: parameters and the Opaque Transport parameter (:rfc:`5354#section-3.10`).
RSERPOOL_USER_TRANSPORTS = RSERPOOL_TRANSPORTS + (0x0010,)

#: The Transport Use values of an SCTP Transport parameter, DATA ONLY and DATA
#: plus CONTROL (:rfc:`5354#section-3.4`).
RSERPOOL_TRANSPORT_USES = (0x0000, 0x0001)

#: The Policy-specific Data of each Policy Type, as its fields of four octets in
#: order (:rfc:`5356#section-4`, :rfc:`5356#section-5`).
RSERPOOL_POLICY_FIELDS = {
    0x00000001: (),
    0x00000002: ('weight',),
    0x00000003: (),
    0x00000004: ('weight',),
    0x00000005: ('priority',),
    0x40000001: ('load',),
    0x40000002: ('load', 'load_degradation'),
    0x40000003: ('load', 'load_degradation'),
    0x40000004: ('load',),
}

#: What each engine does with a message breaking a rule, keyed by the protocol:
#: Wireshark's ``dissect_asap`` and ``dissect_enrp``
#: (:file:`dissectors/packet-asap.c`, :file:`dissectors/packet-enrp.c`) check
#: none of the rules, and neither DPKT nor Scapy dissects ASAP or ENRP
#: (:ref:`mimic-mode-rserpool`).
_MIMIC_RULES = {
    'rserpool': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Literal['accept']]]
