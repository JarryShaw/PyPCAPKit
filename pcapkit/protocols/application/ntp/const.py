# -*- coding: utf-8 -*-
"""constants for the NTP family

.. versionadded:: 1.11.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.ntp.control_opcode import ControlOpcode as Enum_ControlOpcode

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = [
    'NTP_VERSIONS', 'NTP_CONTROL_MODE', 'NTP_PRIVATE_MODE',
    'NTP_HEADER_LENGTH', 'NTP_CONTROL_HEADER_LENGTH',
    'NTP_MAC_MAX', 'NTP_EXTENSION_MIN', 'NTP_CONTROL_DATA_MAX', 'NTP_CONTROL_ALIGN',
    'NTP_CONTROL_RESERVED_OPCODES',
    'NTP_WIRESHARK_MAC_MIN', 'NTP_WIRESHARK_CONTROL_ALIGN', 'NTP_WIRESHARK_AUTH_OPCODES',
    'NTP_SCAPY_DIGESTS', 'NTP_SCAPY_MAC',
    'NTP_MIMIC_ACCEPT',
]

#: The Version Numbers dissected, of NTPv2 (:rfc:`1119`), NTPv3 (:rfc:`1305`) and
#: NTPv4 (:rfc:`5905`), whose header is identical (:rfc:`5905#section-7.3`).
NTP_VERSIONS = (2, 3, 4)

#: Mode of an NTP control message (:rfc:`9327#section-2`).
NTP_CONTROL_MODE = 6
#: Mode reserved for private use (:rfc:`5905#section-7.3`), not dissected.
NTP_PRIVATE_MODE = 7

#: Octets of an NTP message's header (:rfc:`5905#section-7.3`).
NTP_HEADER_LENGTH = 48
#: Octets of an NTP control message's header (:rfc:`9327#section-2`).
NTP_CONTROL_HEADER_LENGTH = 12

#: The most octets an NTPv4 MAC holds with no extension field, unless client and
#: server agree on a longer one (:rfc:`7822#section-3`, section 7.5.1.3 of the
#: update).
NTP_MAC_MAX = 24
#: The fewest octets an extension field holds (:rfc:`7822#section-3`).
NTP_EXTENSION_MIN = 16
#: The most data octets a control message holds (:rfc:`9327#section-2`).
NTP_CONTROL_DATA_MAX = 468
#: The boundary a control message's padding reaches (:rfc:`9327#section-2`).
NTP_CONTROL_ALIGN = 4
#: The Opcodes :rfc:`9327#section-2` reserves, 0 and 13 to 30.
NTP_CONTROL_RESERVED_OPCODES = frozenset({0, *range(13, 31)})

#: The fewest octets ``dissect_ntp_std`` reads as a MAC after an extension field
#: but a crypto-NAK's; fewer join the last extension field to it.
NTP_WIRESHARK_MAC_MIN = 20
#: The boundary ``dissect_ntp_ctrl`` pads a control message to before its
#: authenticator, from the message's first octet.
NTP_WIRESHARK_CONTROL_ALIGN = 8
#: The Opcodes of a response whose data ``dissect_ntp_ctrl`` reads the padding and
#: authenticator after, as it does in every request.
NTP_WIRESHARK_AUTH_OPCODES = frozenset({
    Enum_ControlOpcode.Runtime_Configuration, Enum_ControlOpcode.Export_Configuration_to_File,
    Enum_ControlOpcode.Retrieve_Remote_Address_Stats, Enum_ControlOpcode.Retrieve_Ordered_List,
    Enum_ControlOpcode.Request_Client_Specific_Nonce,
})
#: The digest lengths after which ``NTPHeader.guess_payload_class`` reads the octets
#: after the header as an authenticator alone, of MD5, SHA-1 and SHA-2.
NTP_SCAPY_DIGESTS = frozenset({16, 20, 32, 48, 64})
#: The octets ``NTPExtPacketListField.getfield`` leaves at the end as the MAC.
NTP_SCAPY_MAC = 20

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that read and build a
#: value silently, by the site of the NTP family breaking a rule; any other engine
#: is as unset there, as the NTP page's Mimic Mode table says.
NTP_MIMIC_ACCEPT = {
    'mode': frozenset({'wireshark', 'dpkt', 'scapy'}),
    'reference_id': frozenset({'wireshark', 'dpkt', 'scapy'}),
    'extension_short': frozenset({'scapy'}),
    'extension_unaligned': frozenset({'scapy'}),
    'control': frozenset({'wireshark', 'scapy'}),
}

#: Each site's verdicts, ``{site: {engine: verdict}}``, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: ``'accept'``
#: for the engines of :data:`NTP_MIMIC_ACCEPT` (:issue:`4198`).
_NTP_MIMIC = {
    site: dict.fromkeys(engines, 'accept') for site, engines in NTP_MIMIC_ACCEPT.items()
}  # type: dict[str, dict[str, Verdict]]
