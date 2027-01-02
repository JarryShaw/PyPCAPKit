# -*- coding: utf-8 -*-
"""Mimic Mode Tables for NTPMessage
======================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for NTPMessage, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads,
and the engine facts their records read.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.application.ntp.const import NTP_EXTENSION_MIN
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from pcapkit.protocols.application.ntp_message.protocol import Split

__all__ = ['MIMIC_RULES', 'NTP_WIRESHARK_MAC_MIN', 'NTP_SCAPY_DIGESTS', 'NTP_SCAPY_MAC']

#: The fewest octets ``dissect_ntp_std`` reads as a MAC after an extension field
#: but a crypto-NAK's; fewer join the last extension field to it.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.ntp.const` (:issue:`4338`).
NTP_WIRESHARK_MAC_MIN = 20
#: The digest lengths after which ``NTPHeader.guess_payload_class`` reads the octets
#: after the header as an authenticator alone, of MD5, SHA-1 and SHA-2.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.ntp.const` (:issue:`4338`).
NTP_SCAPY_DIGESTS = frozenset({16, 20, 32, 48, 64})
#: The octets ``NTPExtPacketListField.getfield`` leaves at the end as the MAC.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.ntp.const` (:issue:`4338`).
NTP_SCAPY_MAC = 20


def _split_wireshark(alias: str, trailer: bytes) -> Split:  # pylint: disable=unused-argument
    """Split the octets after the header as ``dissect_ntp_std`` does, in any version.

    Extension fields run while a Length of 16 octets or more fits what remains;
    the rest is the MAC, but where it is shorter than 20 octets and no
    crypto-NAK, the last extension field is taken back into it.

    Args:
        alias: The message's alias.
        trailer: The octets after the header.

    Returns:
        The octets of each extension field and of the MAC.

    """
    sizes = []  # type: list[int]
    end = 0
    while len(trailer) - end >= NTP_EXTENSION_MIN:
        size = int.from_bytes(trailer[end + 2:end + 4], 'big')
        if size < NTP_EXTENSION_MIN or len(trailer) - end < size:
            break
        sizes.append(size)
        end += size
    rest = trailer[end:]
    if sizes and rest and rest != bytes(4) and len(rest) < NTP_WIRESHARK_MAC_MIN:
        end -= sizes.pop()
    spans = []  # type: list[bytes]
    pos = 0
    for size in sizes:
        spans.append(trailer[pos:pos + size])
        pos += size
    return spans, trailer[end:]


def _scapy_reads_mac(alias: str, trailer: bytes) -> bool:  # pylint: disable=unused-argument
    """Whether Scapy reads a MAC in the octets after the header, as
    ``NTPHeader.guess_payload_class`` does where its digest is 16, 20, 32, 48 or 64
    octets or more than 20 octets remain; it keeps any other of 20 octets or fewer as a raw
    payload."""
    return len(trailer) - 4 in NTP_SCAPY_DIGESTS or len(trailer) > NTP_SCAPY_MAC


def _split_scapy(alias: str, trailer: bytes) -> Split:
    """Split the octets after the header as ``NTPHeader.guess_payload_class`` does, in any version.

    They are a MAC alone where its digest is 16, 20, 32, 48 or 64 octets; else,
    past 20 octets, extension fields before a 20-octet MAC, each to its Length
    or the end of the fields where it runs past them, or to that end for a
    Length of zero, and a last one where under 16 octets remain.

    Args:
        alias: The message's alias, for why it splits into none.
        trailer: The octets after the header, where :func:`_scapy_reads_mac` holds.

    Returns:
        The octets of each extension field and of the MAC, or why one is
        shorter than its Field Type and Length.

    """
    if len(trailer) - 4 in NTP_SCAPY_DIGESTS:
        return [], trailer
    area, spans = trailer[:-NTP_SCAPY_MAC], []  # type: bytes, list[bytes]
    while area:
        size = min(int.from_bytes(area[2:4], 'big'), len(area)) or len(area)
        if len(area) < NTP_EXTENSION_MIN:
            size = len(area)
        if size < 4:
            return f'{alias}: invalid extension field: {size} octet(s), short of its Field Type and Length'
        spans.append(area[:size])
        area = area[size:]
    return spans, trailer[-NTP_SCAPY_MAC:]


#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them.
MIMIC_RULES = RuleSet(
    # Extension fields in a message before NTPv4, which ``dissect_ntp_std`` and ``NTPHeader`` read in
    # any version, on a construction.
    Rule('extension_version', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # The octets after the header, given the message's alias and them: each engine's split into
    # extension fields and a MAC, where it reads one.
    Rule('trailer', MimicEngine.WIRESHARK, _split_wireshark),
    Rule('trailer', MimicEngine.SCAPY, _split_scapy, when=_scapy_reads_mac),
)
