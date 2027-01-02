# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RIP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RIP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads,
and the Wireshark replay their records call.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.application.rip.const import (RIP_AUTHENTICATION, RIP_ENTRY_LENGTH,
                                                     RIP_HEADER_LENGTH, RIP_IP_FAMILIES)
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Site

__all__ = ['MIMIC_RULES']


def _wireshark_throws(flags: list[tuple[str, Site]], alias: str, data: bytes,
                      start: int, end: int, total: int) -> bool:
    """Whether Wireshark throws reading octets ``start`` to ``end``, noting where it marks the message malformed.

    A read past the octets captured throws, which ends the dissection.
    Wireshark takes it for a capture cut where it ends inside the message,
    and marks the message malformed where it runs past it; one starting past
    the octets captured is judged by its start (``validate_offset``,
    :file:`tvbuff.c`).

    Args:
        flags: What Wireshark flags in the message so far, which the mark joins
            with the ``'malformed'`` site.
        alias: The message's alias.
        data: Octets of the message captured.
        start: The read's first octet.
        end: The octet after its last.
        total: Octets of the message, on the wire inside a frame.

    Returns:
        Whether the read throws.

    """
    held = min(len(data), total)
    bound = start if start > held else end
    if bound <= held:
        return False
    if bound > total:
        flags.append((f'{alias}: a read of octets {start} to {end - 1} runs past the {total}-octet '
                      'message, which Wireshark marks malformed', MIMIC_RULES.malformed))
    return True


def _wireshark_flags(alias: str, data: bytes, total: int) -> list[tuple[str, Site]]:
    """What Wireshark flags in a RIPv1 or RIPv2 message.

    Wireshark's ``dissect_rip`` reads an entry every 20 octets from octet 4,
    whatever the command, until no more than the trailer is left: one of the
    family ``0`` or ``2`` as a route, one of ``0xFFFF`` at octet 4 as
    authentication, whose Auth Data Len, of type ``3``, is the trailer's
    octets, and, after it, one of ``0xFFFF`` with 20 octets left as the
    trailer. It flags an entry of any other family, which
    :rfc:`1058#section-3.1` has skipped and pcapkit reads silently, and marks
    the message malformed where a read runs past it, as one does in every
    message with a header of :rfc:`1582` or :rfc:`2091`, which it does not
    know. The replay owes each flag as a warning, never a refusal, ruled in
    review of :pr:`3359` (:issue:`3354`).

    Args:
        alias: The message's alias.
        data: Octets of the message captured.
        total: Octets of the message, on the wire inside a frame.

    Returns:
        Each flag in the order Wireshark reads to it, with the site of
        :data:`MIMIC_RULES` its verdict is read at.

    """
    flags = []  # type: list[tuple[str, Site]]
    if _wireshark_throws(flags, alias, data, 0, 2, total):
        return flags
    offset, trailer, authenticated = RIP_HEADER_LENGTH, 0, False
    while total - offset > trailer:
        if _wireshark_throws(flags, alias, data, offset, offset + 2, total):
            return flags
        family = int.from_bytes(data[offset:offset + 2], 'big')
        if family == RIP_AUTHENTICATION and offset == RIP_HEADER_LENGTH:
            if _wireshark_throws(flags, alias, data, offset + 2, offset + 4, total):
                return flags
            kind = int.from_bytes(data[offset + 2:offset + 4], 'big')
            if kind == 2 and _wireshark_throws(flags, alias, data, offset + 4, offset + RIP_ENTRY_LENGTH, total):
                return flags
            if kind == 3:
                # NOTE: Field by field, as ``dissect_rip_authentication`` reads them, then 16
                # octets of data, 4 past the RIPv2 Packet Length.
                if any(_wireshark_throws(flags, alias, data, offset + start, offset + end, total)
                       for start, end in ((4, 6), (6, 7), (7, 8), (8, 12), (12, 20))):
                    return flags
                digest = offset + int.from_bytes(data[offset + 4:offset + 6], 'big')
                if _wireshark_throws(flags, alias, data, digest, digest + 16, total):
                    return flags
                trailer = data[offset + 7]
            authenticated = True
        elif family in RIP_IP_FAMILIES:
            if _wireshark_throws(flags, alias, data, offset + 16, offset + RIP_ENTRY_LENGTH, total):
                return flags
        elif not (family == RIP_AUTHENTICATION and authenticated and total - offset == RIP_ENTRY_LENGTH):
            flags.append((f'{alias}: octet {offset}: unknown address family {family}, which Wireshark flags',
                          MIMIC_RULES.family))
            if _wireshark_throws(flags, alias, data, offset, offset + RIP_ENTRY_LENGTH, total):
                return flags
        offset += RIP_ENTRY_LENGTH
    return flags


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark and
#: Scapy read silently a value breaking a rule RIPv1 or RIPv2 checks, and Wireshark
#: flags an entry of a family it does not know, and a message it marks malformed,
#: RIPng's among them. DPKT, left out, is as unset, as the Mimic Mode tables say.
MIMIC_RULES = RuleSet(
    Rule('update_reserved', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('flush', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('entries', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('reserved', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('payload', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('entry_reserved', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('metric', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('next_hop', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('auth_reserved', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('trailer', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('auth_data_len', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('family', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('malformed', MimicEngine.WIRESHARK, Verdict.FLAG),
    # Given a RIPv1 or RIPv2 message's alias, its octets captured and its octets on the wire, what
    # ``dissect_rip`` flags reading it.
    Rule('replay', MimicEngine.WIRESHARK, _wireshark_flags),
)
