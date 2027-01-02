# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RIPng
=================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RIPng, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads,
and the Wireshark replay its records call.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.application.rip.const import RIP_ENTRY_LENGTH, RIP_HEADER_LENGTH
from pcapkit.protocols.application.rip.mimic import _wireshark_throws
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Site

__all__ = ['MIMIC_RULES']


def _wireshark_flags(alias: str, data: bytes, total: int) -> list[tuple[str, Site]]:
    """What Wireshark flags in a RIPng message.

    Wireshark's ``dissect_ripng`` checks no value. Where it builds a protocol
    tree, as tshark does for ``-V`` or a field, it reads a 20-octet route table
    entry every 20 octets from octet 4, whatever the command, while octets are
    left, and marks the message malformed where one runs past it. The replay
    owes that mark as a warning, never a refusal, ruled in review of :pr:`3359`
    (:issue:`3354`).

    Args:
        alias: The message's alias.
        data: Octets of the message captured.
        total: Octets of the message, on the wire inside a frame.

    Returns:
        The mark, where Wireshark makes it, with the ``'malformed'`` site of
        :data:`RIP's table <pcapkit.protocols.application.rip.mimic.MIMIC_RULES>`
        its verdict is read at.

    """
    flags = []  # type: list[tuple[str, Site]]
    if _wireshark_throws(flags, alias, data, 0, 2, total) \
            or _wireshark_throws(flags, alias, data, 2, RIP_HEADER_LENGTH, total):
        return flags
    for offset in range(RIP_HEADER_LENGTH, total, RIP_ENTRY_LENGTH):
        if _wireshark_throws(flags, alias, data, offset, offset + RIP_ENTRY_LENGTH, total):
            return flags
    return flags


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark
#: reads silently a value breaking a rule
#: :class:`~pcapkit.protocols.application.ripng.protocol.RIPng` checks. DPKT and
#: Scapy, left out, are as unset, as its Mimic Mode table says.
MIMIC_RULES = RuleSet(
    Rule('reserved', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('prefix_len', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('metric', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('next_hop', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # Given a message's alias, its octets captured and its octets on the wire, what ``dissect_ripng``
    # flags reading it.
    Rule('replay', MimicEngine.WIRESHARK, _wireshark_flags),
)
