# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv4
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv4, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber
from pcapkit.corekit.const.ip_header import IPV4_HEADER_LEN
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']

#: The options Scapy 2.8.0's ``IPOption.dispatch_hook`` picks a class of fixed fields for by number.
_SCAPY_FIXED_OPTIONS = (Enum_OptionNumber.SID, Enum_OptionNumber.MTUP, Enum_OptionNumber.MTUR,
                        Enum_OptionNumber.TR, Enum_OptionNumber.ADDEXT, Enum_OptionNumber.RTRALT)


def _scapy_ah_options(header: bytearray, immutable: set[int]) -> None:
    """Zero the options as Scapy 2.8.0 reads them, for :meth:`IPv4._ah_input
    <pcapkit.protocols.internet.ipv4.protocol.IPv4._ah_input>`.

    ``IPOption.dispatch_hook`` in Scapy's :file:`scapy/layers/inet.py`
    reads an option by its number, and the options field through to the
    header's end, so ``zero_mutable_fields`` zeroes each by its number.

    Args:
        header: The header, zeroed in place.
        immutable: Numbers of the options kept.

    """
    offset, end = IPV4_HEADER_LEN, len(header)
    single = (Enum_OptionNumber.EOOL, Enum_OptionNumber.NOP)
    while offset < end:
        number = header[offset] & 0b11111
        size = max(header[offset + 1], 2) if number not in single and offset + 1 < end else 1
        size = min(size, end - offset)
        if number not in immutable:
            header[offset:offset + size] = bytes(size)
        offset += size


#: Each site's verdicts, by engine, on a value IPv4 reads on. The sites are a
#: Total Length below the header length, but 0 (``'trailer'``), and of 0 (``'tso'``); a
#: route option's pointer below 4 (``'route_pointer'``), which Wireshark flags,
#: or inside an address (``'route_boundary'``); and a Timestamp pointer below 5
#: (``'ts_pointer'``), or inside an entry (``'ts_boundary'``); the rest choose a
#: layout, as their comments say (:ref:`mimic-mode-ipv4`).
MIMIC_RULES = RuleSet(
    Rule('trailer', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('tso', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('route_pointer', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('route_boundary', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('ts_pointer', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('ts_boundary', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A Total Length below the header but 0, whose payload Scapy 2.8.0's ``IP`` reads as the rest of
    # the data (#3361).
    Rule('short_total_length', MimicEngine.SCAPY, Verdict.REST),
    # A Total Length past the octets on the wire, which Wireshark flags against the framing length
    # (#3531, #3537).
    Rule('framing', MimicEngine.WIRESHARK, Verdict.FRAMED),
    # The header an Authentication Header's ICV covers, as Scapy's ``zero_mutable_fields`` gives it on
    # receipt (:ref:`mimic-mode-ah`).
    Rule('ah_input', MimicEngine.SCAPY, Verdict.ZERO_MUTABLE_FIELDS),
    # An option whose Length disagrees with its fields, as ``OptionField`` asks of it: Wireshark flags a long
    # one and refuses a short one, and Scapy frames one of fixed fields by them, but where they run past the
    # list, which leaves it the rest as ``Raw`` (#3296).
    Rule('option_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda option, mismatch: mismatch.fields > mismatch.declared),
    Rule('option_length', MimicEngine.SCAPY, Verdict.FIELDS,
         when=lambda option, mismatch: mismatch.fields <= mismatch.left and option.type in _SCAPY_FIXED_OPTIONS),
    Rule('option_length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
)
