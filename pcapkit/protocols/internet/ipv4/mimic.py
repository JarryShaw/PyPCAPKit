# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv4
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv4, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber
from pcapkit.corekit.const.ip_header import IPV4_HEADER_LEN
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Literal, Optional

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.internet.ipv4.schema import Option

__all__ = ['MIMIC_RULES', 'option_length_mimic']


def option_length_mimic(engine: 'str', option: 'Option', mismatch: 'LengthMismatch',
                        ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with an IPv4 option whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        option: Option unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`IPv4's Mimic Mode table <mimic-mode-ipv4>` lists
        for each engine: Wireshark flags a long one and refuses a short one, and
        Scapy frames an option whose fields its classes fix as pcapkit's do by
        them (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.internet.ipv4.schema` (:issue:`4338`).

    """
    if engine == 'wireshark':
        return 'refuse' if mismatch.fields > mismatch.declared else None
    # NOTE: ``IPOption.dispatch_hook`` picks these classes of fixed fields by the option number;
    # fields running past the list leave Scapy the rest as ``Raw``.
    if engine == 'scapy' and mismatch.fields <= mismatch.left and option.type in (
            Enum_OptionNumber.SID, Enum_OptionNumber.MTUP, Enum_OptionNumber.MTUR,
            Enum_OptionNumber.TR, Enum_OptionNumber.ADDEXT, Enum_OptionNumber.RTRALT):
        return 'fields'
    return 'accept'


def _scapy_ah_options(header: 'bytearray', immutable: 'set[int]') -> 'None':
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
    Rule('trailer', ('dpkt', 'scapy'), 'accept'),
    Rule('tso', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('route_pointer', ('dpkt', 'scapy'), 'accept'),
    Rule('route_boundary', ('dpkt', 'scapy'), 'accept'),
    Rule('ts_pointer', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('ts_boundary', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # A Total Length below the header but 0, whose payload Scapy 2.8.0's ``IP`` reads as the rest of
    # the data (#3361).
    Rule('short_total_length', 'scapy', 'rest'),
    # A Total Length past the octets on the wire, which Wireshark flags against the framing length
    # (#3531, #3537).
    Rule('framing', 'wireshark', 'framed'),
    # The header an Authentication Header's ICV covers, as Scapy's ``zero_mutable_fields`` gives it on
    # receipt (:ref:`mimic-mode-ah`).
    Rule('ah_input', 'scapy', 'zero_mutable_fields'),
)
