# -*- coding: utf-8 -*-
"""Mimic Mode Tables for PCAP-NG File Format
===============================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for PCAP-NG File Format, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.pcapng.option_type import OptionType as Enum_OptionType
from pcapkit.const.pcapng.record_type import RecordType as Enum_RecordType
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']

#: The custom options, whose Length Wireshark refuses in any block.
_CUSTOM_OPTIONS = (Enum_OptionType.opt_custom_2988, Enum_OptionType.opt_custom_2989,
                   Enum_OptionType.opt_custom_19372, Enum_OptionType.opt_custom_19373)


def _wireshark_minor(minor: int) -> bool:
    """Whether Wireshark reads a Section Header Block whose Minor Version is not 0.

    Args:
        minor: The block's Minor Version.

    Returns:
        Whether it is 2, which Wireshark reads as 0; it refuses any other.

    """
    return minor == 2


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, and
#: :ref:`mimic-mode-pcapng` lists (:issue:`4198`).
MIMIC_RULES = RuleSet(
    Rule('block_length', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.ACCEPT),
    Rule('minor_version', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('minor_version', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_minor),
    Rule('minor_version', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('flags_reserved', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('record_unterminated', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('record_empty', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('option_once', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('padding', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # NOTE: Each reads a Block Total Length off a multiple of 4 rounded up, Wireshark keeping the
    # padding octets as read and Scapy skipping them; dpkt reads the block as long as it says.
    Rule('unaligned_padding', MimicEngine.WIRESHARK, Verdict.READ),
    Rule('unaligned_padding', MimicEngine.SCAPY, Verdict.SKIP),
    # An option of each block, and an NRB's record, whose Length disagrees with its fields, as
    # ``OptionAreaField`` asks of it (#3296). Each engine reads the area by its padded Lengths, so a
    # Length one reads its options of reads silently, but where it refuses its value's size, as
    # Wireshark refuses a packet block option or a custom option and an NRB record short of its
    # address, and where Scapy warns of it. Codes compare by value whatever their block's namespace,
    # so each is checked in its block's site.
    Rule('shb_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('shb_option_length', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.ACCEPT),
    Rule('shb_option_length', MimicEngine.SCAPY, None,
         when=lambda option, mismatch: option['type'] == Enum_OptionType.opt_endofopt),
    Rule('shb_option_length', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('idb_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda option, mismatch: (
        option['type'] in _CUSTOM_OPTIONS or option['type'] == Enum_OptionType.if_filter)),
    Rule('idb_option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('idb_option_length', MimicEngine.DPKT, Verdict.REFUSE, when=lambda option, mismatch: option['type'] in (
        Enum_OptionType.if_tsresol, Enum_OptionType.if_tsoffset)),
    Rule('idb_option_length', MimicEngine.DPKT, Verdict.ACCEPT),
    Rule('idb_option_length', MimicEngine.SCAPY, None, when=lambda option, mismatch: option['type'] in (
        Enum_OptionType.opt_endofopt, Enum_OptionType.if_tsresol)),
    Rule('idb_option_length', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('epb_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda option, mismatch: option['type'] in (
        *_CUSTOM_OPTIONS, Enum_OptionType.epb_flags, Enum_OptionType.epb_hash, Enum_OptionType.epb_dropcount,
        Enum_OptionType.epb_packetid, Enum_OptionType.epb_queue, Enum_OptionType.epb_verdict)),
    Rule('epb_option_length', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.ACCEPT),
    Rule('epb_option_length', MimicEngine.SCAPY, None,
         when=lambda option, mismatch: option['type'] == Enum_OptionType.opt_endofopt),
    # ``_read_block_epb`` skips an empty ``epb_flags``, as its value is falsy.
    Rule('epb_option_length', MimicEngine.SCAPY, Verdict.REFUSE,
         when=lambda option, mismatch: option['type'] == Enum_OptionType.epb_flags and option['length']),
    Rule('epb_option_length', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('pb_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda option, mismatch: option['type'] in (
        *_CUSTOM_OPTIONS, Enum_OptionType.pack_flags, Enum_OptionType.pack_hash)),
    Rule('pb_option_length', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.ACCEPT),
    # ``pcapng_read_name_resolution_block`` reads the options right after an end record's header, whatever
    # its Length.
    Rule('nrb_record_length', MimicEngine.WIRESHARK, Verdict.FIELDS,
         when=lambda record, mismatch: record['type'] == Enum_RecordType.nrb_record_end),
    Rule('nrb_record_length', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('nrb_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('nrb_option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('isb_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('isb_option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('dsb_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('dsb_option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
