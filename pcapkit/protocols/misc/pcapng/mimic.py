# -*- coding: utf-8 -*-
"""Mimic Mode Tables for PCAP-NG File Format
===============================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for PCAP-NG File Format, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.const.pcapng.option_type import OptionType as Enum_OptionType
from pcapkit.const.pcapng.record_type import RecordType as Enum_RecordType
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']

#: The custom options, whose Length Wireshark refuses in any block.
_CUSTOM_OPTIONS = (Enum_OptionType.opt_custom_2988, Enum_OptionType.opt_custom_2989,
                   Enum_OptionType.opt_custom_19372, Enum_OptionType.opt_custom_19373)


def _wireshark_minor(minor: 'int') -> 'bool':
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
    Rule('block_length', ('wireshark', 'dpkt'), 'accept'),
    Rule('minor_version', ('dpkt', 'scapy'), 'accept'),
    Rule('minor_version', 'wireshark', 'accept', when=_wireshark_minor),
    Rule('minor_version', 'wireshark', 'refuse'),
    Rule('flags_reserved', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('record_unterminated', 'wireshark', 'refuse'),
    Rule('record_empty', 'wireshark', 'accept'),
    Rule('option_once', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('padding', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # NOTE: Each reads a Block Total Length off a multiple of 4 rounded up, Wireshark keeping the
    # padding octets as read and Scapy skipping them; dpkt reads the block as long as it says.
    Rule('unaligned_padding', 'wireshark', 'read'),
    Rule('unaligned_padding', 'scapy', 'skip'),
    # An option of each block, and an NRB's record, whose Length disagrees with its fields, as
    # ``OptionAreaField`` asks of it (#3296). Each engine reads the area by its padded Lengths, so a
    # Length one reads its options of reads silently, but where it refuses its value's size, as
    # Wireshark refuses a packet block option or a custom option and an NRB record short of its
    # address, and where Scapy warns of it. Codes compare by value whatever their block's namespace,
    # so each is checked in its block's site.
    Rule('shb_option_length', 'wireshark', 'refuse', when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('shb_option_length', ('wireshark', 'dpkt'), 'accept'),
    Rule('shb_option_length', 'scapy', None,
         when=lambda option, mismatch: option['type'] == Enum_OptionType.opt_endofopt),
    Rule('shb_option_length', 'scapy', 'accept'),
    Rule('idb_option_length', 'wireshark', 'refuse', when=lambda option, mismatch: (
        option['type'] in _CUSTOM_OPTIONS or option['type'] == Enum_OptionType.if_filter)),
    Rule('idb_option_length', 'wireshark', 'accept'),
    Rule('idb_option_length', 'dpkt', 'refuse', when=lambda option, mismatch: option['type'] in (
        Enum_OptionType.if_tsresol, Enum_OptionType.if_tsoffset)),
    Rule('idb_option_length', 'dpkt', 'accept'),
    Rule('idb_option_length', 'scapy', None, when=lambda option, mismatch: option['type'] in (
        Enum_OptionType.opt_endofopt, Enum_OptionType.if_tsresol)),
    Rule('idb_option_length', 'scapy', 'accept'),
    Rule('epb_option_length', 'wireshark', 'refuse', when=lambda option, mismatch: option['type'] in (
        *_CUSTOM_OPTIONS, Enum_OptionType.epb_flags, Enum_OptionType.epb_hash, Enum_OptionType.epb_dropcount,
        Enum_OptionType.epb_packetid, Enum_OptionType.epb_queue, Enum_OptionType.epb_verdict)),
    Rule('epb_option_length', ('wireshark', 'dpkt'), 'accept'),
    Rule('epb_option_length', 'scapy', None,
         when=lambda option, mismatch: option['type'] == Enum_OptionType.opt_endofopt),
    # ``_read_block_epb`` skips an empty ``epb_flags``, as its value is falsy.
    Rule('epb_option_length', 'scapy', 'refuse',
         when=lambda option, mismatch: option['type'] == Enum_OptionType.epb_flags and option['length']),
    Rule('epb_option_length', 'scapy', 'accept'),
    Rule('pb_option_length', 'wireshark', 'refuse', when=lambda option, mismatch: option['type'] in (
        *_CUSTOM_OPTIONS, Enum_OptionType.pack_flags, Enum_OptionType.pack_hash)),
    Rule('pb_option_length', ('wireshark', 'dpkt'), 'accept'),
    # ``pcapng_read_name_resolution_block`` reads the options right after an end record's header, whatever
    # its Length.
    Rule('nrb_record_length', 'wireshark', 'fields',
         when=lambda record, mismatch: record['type'] == Enum_RecordType.nrb_record_end),
    Rule('nrb_record_length', 'wireshark', 'refuse'),
    Rule('nrb_option_length', 'wireshark', 'refuse', when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('nrb_option_length', 'wireshark', 'accept'),
    Rule('isb_option_length', 'wireshark', 'refuse', when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('isb_option_length', 'wireshark', 'accept'),
    Rule('dsb_option_length', 'wireshark', 'refuse', when=lambda option, mismatch: option['type'] in _CUSTOM_OPTIONS),
    Rule('dsb_option_length', 'wireshark', 'accept'),
)
