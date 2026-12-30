# -*- coding: utf-8 -*-
"""Mimic Mode Tables for PCAP-NG File Format
===============================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for PCAP-NG File Format, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.pcapng.option_type import OptionType as Enum_OptionType
from pcapkit.const.pcapng.record_type import RecordType as Enum_RecordType
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Callable, Literal

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES', 'area_length_mimic']


def _wireshark_minor(minor: 'int') -> 'bool':
    """Whether Wireshark reads a Section Header Block whose Minor Version is not 0.

    Args:
        minor: The block's Minor Version.

    Returns:
        Whether it is 2, which Wireshark reads as 0; it refuses any other.

    """
    return minor == 2


def area_length_mimic(block: 'Literal["shb", "idb", "epb", "pb", "records", "nrb", "isb", "dsb"]'
                      ) -> 'Callable[[str, Schema, LengthMismatch], Literal["accept", "fields", "refuse"] | None]':
    """Return what an engine does with an option or a record of a block whose Length disagrees with its fields.

    Args:
        block: The block's area: its options, or the records of an NRB.

    Returns:
        The ``length_mimic`` of the
        :class:`~pcapkit.protocols.misc.pcapng.schema.OptionAreaField` of that area, as
        :ref:`mimic-mode-pcapng` lists for each engine. Each reads the area by its
        padded Lengths, so a Length one reads its options of reads silently but
        where it refuses its value's size, as Wireshark refuses a packet block
        option or a custom option and an NRB record short of its address, and
        where Scapy warns of it (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.misc.pcapng.schema` (:issue:`4338`).

    """
    def mimic(engine: 'str', option: 'Schema',
              mismatch: 'LengthMismatch',  # pylint: disable=unused-argument
              ) -> 'Literal["accept", "fields", "refuse"] | None':
        # NOTE: Codes compare by value whatever their block's namespace, so each is checked in its block.
        code = option['type']
        if engine == 'wireshark':
            if block == 'records':
                # NOTE: ``pcapng_read_name_resolution_block`` reads the options right after an end
                # record's header, whatever its Length.
                return 'fields' if code == Enum_RecordType.nrb_record_end else 'refuse'
            if code in (Enum_OptionType.opt_custom_2988, Enum_OptionType.opt_custom_2989,
                        Enum_OptionType.opt_custom_19372, Enum_OptionType.opt_custom_19373):
                return 'refuse'
            if block == 'idb' and code == Enum_OptionType.if_filter:
                return 'refuse'
            if block == 'epb' and code in (Enum_OptionType.epb_flags, Enum_OptionType.epb_hash,
                                           Enum_OptionType.epb_dropcount, Enum_OptionType.epb_packetid,
                                           Enum_OptionType.epb_queue, Enum_OptionType.epb_verdict):
                return 'refuse'
            if block == 'pb' and code in (Enum_OptionType.pack_flags, Enum_OptionType.pack_hash):
                return 'refuse'
            return 'accept'
        if engine == 'dpkt':
            if block not in ('shb', 'idb', 'epb', 'pb'):
                return None
            if block == 'idb' and code in (Enum_OptionType.if_tsresol, Enum_OptionType.if_tsoffset):
                return 'refuse'
            return 'accept'
        if block not in ('shb', 'idb', 'epb') or code == Enum_OptionType.opt_endofopt:
            return None
        if block == 'idb' and code == Enum_OptionType.if_tsresol:
            return None
        # NOTE: ``_read_block_epb`` skips an empty ``epb_flags``, as its value is falsy.
        return 'refuse' if block == 'epb' and code == Enum_OptionType.epb_flags and option['length'] else 'accept'
    return mimic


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
)
