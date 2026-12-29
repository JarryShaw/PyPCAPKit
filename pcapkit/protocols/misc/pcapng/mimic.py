# -*- coding: utf-8 -*-
"""Mimic Mode Tables for PCAP-NG File Format
===============================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for PCAP-NG File Format, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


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
)
