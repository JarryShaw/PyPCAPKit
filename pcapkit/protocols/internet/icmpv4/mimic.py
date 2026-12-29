# -*- coding: utf-8 -*-
"""Mimic Mode Tables for ICMPv4
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for ICMPv4, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, by
#: :ref:`mimic-mode-icmpv4` (:issue:`4198`).
MIMIC_RULES = RuleSet(
    # A Router Advertisement's code, number of addresses and address entry size, and a Router
    # Solicitation's code.
    Rule('router_advertisement_code', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('router_advertisement_addresses', 'wireshark', 'accept'),
    Rule('router_advertisement_entry_size', 'wireshark', 'accept'),
    Rule('router_solicitation_code', ('dpkt', 'scapy'), 'accept'),
    # A type 41 message's code for its subtype.
    Rule('fmipv4_code', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # The reserved bits of an FMIPv4 message, which each engine sums as they are rather than as 0.
    Rule('fmipv4_checksum', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # Each engine's verdict on a bit of :data:`RESERVED_BITS` set, at the site
    # ``'reserved'``, for the name of the data model holding it, as
    # :func:`~pcapkit.utilities.conformance.engine_verdict` reads it: Wireshark
    # reads the field silently in the errors and Extended Echo messages
    # ``dissect_icmp`` reads the second word of (:file:`dissectors/packet-icmp.c`),
    # dpkt in the errors ``ICMP`` reads it of (:file:`dpkt/icmp.py`), and Scapy
    # 2.8.0 in all of them, as ``ICMP`` reads it of any type
    # (:file:`scapy/layers/inet.py`).
    Rule('reserved', 'wireshark', 'accept', when=lambda name: name in {
        'DestinationUnreachable', 'TimeExceeded', 'ParameterProblem', 'ExtendedEchoRequest', 'ExtendedEchoReply',
    }),
    Rule('reserved', 'dpkt', 'accept',
         when=lambda name: name in {'DestinationUnreachable', 'SourceQuench', 'TimeExceeded'}),
    Rule('reserved', 'scapy', 'accept'),
)
