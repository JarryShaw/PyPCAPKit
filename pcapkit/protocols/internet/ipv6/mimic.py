# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv6
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine. The sites are an error :rfc:`2675#section-3`
#: has a receiver detect (``'jumbogram'``), which Wireshark's ``dissect_ipv6``,
#: ``dissect_opt_jumbo`` and ``dissect_fraghdr`` flag, and DPKT's
#: ``IP6.unpack`` and Scapy's ``IPv6.extract_padding`` check none of; and a
#: Payload Length of 0 beside a Next Header but 0 or 59 (``'empty'``), which
#: :rfc:`8200#section-3` allows and Wireshark flags (:ref:`mimic-mode-ipv6`).
MIMIC_RULES = RuleSet(
    Rule('jumbogram', ('dpkt', 'scapy'), 'accept'),
    Rule('empty', 'wireshark', 'flag'),
)
