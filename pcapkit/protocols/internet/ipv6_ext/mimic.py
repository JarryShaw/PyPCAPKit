# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv6-Ext
====================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv6-Ext, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine, for the IPv6 extension headers
#: (:ref:`mimic-mode-ipv6-option`, :ref:`mimic-mode-mh`).
MIMIC_RULES = RuleSet(
    # A ``PadN`` whose padding is not zeros: HOPOPT's and IPv6-Opts' ``options``, MH's
    # ``mh``, and MH's Flow Identification sub-options, ``fid``, which no engine decodes.
    Rule('options', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('mh', ('wireshark', 'scapy'), 'accept'),
    # An option HOPOPT and IPv6-Opts read on: a TaggerID whose TidLen its type rules
    # out (``'tid_len'``), as Wireshark's ``dissect_opt_smf_dpd`` reads it as octets,
    # and an MPL seed of S 0 behind IPv4 (``'seed'``), whose comment Wireshark adds
    # over any carrier.
    Rule('tid_len', 'wireshark', 'accept'),
    Rule('seed', 'wireshark', 'accept'),
    # An IPv6 extension header read behind a version other than 6, as IPv4, which
    # Wireshark alone reads (#3968).
    Rule('ipv6_ext', 'wireshark', 'accept'),
    empty=('fid',),
)
