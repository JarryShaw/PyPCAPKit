# -*- coding: utf-8 -*-
"""Mimic Mode Tables for TCP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for TCP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: What each engine does with an option breaking a rule, by site, as
#: :ref:`mimic-mode-tcp` has them: DPKT's ``TCP.unpack`` and Scapy's
#: ``TCPOptionsField.m2i`` keep each option as octets, and Wireshark reads SCPS
#: Capabilities (``'scps'``), TCP-ENO (``'eno'``) and MP_TCPRST's flags
#: (``'mptcp_tcprst'``) unflagged, flags an AccECN Length (``'accecn_length'``),
#: and flags a SNACK bit-vector (``'snack_bitvector'``) and an experimental
#: option's Length (``'exp_length'``), which their specifications allow. It reads
#: an ExID in 16 bits, so refuses to build one of 32 (``'exp_wide_exid'``), and
#: builds a 16-bit one whose data would read back as a 32-bit one
#: (``'exp_wide_data'``), which DPKT, Scapy and unset refuse.
MIMIC_RULES = RuleSet(
    Rule('scps', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('eno', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('mptcp_tcprst', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('accecn_length', 'wireshark', 'flag'),
    Rule('accecn_length', ('dpkt', 'scapy'), 'accept'),
    Rule('snack_bitvector', 'wireshark', 'flag'),
    Rule('exp_length', 'wireshark', 'flag'),
    Rule('exp_wide_exid', 'wireshark', 'refuse'),
    Rule('exp_wide_data', 'wireshark', 'accept'),
)
