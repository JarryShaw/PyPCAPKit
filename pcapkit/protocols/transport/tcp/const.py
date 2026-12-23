# -*- coding: utf-8 -*-
"""constants for TCP segments

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = []  # type: list[str]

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
_MIMIC_RULES = {
    'scps': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'eno': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'mptcp_tcprst': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'accecn_length': {'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'},
    'snack_bitvector': {'wireshark': 'flag'},
    'exp_length': {'wireshark': 'flag'},
    'exp_wide_exid': {'wireshark': 'refuse'},
    'exp_wide_data': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]
