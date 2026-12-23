# -*- coding: utf-8 -*-
"""constants for MH protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = []  # type: list[str]

#: Each site's verdicts, by engine, on an option value or a code its RFC refuses
#: or is silent on (:ref:`mimic-mode-mh`). Wireshark's :file:`packet-mip6.c`
#: reads each silently, and Scapy's :file:`scapy/layers/inet6.py` the MH-LLA
#: Option-Code and the CGA Parameters.
_MIMIC_RULES = {
    'lla_code': {'wireshark': 'accept', 'scapy': 'accept'},
    'cga_collision_count': {'wireshark': 'accept', 'scapy': 'accept'},
    'cga_public_key': {'wireshark': 'accept', 'scapy': 'accept'},
    'ipv4_hoa_prefix_zero': {'wireshark': 'accept'},
    'ipv4_hoa_prefix_length': {'wireshark': 'accept'},
    'ipv6_ap_prefix_length': {'wireshark': 'accept'},
    'redirect_flags': {'wireshark': 'accept'},
    'closed': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]
