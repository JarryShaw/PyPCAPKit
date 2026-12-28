# -*- coding: utf-8 -*-
"""constants for MH protocol

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = []  # type: list[str]

#: Each site's verdicts, by engine, on an option value or a code its RFC refuses
#: or is silent on (:ref:`mimic-mode-mh`). Wireshark's :file:`packet-mip6.c`
#: reads each silently, and Scapy's :file:`scapy/layers/inet6.py` the MH-LLA
#: Option-Code and the CGA Parameters.
_MIMIC_RULES = RuleSet(
    Rule('lla_code', ('wireshark', 'scapy'), 'accept'),
    Rule('cga_collision_count', ('wireshark', 'scapy'), 'accept'),
    Rule('cga_public_key', ('wireshark', 'scapy'), 'accept'),
    Rule('ipv4_hoa_prefix_zero', 'wireshark', 'accept'),
    Rule('ipv4_hoa_prefix_length', 'wireshark', 'accept'),
    Rule('ipv6_ap_prefix_length', 'wireshark', 'accept'),
    Rule('redirect_flags', 'wireshark', 'accept'),
    Rule('closed', 'wireshark', 'accept'),
)
