# -*- coding: utf-8 -*-
"""constants for IPv6 extension headers

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = []  # type: list[str]

#: What each engine does with a ``PadN`` whose padding is not zeros, by site:
#: HOPOPT's and IPv6-Opts' ``options``, MH's ``mh``, and MH's Flow Identification
#: sub-options, ``fid``, which no engine decodes (:ref:`mimic-mode-ipv6-option`,
#: :ref:`mimic-mode-mh`).
_MIMIC_PADN = {
    'options': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'mh': {'wireshark': 'accept', 'scapy': 'accept'},
    'fid': {},
}  # type: dict[str, dict[str, Verdict]]
