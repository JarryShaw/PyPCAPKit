# -*- coding: utf-8 -*-
"""constants for IPv6 extension headers

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing_extensions import Literal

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

#: Each site's verdicts, by engine, on an option HOPOPT and IPv6-Opts read on. The
#: sites are a TaggerID whose TidLen its type rules out (``'tid_len'``), as Wireshark's
#: ``dissect_opt_smf_dpd`` reads it as octets, and an MPL seed of S 0 behind
#: IPv4 (``'seed'``), whose comment Wireshark adds over any carrier
#: (:ref:`mimic-mode-ipv6-option`).
_MIMIC_OPTIONS = {
    'tid_len': {'wireshark': 'accept'},
    'seed': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Literal['accept']]]

#: Each site's verdicts, by engine, on an IPv6 extension header read behind a
#: version other than 6, as IPv4, which Wireshark alone reads (:issue:`3968`).
_MIMIC_VERSION = {
    'ipv6_ext': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]
