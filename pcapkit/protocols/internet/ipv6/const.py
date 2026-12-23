# -*- coding: utf-8 -*-
"""constants for IPv6 protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = []  # type: list[str]

#: Each site's verdicts, by engine. The sites are an error :rfc:`2675#section-3`
#: has a receiver detect (``'jumbogram'``), which Wireshark's ``dissect_ipv6``,
#: ``dissect_opt_jumbo`` and ``dissect_fraghdr`` flag, and DPKT's
#: ``IP6.unpack`` and Scapy's ``IPv6.extract_padding`` check none of; and a
#: Payload Length of 0 beside a Next Header but 0 or 59 (``'empty'``), which
#: :rfc:`8200#section-3` allows and Wireshark flags (:ref:`mimic-mode-ipv6`).
_MIMIC_RULES = {
    'jumbogram': {'dpkt': 'accept', 'scapy': 'accept'},
    'empty': {'wireshark': 'flag'},
}  # type: dict[str, dict[str, Verdict]]
