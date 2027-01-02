# -*- coding: utf-8 -*-
"""Mimic Mode Tables for DNS
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for DNS, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.corekit.const.domain_name import NAME_LIMIT
from pcapkit.corekit.schema.domain_name import name_length
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


def _dpkt_name_length(size: int) -> bool:
    """Whether DPKT reads a domain name over the 255 octets of :rfc:`1035#section-2.3.4`.

    Args:
        size: The name's octets, as
            :func:`~pcapkit.corekit.schema.domain_name.name_length` measures them.

    Returns:
        Whether it is 256; DPKT refuses more, as ``unpack_name`` refuses a name
        once its labels and their length octets pass 255, the root's zero octet
        uncounted.

    """
    return size == NAME_LIMIT + 1


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, and
#: :ref:`mimic-mode-dns` lists (:issue:`4198`).
MIMIC_RULES = RuleSet(
    Rule('name_pointer', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('name_pointer', MimicEngine.DPKT, Verdict.REFUSE),
    Rule('name_length', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('name_length', MimicEngine.DPKT, Verdict.ACCEPT, when=_dpkt_name_length),
    Rule('name_length', MimicEngine.DPKT, Verdict.REFUSE),
    # A name ``expand_dns_name`` reads, which takes a pointer to 4 octets past its own first octet
    # as looping, and shows no text for that name nor for one over 255 octets.
    Rule('name_text', MimicEngine.WIRESHARK, Verdict.EXPAND),
)
