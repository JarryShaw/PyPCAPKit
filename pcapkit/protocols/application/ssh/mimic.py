# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SSH
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SSH, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.protocols.application.ssh.const import _WIRESHARK_PACKET_LENGTH_MAX
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine (:ref:`mimic-mode-ssh`). Wireshark's
#: ``ssh_dissect_protocol`` and ``ssh_dissect_key_exchange``
#: (:file:`dissectors/packet-ssh.c`) and Scapy's ``SSHVersionExchange`` and
#: ``SSH`` (:file:`scapy/layers/ssh.py`) read silently a layer breaking a rule,
#: and Wireshark flags an overly large packet length. DPKT does not dissect SSH.
MIMIC_RULES = RuleSet(
    Rule('ssh', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A length RFC 4253 allows and Wireshark flags, warned of and built (#3354).
    Rule('packet_length', MimicEngine.WIRESHARK, Verdict.FLAG,
         when=lambda length: length >= _WIRESHARK_PACKET_LENGTH_MAX),
)
