# -*- coding: utf-8 -*-
"""Mimic Mode Tables for ESP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for ESP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads;
those it shares with AH are :mod:`pcapkit.protocols.internet.ipsec.mimic`'s.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.esp.cipher import Cipher
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


def _wireshark_esn(high: int, first: int, seq: int) -> int:
    """The full sequence number of a packet, as Wireshark's ``dissect_esp`` works it out.

    Args:
        high: The SA's "ESN High Bits", ``seqh``.
        first: Sequence Number field of the first packet under the packet's SPI
            to authenticate, or 0 before one has.
        seq: Sequence Number field of the packet, ``Seql``.

    Returns:
        ``high`` moved by at most one subspace against ``first``, modulo
        ``2**32``, ahead of ``seq``, for :meth:`SecurityAssociation.extend
        <pcapkit.protocols.internet.esp.protocol.SecurityAssociation.extend>`
        (:issue:`3229`).

    """
    # NOTE: Wireshark's window of 0x8000 is fixed, whatever ``window`` is.
    if first >= 0x8000:
        high = high + 1 if seq < first - 0x8000 else high
    elif first:
        high = high - 1 if seq >= first - 0x8000 + 0x100000000 else high
    return ((high % 0x100000000) << 32) | seq


#: Each site's verdicts, by engine, on what an ESP Security Association works
#: out for a packet, as ``dissect_esp`` in Wireshark's
#: :file:`epan/dissectors/packet-ipsec.c` does (:ref:`mimic-mode-esp`).
MIMIC_RULES = RuleSet(
    # The high-order bits of an Extended Sequence Number, moved by at most one subspace against the
    # first packet under the same SPI to authenticate (#3229).
    Rule('esn_window', MimicEngine.WIRESHARK, Verdict.FIXED),
    # The first packet under an SPI to authenticate, which those bits move against (#3229).
    Rule('first_valid', MimicEngine.WIRESHARK, Verdict.RECORDED),
    # An ``ENCR_AES_GCM_16_IIV`` suite, which Wireshark authenticates as ``NULL`` (#3262).
    Rule('aead_integrity', MimicEngine.WIRESHARK, Verdict.NONE,
         when=lambda encryption: encryption is Cipher.ENCR_AES_GCM_16_IIV),
    # An implicit IV's nonce, whose octets 4 to 7 Wireshark zeroes ahead of the Sequence Number field,
    # whatever the SA's ``sn_upper`` (#3253).
    Rule('iiv_nonce', MimicEngine.WIRESHARK, Verdict.ZEROED, when=lambda encryption: encryption in (
        Cipher.ENCR_AES_GCM_16_IIV, Cipher.ENCR_CHACHA20_POLY1305_IIV)),
)
