# -*- coding: utf-8 -*-
"""RNA Protocol IE Identifiers
=================================

.. module:: pcapkit.vendor.rna.protocol_ie

This module contains the vendor crawler for **RNA Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.rna.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled RNA specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """RNA protocol IE identifiers, 3GPP TS 25.471."""

    ASN1 = 'RNA'


if __name__ == '__main__':
    ProtocolIE()
