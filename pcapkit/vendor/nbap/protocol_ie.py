# -*- coding: utf-8 -*-
"""NBAP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.nbap.protocol_ie

This module contains the vendor crawler for **NBAP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.nbap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled NBAP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """NBAP protocol IE identifiers, 3GPP TS 25.433."""

    ASN1 = 'NBAP'


if __name__ == '__main__':
    ProtocolIE()
