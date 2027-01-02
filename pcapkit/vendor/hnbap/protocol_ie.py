# -*- coding: utf-8 -*-
"""HNBAP Protocol IE Identifiers
===================================

.. module:: pcapkit.vendor.hnbap.protocol_ie

This module contains the vendor crawler for **HNBAP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.hnbap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled HNBAP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """HNBAP protocol IE identifiers, 3GPP TS 25.469."""

    ASN1 = 'HNBAP'


if __name__ == '__main__':
    ProtocolIE()
