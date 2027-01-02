# -*- coding: utf-8 -*-
"""F1AP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.f1ap.protocol_ie

This module contains the vendor crawler for **F1AP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.f1ap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled F1AP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """F1AP protocol IE identifiers, 3GPP TS 38.473."""

    ASN1 = 'F1AP'


if __name__ == '__main__':
    ProtocolIE()
