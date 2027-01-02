# -*- coding: utf-8 -*-
"""S1AP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.s1ap.protocol_ie

This module contains the vendor crawler for **S1AP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.s1ap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled S1AP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """S1AP protocol IE identifiers, 3GPP TS 36.413."""

    ASN1 = 'S1AP'


if __name__ == '__main__':
    ProtocolIE()
