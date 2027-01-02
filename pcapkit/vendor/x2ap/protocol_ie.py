# -*- coding: utf-8 -*-
"""X2AP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.x2ap.protocol_ie

This module contains the vendor crawler for **X2AP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.x2ap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled X2AP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """X2AP protocol IE identifiers, 3GPP TS 36.423."""

    ASN1 = 'X2AP'


if __name__ == '__main__':
    ProtocolIE()
