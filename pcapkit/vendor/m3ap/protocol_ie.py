# -*- coding: utf-8 -*-
"""M3AP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.m3ap.protocol_ie

This module contains the vendor crawler for **M3AP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.m3ap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled M3AP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """M3AP protocol IE identifiers, 3GPP TS 36.444."""

    ASN1 = 'M3AP'


if __name__ == '__main__':
    ProtocolIE()
