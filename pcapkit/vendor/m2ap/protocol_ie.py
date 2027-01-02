# -*- coding: utf-8 -*-
"""M2AP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.m2ap.protocol_ie

This module contains the vendor crawler for **M2AP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.m2ap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled M2AP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """M2AP protocol IE identifiers, 3GPP TS 36.443."""

    ASN1 = 'M2AP'


if __name__ == '__main__':
    ProtocolIE()
