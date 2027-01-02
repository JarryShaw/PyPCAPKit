# -*- coding: utf-8 -*-
"""E2AP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.e2ap.protocol_ie

This module contains the vendor crawler for **E2AP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.e2ap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled E2AP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """E2AP protocol IE identifiers, O-RAN.WG3.E2AP."""

    ASN1 = 'E2AP'


if __name__ == '__main__':
    ProtocolIE()
