# -*- coding: utf-8 -*-
"""E1AP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.e1ap.protocol_ie

This module contains the vendor crawler for **E1AP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.e1ap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled E1AP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """E1AP protocol IE identifiers, 3GPP TS 38.463."""

    ASN1 = 'E1AP'


if __name__ == '__main__':
    ProtocolIE()
