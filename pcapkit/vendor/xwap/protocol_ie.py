# -*- coding: utf-8 -*-
"""XwAP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.xwap.protocol_ie

This module contains the vendor crawler for **XwAP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.xwap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled XwAP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """XwAP protocol IE identifiers, 3GPP TS 36.463."""

    ASN1 = 'XwAP'


if __name__ == '__main__':
    ProtocolIE()
