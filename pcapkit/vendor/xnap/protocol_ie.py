# -*- coding: utf-8 -*-
"""XnAP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.xnap.protocol_ie

This module contains the vendor crawler for **XnAP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.xnap.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled XnAP specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """XnAP protocol IE identifiers, 3GPP TS 38.423."""

    ASN1 = 'XnAP'


if __name__ == '__main__':
    ProtocolIE()
