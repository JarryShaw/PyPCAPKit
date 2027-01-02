# -*- coding: utf-8 -*-
"""RUA Protocol IE Identifiers
=================================

.. module:: pcapkit.vendor.rua.protocol_ie

This module contains the vendor crawler for **RUA Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.rua.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled RUA specification, as
:mod:`pcapkit.vendor.ngap.protocol_ie` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """RUA protocol IE identifiers, 3GPP TS 25.468."""

    ASN1 = 'RUA'


if __name__ == '__main__':
    ProtocolIE()
