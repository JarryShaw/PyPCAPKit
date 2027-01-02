# -*- coding: utf-8 -*-
"""SABP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.sabp.protocol_ie

This module contains the vendor crawler for **SABP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.sabp.protocol_ie.ProtocolIE`. It reads the assignment from
|pycrate|_'s compiled SABP specification through
:func:`pcapkit.vendor.sabp.procedure_code.partition`.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.protocol_ie import ProtocolIE as NGAP_ProtocolIE
from pcapkit.vendor.sabp.procedure_code import partition

__all__ = ['ProtocolIE']


class ProtocolIE(NGAP_ProtocolIE):
    """SABP protocol IE identifiers, 3GPP TS 25.419."""

    ASN1 = 'SABP'

    def _request(self) -> list[tuple[str, int]]:  # type: ignore[override]
        """Read the assignment from |pycrate|_'s compiled SABP specification.

        Returns:
            The protocol IE IDs :func:`~pcapkit.vendor.sabp.procedure_code.partition`
            reads.

        Raises:
            ImportError: If the optional ``pycrate`` dependency is not
                installed.

        """
        return partition(self)[1]


if __name__ == '__main__':
    ProtocolIE()
