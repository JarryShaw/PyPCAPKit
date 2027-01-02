# -*- coding: utf-8 -*-
"""XwAP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.xwap.procedure_code

This module contains the vendor crawler for **XwAP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.xwap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled XwAP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """XwAP elementary procedure codes, 3GPP TS 36.463."""

    ASN1 = 'XwAP'


if __name__ == '__main__':
    ProcedureCode()
