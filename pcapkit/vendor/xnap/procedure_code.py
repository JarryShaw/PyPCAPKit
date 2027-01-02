# -*- coding: utf-8 -*-
"""XnAP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.xnap.procedure_code

This module contains the vendor crawler for **XnAP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.xnap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled XnAP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """XnAP elementary procedure codes, 3GPP TS 38.423."""

    ASN1 = 'XnAP'


if __name__ == '__main__':
    ProcedureCode()
