# -*- coding: utf-8 -*-
"""SABP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.sabp.procedure_code

This module contains the vendor crawler for **SABP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.sabp.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled SABP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's, save that SABP's
constants are bare ``INTEGER`` values, tagged with no type: see
:func:`partition`.

"""
from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ProcedureCode']


def partition(crawler: Any) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    """Split SABP's ``id-`` constants into procedure codes and protocol IE IDs.

    3GPP TS 25.419 declares both as bare ``INTEGER`` values, so an ``id-``
    constant is a procedure code where an elementary procedure of
    ``SABP-PDU-Descriptions`` bears its name, ``id-Write-Replace`` for
    ``write-Replace``, and a protocol IE ID otherwise.

    Args:
        crawler: The crawler asking, for the error message.

    Returns:
        The ``(python_identifier, value)`` pairs of each, ascending by value.

    Raises:
        ImportError: If the optional ``pycrate`` dependency is not installed.

    """
    try:
        compiled = importlib.import_module('pycrate_asn1dir.SABP')
    except ImportError as error:
        raise ImportError(
            f"{crawler.__module__} needs the optional 'pycrate' dependency installed "
            f"to source SABP's {crawler.TYPE} assignments from "
            'pycrate_asn1dir.SABP (pip install pypcapkit[asn1]); see '
            'GitHub issue #880') from error

    procedure = ('SABP-PDU-Descriptions', 'SABP-ELEMENTARY-PROCEDURE')
    names = {obj._name.lower() for obj in compiled.SABP_PDU_Descriptions._all_  # pylint: disable=protected-access
             if obj.TYPE == 'CLASS' and obj._typeref is not None  # pylint: disable=protected-access
             and obj._typeref.called == procedure}  # pylint: disable=protected-access

    procedures, ies = [], []  # type: list[tuple[str, int]], list[tuple[str, int]]
    for obj in compiled.SABP_Constants._all_:  # pylint: disable=protected-access
        raw_name = obj._name  # pylint: disable=protected-access
        if not raw_name.startswith('id-'):
            continue
        entry = (raw_name[3:].replace('-', '_'), obj._val)  # pylint: disable=protected-access
        (procedures if raw_name[3:].lower() in names else ies).append(entry)
    return (sorted(procedures, key=lambda entry: entry[1]),
            sorted(ies, key=lambda entry: entry[1]))


class ProcedureCode(NGAP_ProcedureCode):
    """SABP elementary procedure codes, 3GPP TS 25.419."""

    ASN1 = 'SABP'

    def _request(self) -> list[tuple[str, int]]:  # type: ignore[override]
        """Read the assignment from |pycrate|_'s compiled SABP specification.

        Returns:
            The procedure codes :func:`partition` reads.

        Raises:
            ImportError: If the optional ``pycrate`` dependency is not
                installed.

        """
        return partition(self)[0]


if __name__ == '__main__':
    ProcedureCode()
