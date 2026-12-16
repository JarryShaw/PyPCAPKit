# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.s1ap.protocol.S1AP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.s1ap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.s1ap.protocol.S1AP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`S1AP_ProcedureCode <pcapkit.vendor.s1ap.procedure_code.ProcedureCode>`
     - S1AP Elementary Procedure Codes [*]_
   * - :class:`S1AP_ProtocolIE <pcapkit.vendor.s1ap.protocol_ie.ProtocolIE>`
     - S1AP Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled S1AP specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 36.413
.. [*] 3GPP TS 36.413

"""

from pcapkit.vendor.s1ap.procedure_code import ProcedureCode as S1AP_ProcedureCode
from pcapkit.vendor.s1ap.protocol_ie import ProtocolIE as S1AP_ProtocolIE

__all__ = ['S1AP_ProcedureCode', 'S1AP_ProtocolIE']
