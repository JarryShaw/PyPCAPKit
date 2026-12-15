# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.f1ap.protocol.F1AP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.f1ap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.f1ap.protocol.F1AP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`F1AP_ProcedureCode <pcapkit.vendor.f1ap.procedure_code.ProcedureCode>`
     - F1AP Elementary Procedure Codes [*]_
   * - :class:`F1AP_ProtocolIE <pcapkit.vendor.f1ap.protocol_ie.ProtocolIE>`
     - F1AP Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled F1AP specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 38.473
.. [*] 3GPP TS 38.473

"""

from pcapkit.vendor.f1ap.procedure_code import ProcedureCode as F1AP_ProcedureCode
from pcapkit.vendor.f1ap.protocol_ie import ProtocolIE as F1AP_ProtocolIE

__all__ = ['F1AP_ProcedureCode', 'F1AP_ProtocolIE']
