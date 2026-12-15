# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.e1ap.protocol.E1AP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.e1ap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.e1ap.protocol.E1AP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`E1AP_ProcedureCode <pcapkit.vendor.e1ap.procedure_code.ProcedureCode>`
     - E1AP Elementary Procedure Codes [*]_
   * - :class:`E1AP_ProtocolIE <pcapkit.vendor.e1ap.protocol_ie.ProtocolIE>`
     - E1AP Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled E1AP specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 38.463
.. [*] 3GPP TS 38.463

"""

from pcapkit.vendor.e1ap.procedure_code import ProcedureCode as E1AP_ProcedureCode
from pcapkit.vendor.e1ap.protocol_ie import ProtocolIE as E1AP_ProtocolIE

__all__ = ['E1AP_ProcedureCode', 'E1AP_ProtocolIE']
