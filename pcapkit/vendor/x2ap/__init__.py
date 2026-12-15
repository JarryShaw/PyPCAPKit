# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.x2ap.protocol.X2AP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.x2ap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.x2ap.protocol.X2AP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`X2AP_ProcedureCode <pcapkit.vendor.x2ap.procedure_code.ProcedureCode>`
     - X2AP Elementary Procedure Codes [*]_
   * - :class:`X2AP_ProtocolIE <pcapkit.vendor.x2ap.protocol_ie.ProtocolIE>`
     - X2AP Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled X2AP specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 36.423
.. [*] 3GPP TS 36.423

"""

from pcapkit.vendor.x2ap.procedure_code import ProcedureCode as X2AP_ProcedureCode
from pcapkit.vendor.x2ap.protocol_ie import ProtocolIE as X2AP_ProtocolIE

__all__ = ['X2AP_ProcedureCode', 'X2AP_ProtocolIE']
