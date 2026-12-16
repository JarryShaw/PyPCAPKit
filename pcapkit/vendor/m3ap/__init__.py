# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.m3ap.protocol.M3AP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.m3ap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.m3ap.protocol.M3AP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`M3AP_ProcedureCode <pcapkit.vendor.m3ap.procedure_code.ProcedureCode>`
     - M3AP Elementary Procedure Codes [*]_
   * - :class:`M3AP_ProtocolIE <pcapkit.vendor.m3ap.protocol_ie.ProtocolIE>`
     - M3AP Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled M3AP specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 36.444
.. [*] 3GPP TS 36.444

"""

from pcapkit.vendor.m3ap.procedure_code import ProcedureCode as M3AP_ProcedureCode
from pcapkit.vendor.m3ap.protocol_ie import ProtocolIE as M3AP_ProtocolIE

__all__ = ['M3AP_ProcedureCode', 'M3AP_ProtocolIE']
