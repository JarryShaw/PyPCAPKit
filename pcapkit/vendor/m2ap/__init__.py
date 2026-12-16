# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.m2ap.protocol.M2AP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.m2ap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.m2ap.protocol.M2AP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`M2AP_ProcedureCode <pcapkit.vendor.m2ap.procedure_code.ProcedureCode>`
     - M2AP Elementary Procedure Codes [*]_
   * - :class:`M2AP_ProtocolIE <pcapkit.vendor.m2ap.protocol_ie.ProtocolIE>`
     - M2AP Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled M2AP specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 36.443
.. [*] 3GPP TS 36.443

"""

from pcapkit.vendor.m2ap.procedure_code import ProcedureCode as M2AP_ProcedureCode
from pcapkit.vendor.m2ap.protocol_ie import ProtocolIE as M2AP_ProtocolIE

__all__ = ['M2AP_ProcedureCode', 'M2AP_ProtocolIE']
