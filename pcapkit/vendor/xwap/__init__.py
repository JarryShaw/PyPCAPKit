# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.xwap.protocol.XwAP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.xwap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.xwap.protocol.XwAP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`XwAP_ProcedureCode <pcapkit.vendor.xwap.procedure_code.ProcedureCode>`
     - XwAP Elementary Procedure Codes [*]_
   * - :class:`XwAP_ProtocolIE <pcapkit.vendor.xwap.protocol_ie.ProtocolIE>`
     - XwAP Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled XwAP specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 36.463
.. [*] 3GPP TS 36.463

"""

from pcapkit.vendor.xwap.procedure_code import ProcedureCode as XwAP_ProcedureCode
from pcapkit.vendor.xwap.protocol_ie import ProtocolIE as XwAP_ProtocolIE

__all__ = ['XwAP_ProcedureCode', 'XwAP_ProtocolIE']
