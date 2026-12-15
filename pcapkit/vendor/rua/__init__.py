# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.rua.protocol.RUA` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.rua

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.rua.protocol.RUA` implementations. Available
enumerations include:

.. list-table::

   * - :class:`RUA_ProcedureCode <pcapkit.vendor.rua.procedure_code.ProcedureCode>`
     - RUA Elementary Procedure Codes [*]_
   * - :class:`RUA_ProtocolIE <pcapkit.vendor.rua.protocol_ie.ProtocolIE>`
     - RUA Protocol IE Identifiers [*]_

Each is sourced from |pycrate|_'s compiled RUA specification rather than a
network registry, as :mod:`pcapkit.vendor.ngap` is.

.. [*] 3GPP TS 25.468
.. [*] 3GPP TS 25.468

"""

from pcapkit.vendor.rua.procedure_code import ProcedureCode as RUA_ProcedureCode
from pcapkit.vendor.rua.protocol_ie import ProtocolIE as RUA_ProtocolIE

__all__ = ['RUA_ProcedureCode', 'RUA_ProtocolIE']
