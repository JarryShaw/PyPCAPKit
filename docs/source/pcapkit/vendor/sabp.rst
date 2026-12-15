==========================================================================
:class:`~pcapkit.protocols.application.sabp.protocol.SABP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.sabp

.. list-table::

   * - :class:`SABP_ProcedureCode <pcapkit.vendor.sabp.procedure_code.ProcedureCode>`
     - SABP Elementary Procedure Codes [*]_
   * - :class:`SABP_ProtocolIE <pcapkit.vendor.sabp.protocol_ie.ProtocolIE>`
     - SABP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled SABP
specification, as the crawlers of :doc:`ngap` do, which they subclass, save that
SABP's constants are bare ``INTEGER`` values, tagged with no type, so
:func:`~pcapkit.vendor.sabp.procedure_code.partition` tells them apart.

.. versionadded:: 1.12.0

SABP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.sabp.procedure_code

Generates :class:`pcapkit.const.sabp.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.sabp.procedure_code.ProcedureCode
   :members: ASN1, _request
   :show-inheritance:

.. autofunction:: pcapkit.vendor.sabp.procedure_code.partition

SABP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.sabp.protocol_ie

Generates :class:`pcapkit.const.sabp.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.sabp.protocol_ie.ProtocolIE
   :members: ASN1, _request
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.419
.. [*] 3GPP TS 25.419
