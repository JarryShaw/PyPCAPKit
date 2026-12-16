========================================================================
:class:`~pcapkit.protocols.application.rua.protocol.RUA` Vendor Crawlers
========================================================================

.. module:: pcapkit.vendor.rua

.. list-table::

   * - :class:`RUA_ProcedureCode <pcapkit.vendor.rua.procedure_code.ProcedureCode>`
     - RUA Elementary Procedure Codes [*]_
   * - :class:`RUA_ProtocolIE <pcapkit.vendor.rua.protocol_ie.ProtocolIE>`
     - RUA Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled RUA
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

RUA Elementary Procedure Codes
==============================

.. module:: pcapkit.vendor.rua.procedure_code

Generates :class:`pcapkit.const.rua.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.rua.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

RUA Protocol IE Identifiers
===========================

.. module:: pcapkit.vendor.rua.protocol_ie

Generates :class:`pcapkit.const.rua.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.rua.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.468
.. [*] 3GPP TS 25.468
