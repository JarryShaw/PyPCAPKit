==========================================================================
:class:`~pcapkit.protocols.application.nbap.protocol.NBAP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.nbap

.. list-table::

   * - :class:`NBAP_ProcedureCode <pcapkit.vendor.nbap.procedure_code.ProcedureCode>`
     - NBAP Elementary Procedure Codes [*]_
   * - :class:`NBAP_ProtocolIE <pcapkit.vendor.nbap.protocol_ie.ProtocolIE>`
     - NBAP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled NBAP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

NBAP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.nbap.procedure_code

Generates :class:`pcapkit.const.nbap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.nbap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

NBAP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.nbap.protocol_ie

Generates :class:`pcapkit.const.nbap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.nbap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.433
.. [*] 3GPP TS 25.433
