============================================================================
:class:`~pcapkit.protocols.application.hnbap.protocol.HNBAP` Vendor Crawlers
============================================================================

.. module:: pcapkit.vendor.hnbap

.. list-table::

   * - :class:`HNBAP_ProcedureCode <pcapkit.vendor.hnbap.procedure_code.ProcedureCode>`
     - HNBAP Elementary Procedure Codes [*]_
   * - :class:`HNBAP_ProtocolIE <pcapkit.vendor.hnbap.protocol_ie.ProtocolIE>`
     - HNBAP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled HNBAP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

HNBAP Elementary Procedure Codes
================================

.. module:: pcapkit.vendor.hnbap.procedure_code

Generates :class:`pcapkit.const.hnbap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.hnbap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

HNBAP Protocol IE Identifiers
=============================

.. module:: pcapkit.vendor.hnbap.protocol_ie

Generates :class:`pcapkit.const.hnbap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.hnbap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.469
.. [*] 3GPP TS 25.469
