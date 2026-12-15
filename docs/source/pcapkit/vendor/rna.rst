========================================================================
:class:`~pcapkit.protocols.application.rna.protocol.RNA` Vendor Crawlers
========================================================================

.. module:: pcapkit.vendor.rna

.. list-table::

   * - :class:`RNA_ProcedureCode <pcapkit.vendor.rna.procedure_code.ProcedureCode>`
     - RNA Elementary Procedure Codes [*]_
   * - :class:`RNA_ProtocolIE <pcapkit.vendor.rna.protocol_ie.ProtocolIE>`
     - RNA Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled RNA
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

RNA Elementary Procedure Codes
==============================

.. module:: pcapkit.vendor.rna.procedure_code

Generates :class:`pcapkit.const.rna.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.rna.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

RNA Protocol IE Identifiers
===========================

.. module:: pcapkit.vendor.rna.protocol_ie

Generates :class:`pcapkit.const.rna.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.rna.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.471
.. [*] 3GPP TS 25.471
