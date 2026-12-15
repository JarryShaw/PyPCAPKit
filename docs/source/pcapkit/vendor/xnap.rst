==========================================================================
:class:`~pcapkit.protocols.application.xnap.protocol.XnAP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.xnap

.. list-table::

   * - :class:`XnAP_ProcedureCode <pcapkit.vendor.xnap.procedure_code.ProcedureCode>`
     - XnAP Elementary Procedure Codes [*]_
   * - :class:`XnAP_ProtocolIE <pcapkit.vendor.xnap.protocol_ie.ProtocolIE>`
     - XnAP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled XnAP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

XnAP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.xnap.procedure_code

Generates :class:`pcapkit.const.xnap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.xnap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

XnAP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.xnap.protocol_ie

Generates :class:`pcapkit.const.xnap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.xnap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 38.423
.. [*] 3GPP TS 38.423
