================================================================================
:class:`~pcapkit.protocols.application.nbap.protocol.NBAP` Constant Enumerations
================================================================================

.. module:: pcapkit.const.nbap

.. list-table::

   * - :class:`NBAP_ProcedureCode <pcapkit.const.nbap.procedure_code.ProcedureCode>`
     - NBAP Elementary Procedure Codes [*]_
   * - :class:`NBAP_ProtocolIE <pcapkit.const.nbap.protocol_ie.ProtocolIE>`
     - NBAP Protocol IE Identifiers [*]_

Each is generated from |pycrate|_'s compiled NBAP specification rather than an
IANA-style registry, as :doc:`ngap` is.

.. versionadded:: 1.12.0

NBAP Elementary Procedure Codes
===============================

.. module:: pcapkit.const.nbap.procedure_code

Generated from :class:`pcapkit.vendor.nbap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.const.nbap.procedure_code.ProcedureCode
   :members:
   :undoc-members:
   :show-inheritance:

NBAP Protocol IE Identifiers
============================

.. module:: pcapkit.const.nbap.protocol_ie

Generated from :class:`pcapkit.vendor.nbap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.const.nbap.protocol_ie.ProtocolIE
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.433
.. [*] 3GPP TS 25.433
