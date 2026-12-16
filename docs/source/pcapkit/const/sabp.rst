================================================================================
:class:`~pcapkit.protocols.application.sabp.protocol.SABP` Constant Enumerations
================================================================================

.. module:: pcapkit.const.sabp

.. list-table::

   * - :class:`SABP_ProcedureCode <pcapkit.const.sabp.procedure_code.ProcedureCode>`
     - SABP Elementary Procedure Codes [*]_
   * - :class:`SABP_ProtocolIE <pcapkit.const.sabp.protocol_ie.ProtocolIE>`
     - SABP Protocol IE Identifiers [*]_

Each is generated from |pycrate|_'s compiled SABP specification rather than an
IANA-style registry, as :doc:`ngap` is.

.. versionadded:: 1.12.0

SABP Elementary Procedure Codes
===============================

.. module:: pcapkit.const.sabp.procedure_code

Generated from :class:`pcapkit.vendor.sabp.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.const.sabp.procedure_code.ProcedureCode
   :members:
   :undoc-members:
   :show-inheritance:

SABP Protocol IE Identifiers
============================

.. module:: pcapkit.const.sabp.protocol_ie

Generated from :class:`pcapkit.vendor.sabp.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.const.sabp.protocol_ie.ProtocolIE
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.419
.. [*] 3GPP TS 25.419
