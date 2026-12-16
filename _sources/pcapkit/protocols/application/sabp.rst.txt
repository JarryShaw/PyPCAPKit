SABP - Service Area Broadcast Protocol
======================================

.. module:: pcapkit.protocols.application.sabp
.. module:: pcapkit.protocols.application.sabp.protocol

:mod:`pcapkit.protocols.application.sabp.protocol` contains
:class:`~pcapkit.protocols.application.sabp.protocol.SABP`, which implements an
extractor for the Service Area Broadcast Protocol (SABP), as specified in 3GPP TS
25.419. It is a member of the :doc:`AP family <ap>`, whose page gives the decoding, the
data models and the limitations its members share; its procedure codes and protocol IE
IDs resolve to :class:`~pcapkit.const.sabp.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.sabp.protocol_ie.ProtocolIE`.

SABP carries cell broadcast messages between the cell broadcast centre and an RNC, over
Iu-BC. :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 31
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.Service_Area_Broadcast_Protocol`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.sabp.protocol.SABP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
