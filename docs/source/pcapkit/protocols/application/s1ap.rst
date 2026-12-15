S1AP - S1 Application Protocol
==============================

.. module:: pcapkit.protocols.application.s1ap
.. module:: pcapkit.protocols.application.s1ap.protocol

:mod:`pcapkit.protocols.application.s1ap.protocol` contains
:class:`~pcapkit.protocols.application.s1ap.protocol.S1AP`, which implements an
extractor for the S1 Application Protocol (S1AP), as specified in 3GPP TS 36.413. It is
a member of the :doc:`AP family <ap>`, whose page gives the decoding, the data models
and the limitations its members share; its procedure codes and protocol IE IDs resolve
to :class:`~pcapkit.const.s1ap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.s1ap.protocol_ie.ProtocolIE`.

S1AP is the control plane between an E-UTRAN eNB and the MME of the Evolved Packet Core,
over S1. :attr:`SCTP.__proto__
<pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` dispatches PPID 18
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.S1_Application_Protocol`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.s1ap.protocol.S1AP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
