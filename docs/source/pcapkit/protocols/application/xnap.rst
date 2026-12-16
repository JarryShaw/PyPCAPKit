XnAP - Xn Application Protocol
==============================

.. module:: pcapkit.protocols.application.xnap
.. module:: pcapkit.protocols.application.xnap.protocol

:mod:`pcapkit.protocols.application.xnap.protocol` contains
:class:`~pcapkit.protocols.application.xnap.protocol.XnAP`, which implements an
extractor for the Xn Application Protocol (XnAP), as specified in 3GPP TS 38.423. It is
a member of the :doc:`AP family <ap>`, whose page gives the decoding, the data models
and the limitations its members share; its procedure codes and protocol IE IDs resolve
to :class:`~pcapkit.const.xnap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.xnap.protocol_ie.ProtocolIE`.

XnAP is the control plane between two NG-RAN nodes, over Xn. :attr:`SCTP.__proto__
<pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` dispatches PPID 61
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_Xn_Application_Protocol`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.xnap.protocol.XnAP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
