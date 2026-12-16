XwAP - Xw Application Protocol
==============================

.. module:: pcapkit.protocols.application.xwap
.. module:: pcapkit.protocols.application.xwap.protocol

:mod:`pcapkit.protocols.application.xwap.protocol` contains
:class:`~pcapkit.protocols.application.xwap.protocol.XwAP`, which implements an
extractor for the Xw Application Protocol (XwAP), as specified in 3GPP TS 36.463. It is
a member of the :doc:`AP family <ap>`, whose page gives the decoding, the data models
and the limitations its members share; its procedure codes and protocol IE IDs resolve
to :class:`~pcapkit.const.xwap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.xwap.protocol_ie.ProtocolIE`.

XwAP is the control plane between an eNB and a WLAN termination, over Xw.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 58
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_XwAP`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.xwap.protocol.XwAP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
