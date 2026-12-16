E2AP - E2 Application Protocol
==============================

.. module:: pcapkit.protocols.application.e2ap
.. module:: pcapkit.protocols.application.e2ap.protocol

:mod:`pcapkit.protocols.application.e2ap.protocol` contains
:class:`~pcapkit.protocols.application.e2ap.protocol.E2AP`, which implements an
extractor for the E2 Application Protocol (E2AP), as specified in O-RAN.WG3.E2AP. It is
a member of the :doc:`AP family <ap>`, whose page gives the decoding, the data models
and the limitations its members share; its procedure codes and protocol IE IDs resolve
to :class:`~pcapkit.const.e2ap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.e2ap.protocol_ie.ProtocolIE`.

E2AP is the interface between a near-real-time RAN Intelligent Controller and an E2
node, over E2. IANA registers PPIDs 70, 71 and 72 to the O-RAN Alliance, as E2-CP,
O-RAN D2 and E2-DU
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.E2_CP`,
:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.O_RAN_D2`
and
:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.E2_DU`),
and Wireshark's E2AP dissector reads all three, naming 71 E2-UP, so
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches each to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.e2ap.protocol.E2AP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
