NBAP - Node B Application Part
==============================

.. module:: pcapkit.protocols.application.nbap
.. module:: pcapkit.protocols.application.nbap.protocol

:mod:`pcapkit.protocols.application.nbap.protocol` contains
:class:`~pcapkit.protocols.application.nbap.protocol.NBAP`, which implements an
extractor for the Node B Application Part (NBAP), as specified in 3GPP TS 25.433. It
is a member of the :doc:`AP family <ap>`, whose page gives the decoding and the
limitations its members share; its procedure codes and protocol IE IDs resolve to
:class:`~pcapkit.const.nbap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.nbap.protocol_ie.ProtocolIE`.

NBAP is the control plane between an RNC and a Node B, over Iub.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 25
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.NBAP`)
to it.

Its PDU is the family's with more in each alternative: a procedure ID pairing the
procedure code with a DD mode, a message discriminator and a transaction ID, and a
fourth alternative, ``outcome``. So it has its own :class:`PDUKind`, its own
enumerations of those fields, and its own data model,
:class:`~pcapkit.protocols.application.nbap.data.NBAP`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.nbap.protocol.NBAP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: make

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _make_ddmode
   .. automethod:: _read_pdu

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.nbap.protocol.PDUKind
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.nbap.protocol.DDMode
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.nbap.protocol.MessageDiscriminator
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.nbap.data

.. autoclass:: pcapkit.protocols.application.nbap.data.NBAP
   :members:
   :show-inheritance:
