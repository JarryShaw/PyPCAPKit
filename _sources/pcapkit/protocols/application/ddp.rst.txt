DDP - Direct Data Placement
===========================

.. module:: pcapkit.protocols.application.ddp
.. module:: pcapkit.protocols.application.ddp.protocol

:mod:`pcapkit.protocols.application.ddp.protocol` contains
:class:`~pcapkit.protocols.application.ddp.protocol.DDP`, which implements an
extractor for the Direct Data Placement protocol (DDP) [:rfc:`5041`] over SCTP
[:rfc:`5043`], at SCTP payload protocol identifiers 16, a DDP Segment Chunk, and
17, a DDP Stream Session Control message, and
:class:`~pcapkit.protocols.application.ddp.protocol.DDPContext`, which names a
segment's ULP. A segment's RsvdULP field and ULP Payload are kept as octets, unless
the context names the Remote Direct Memory Access Protocol (RDMAP) [:rfc:`5040`],
whose control fields and headers are then read with the DDP header.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.ddp.protocol.DDP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

Upper Layer Protocol Context
----------------------------

A segment does not name its ULP. Given a
:class:`~pcapkit.protocols.application.ddp.protocol.DDPContext` naming RDMAP, a
segment's RsvdULP field is read as RDMAP's Control Field and Invalidate STag, and
its RDMA Read Request or Terminate Header is read, each checked by
:rfc:`5040`; without one, both are kept as octets:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.ddp.protocol import DDPContext

   extraction = pcapkit.extract('iwarp.pcap', context=DDPContext('RDMAP'))

.. autoclass:: pcapkit.protocols.application.ddp.protocol.DDPContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: ulp

   .. rubric:: Methods

   .. automethod:: protocol

   .. rubric:: Data Models

   .. automethod:: __repr__

.. _mimic-mode-ddp:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - DDP, :class:`~pcapkit.protocols.application.ddp.protocol.DDP`
     - unset
     - a DDP Rsvd field other than zero (:rfc:`5041#section-4.1`), and
       Private Data longer than 512 octets or in a DDP Stream Session Terminate
       (:rfc:`5043#section-5.2.3`), warn on a parse and are refused on a
       construction; so, where a
       :class:`~pcapkit.protocols.application.ddp.protocol.DDPContext` names
       RDMAP, do an RDMAP Rsv field or a Terminate Header Reserved field other
       than zero (:rfc:`5040#section-4.1`, :rfc:`5040#section-4.8`), a Tagged
       flag, Queue Number or Invalidate STag other than its OpCode takes
       (:rfc:`5040#section-4.1`), ULP Payload in an RDMA Read Request or a
       Terminate (:rfc:`5040#section-4.2`), and a Terminate Control Layer, EType
       and Error Code Figure 9 does not list, the LLP's taken as any
       (:rfc:`5040#section-4.8`). RDMAP's rules apply under the context alone,
       as neither SCTP nor DDP names a segment's ULP: the payload protocol
       identifier is DDP's, and the RsvdULP field is the ULP's own
   * -
     - ``wireshark``
     - as unset, since Wireshark binds DDP to no PPID:
       ``proto_register_iwarp_ddp_rdmap`` registers ``dissect_iwarp_ddp_rdmap``
       by name alone, for another dissector to call
       (:file:`dissectors/packet-iwarp-ddp-rdmap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DDP dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DDP layer: ``_SCTPChunkDataField.m2i``
       finds no binding for the PPID and reads the user data as ``Raw``
       (:file:`scapy/layers/sctp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ddp.schema

.. autoclass:: pcapkit.protocols.application.ddp.schema.DDP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.ddp.data

.. autoclass:: pcapkit.protocols.application.ddp.data.DDP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ddp.data.ReadRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ddp.data.Terminate
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.ddp.const

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_SSN_LENGTH

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_CONTROL_LENGTH

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_TAGGED_LENGTH

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_UNTAGGED_LENGTH

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_RSVDULP
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_VERSION

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_FUNCTIONS
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_TERMINATE

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_PRIVATE_DATA

.. autodata:: pcapkit.protocols.application.ddp.const.DDP_ULPS
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_VERSIONS
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_OPCODES
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_TAGGED
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_QUEUES
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_INVALIDATE
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_READ_REQUEST

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_TERMINATE

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_NO_PAYLOAD
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_READ_REQUEST_LENGTH

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_TERMINATE_LENGTH

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_TERMINATE_ERRORS
   :no-value:

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_TERMINATE_LLP

.. autodata:: pcapkit.protocols.application.ddp.const.RDMAP_READ_REQUEST_FIELDS
   :no-value:
