ForCES - Forwarding and Control Element Separation
==================================================

.. module:: pcapkit.protocols.application.forces
.. module:: pcapkit.protocols.application.forces.protocol

:mod:`pcapkit.protocols.application.forces.protocol` contains
:class:`~pcapkit.protocols.application.forces.protocol.ForCES`, which implements an
extractor for the Forwarding and Control Element Separation (ForCES) protocol
[:rfc:`5810`], at SCTP payload protocol identifiers 21, 22 and 23, the high,
medium and low priority channels of its SCTP-based transport mapping layer
[:rfc:`5811`]. Each layer is one message with its TLVs, an LFBselect-TLV read for
its OPER-TLVs and each other TLV's value kept as octets.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.forces.protocol.ForCES
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-forces:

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
   * - ForCES, :class:`~pcapkit.protocols.application.forces.protocol.ForCES`
     - unset
     - an rsvd field other than zero (:rfc:`5810#section-6.1`), an
       AssociationTeardown whose Correlator is not zero
       (:rfc:`5810#section-7.5.3`), and TLV padding that is not zeros
       (:rfc:`5810#section-7.1.8`) warn on a parse and are refused on a
       construction
   * -
     - ``wireshark``
     - each rule is read and built silently, as ``dissect_forces`` checks none
       of them; a top-level TLV other than a REDIRECT-, ASResult-, ASTreason-
       or LFBselect-TLV, and an OPER-TLV of a type after TRCOMP, warn on a
       parse, a rebuild and a construction, and are built, as
       ``dissect_forces`` and ``dissect_operation_tlv`` flag them
       (``forces.tlv.type.unknown``,
       ``forces.lfbselect.tlv.type.operation.type.unsupported``) where
       :rfc:`5810#section-6.2` lets a receiver ignore a TLV it does not know.
       Wireshark binds ForCES to the SCTP ports its preferences set, none by
       default, rather than to the PPIDs (``proto_reg_handoff_forces``,
       :file:`dissectors/packet-forces.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no ForCES dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no ForCES layer: ``_SCTPChunkDataField.m2i``
       finds no binding for the PPID and reads the user data as ``Raw``
       (:file:`scapy/layers/sctp.py`)
   * - ForCES Version and Message Type,
       :class:`~pcapkit.protocols.application.forces.protocol.ForCES`
     - unset
     - a Version other than 1 (:rfc:`5810#section-6.1`) and a Message Type
       :rfc:`5810#appendix-A.1` does not assign are refused, as no format is
       known for either, and SCTP keeps the message as ``Raw``
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_forces``, which reads the octets
       after the common header of any Version and Message Type as TLVs: no RFC
       gives them that format, and the ``Raw`` SCTP keeps holds those octets as
       they are
   * -
     - ``dpkt``
     - as unset, since DPKT has no ForCES dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no ForCES layer
   * - ForCES lengths,
       :class:`~pcapkit.protocols.application.forces.protocol.ForCES`
     - unset
     - a common header Length other than the message's or under the header's
       (:rfc:`5810#section-6.1`), and a TLV or OPER-TLV Length under its Type
       and Length or running past what encloses it (:rfc:`5810#section-6.2`),
       are refused, as nothing more decodes, and SCTP keeps the message as
       ``Raw``
   * -
     - ``wireshark``
     - as unset, as ``dissect_forces`` and ``dissect_operation_tlv`` flag the
       header and OPER-TLV Lengths (``forces.length.bad``,
       ``forces.lfbselect.tlv.type.operation.path.length.bad``). It reads a
       top-level TLV's Length in 32-bit words (``forces.tlv.length.bad``),
       which :rfc:`5810#section-6.2` gives in octets: a departure, as reading
       it so would misplace each TLV after the first. A PATH-DATA and a
       REDIRECT-TLV's value are kept as octets, their data being of the LFB
       model (:rfc:`5812`), so the PATH-DATA-TLV and Redirect Data TLV Lengths
       it flags are not read
   * -
     - ``dpkt``
     - as unset, since DPKT has no ForCES dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no ForCES layer

Header Schemas
--------------

.. module:: pcapkit.protocols.application.forces.schema

.. autoclass:: pcapkit.protocols.application.forces.schema.ForCES
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.forces.data

.. autoclass:: pcapkit.protocols.application.forces.data.ForCES
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.forces.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.forces.data.TLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.forces.data.LFBSelectTLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.forces.data.OperTLV
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.forces.const

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_VERSION

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_TLV_LENGTH

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_ALIGN

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_TYPES
   :no-value:

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_TEARDOWN

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_LFBSELECT

.. autodata:: pcapkit.protocols.application.forces.const.FORCES_FLAGS
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.forces.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.forces.mimic.MIMIC_RULES
   :no-value:

