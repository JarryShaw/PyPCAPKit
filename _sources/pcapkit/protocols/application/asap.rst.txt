ASAP - Aggregate Server Access Protocol
=======================================

.. module:: pcapkit.protocols.application.asap
.. module:: pcapkit.protocols.application.asap.protocol

:mod:`pcapkit.protocols.application.asap.protocol` contains
:class:`~pcapkit.protocols.application.asap.protocol.ASAP`, which implements an
extractor for the Aggregate Server Access Protocol (ASAP) [:rfc:`5352`], at SCTP
payload protocol identifier 11, a member of the
:class:`RSerPool <pcapkit.protocols.application.rserpool.protocol.RSerPool>` family.
Each layer is one message with its parameters, which the family base reads; an
Operation Error's causes keep their Cause-Specific Information as octets, including
the whole TLV some carry, as no superset of a cause's own format is decoded.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.asap.protocol.ASAP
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

.. _mimic-mode-asap:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`, besides those the
:ref:`family base <mimic-mode-rserpool>` lists.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - ASAP, :class:`~pcapkit.protocols.application.asap.protocol.ASAP`
     - unset
     - a flag its Message Type does not define (:rfc:`5354#section-4`), and an
       ASAP_SERVER_ANNOUNCE holding other than SCTP and TCP Transport
       parameters (:rfc:`5352#section-2.2.10`), warn on a parse and are refused
       on a construction
   * -
     - ``wireshark``
     - each rule is read and built silently, as ``dissect_asap_message``
       checks neither (:file:`dissectors/packet-asap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no ASAP dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no ASAP layer: ``_SCTPChunkDataField.m2i``
       finds no binding for the PPID and reads the user data as ``Raw``
       (:file:`scapy/layers/sctp.py`)
   * - ASAP Message Type,
       :class:`~pcapkit.protocols.application.asap.protocol.ASAP`
     - unset
     - a Message Type :rfc:`5352#section-2.2` does not define is refused, as it
       has no format to read, and SCTP keeps the message as ``Raw``
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_asap_message``, which reads the
       octets after the header of any type as parameters
       (:file:`dissectors/packet-asap.c`): no RFC gives such a type that
       format, and the ``Raw`` SCTP keeps holds those octets as they are
   * -
     - ``dpkt``
     - as unset, since DPKT has no ASAP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no ASAP layer

Header Schemas
--------------

.. module:: pcapkit.protocols.application.asap.schema

.. autoclass:: pcapkit.protocols.application.asap.schema.ASAP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.asap.data

.. autoclass:: pcapkit.protocols.application.asap.data.ASAP
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.asap.const

.. autodata:: pcapkit.protocols.application.asap.const.ASAP_TYPES
   :no-value:

.. autodata:: pcapkit.protocols.application.asap.const.ASAP_FLAGS
   :no-value:

.. autodata:: pcapkit.protocols.application.asap.const.ASAP_SERVER_ID
   :no-value:

.. autodata:: pcapkit.protocols.application.asap.const.ASAP_ANNOUNCE_TRANSPORTS
   :no-value:
