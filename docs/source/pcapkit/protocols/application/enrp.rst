ENRP - Endpoint Handlespace Redundancy Protocol
===============================================

.. module:: pcapkit.protocols.application.enrp
.. module:: pcapkit.protocols.application.enrp.protocol

:mod:`pcapkit.protocols.application.enrp.protocol` contains
:class:`~pcapkit.protocols.application.enrp.protocol.ENRP`, which implements an
extractor for the Endpoint Handlespace Redundancy Protocol (ENRP) [:rfc:`5353`], at
SCTP payload protocol identifier 12, a member of the
:class:`RSerPool <pcapkit.protocols.application.rserpool.protocol.RSerPool>` family.
Each layer is one message with its parameters, which the family base reads; an
Operation Error's causes keep their Cause-Specific Information as octets, including
the whole TLV some carry, as no superset of a cause's own format is decoded.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.enrp.protocol.ENRP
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

.. _mimic-mode-enrp:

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
   * - ENRP, :class:`~pcapkit.protocols.application.enrp.protocol.ENRP`
     - unset
     - a flag its Message Type does not define (:rfc:`5354#section-4`), an
       ENRP_HANDLE_TABLE_REQUEST or ENRP_LIST_REQUEST of a Message Length other
       than 12 (:rfc:`5353#section-2.2`, :rfc:`5353#section-2.5`), and an
       Update Action other than ADD_PE and DEL_PE or a reserved field other
       than zero (:rfc:`5353#section-2.4`), and an ENRP_HANDLE_TABLE_RESPONSE or
       ENRP_LIST_RESPONSE whose R flag is set holding a parameter
       (:rfc:`5353#section-2.3`, :rfc:`5353#section-2.6`), warn on a parse and
       are refused on a construction
   * -
     - ``wireshark``
     - each rule is read and built silently, as ``dissect_enrp_main`` checks
       none of them (:file:`dissectors/packet-enrp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no ENRP dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no ENRP layer: ``_SCTPChunkDataField.m2i``
       finds no binding for the PPID and reads the user data as ``Raw``
       (:file:`scapy/layers/sctp.py`)
   * - ENRP Message Type,
       :class:`~pcapkit.protocols.application.enrp.protocol.ENRP`
     - unset
     - a Message Type :rfc:`5353#section-2` does not define is refused, as it
       has no format to read, and SCTP keeps the message as ``Raw``
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_unknown_message``, which shows the
       octets after the header as one undecoded value
       (:file:`dissectors/packet-enrp.c`): the ``Raw`` SCTP keeps holds those
       octets as they are
   * -
     - ``dpkt``
     - as unset, since DPKT has no ENRP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no ENRP layer

Header Schemas
--------------

.. module:: pcapkit.protocols.application.enrp.schema

.. autoclass:: pcapkit.protocols.application.enrp.schema.ENRP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.enrp.data

.. autoclass:: pcapkit.protocols.application.enrp.data.ENRP
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.enrp.const

.. autodata:: pcapkit.protocols.application.enrp.const.ENRP_TYPES
   :no-value:

.. autodata:: pcapkit.protocols.application.enrp.const.ENRP_FLAGS
   :no-value:

.. autodata:: pcapkit.protocols.application.enrp.const.ENRP_UPDATE

.. autodata:: pcapkit.protocols.application.enrp.const.ENRP_TARGET
   :no-value:

.. autodata:: pcapkit.protocols.application.enrp.const.ENRP_LENGTHS
   :no-value:

.. autodata:: pcapkit.protocols.application.enrp.const.ENRP_UPDATE_ACTIONS
   :no-value:

.. autodata:: pcapkit.protocols.application.enrp.const.ENRP_REJECT
   :no-value:
