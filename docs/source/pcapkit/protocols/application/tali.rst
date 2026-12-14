TALI - Transport Adapter Layer Interface
========================================

.. module:: pcapkit.protocols.application.tali
.. module:: pcapkit.protocols.application.tali.protocol

:mod:`pcapkit.protocols.application.tali.protocol` contains
:class:`~pcapkit.protocols.application.tali.protocol.TALI`, the base of the family of
the Transport Adapter Layer Interface (TALI) [:rfc:`3094`], at SCTP payload protocol
identifier 9, and :class:`~pcapkit.protocols.application.tali.protocol.TALIContext`,
which names the version of an association. Each version is a member of its own,
whose message layout, parsing and construction are the base's:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - LENGTH values
   * - 1.0
     - :class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1`
     - Table 3 (:rfc:`3094#section-3.1`)
   * - 2.0
     - :class:`~pcapkit.protocols.application.taliv2.protocol.TALIv2`
     - Table 11 (:rfc:`3094#section-4.5`), which adds the ``mgmt``, ``xsrv`` and
       ``spcl`` OPCODEs

Each layer is one message, whose data payload past its PRIMITIVE and Primitive
Operation is kept as octets.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.tali.protocol.TALI
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: info_name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: from_fields
   .. automethod:: from_data
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Data Models

   .. automethod:: __new__
   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _initialise
   .. automethod:: _member_of

Version Context
---------------

A message names no version, and the versions take other LENGTH values for some
OPCODEs. Given a
:class:`~pcapkit.protocols.application.tali.protocol.TALIContext`,
:class:`~pcapkit.protocols.application.tali.protocol.TALI` gives the member of the
version it names, and a member parsed or built directly refuses one naming another
version. Without one, the base gives the first member whose LENGTH values take the
OPCODE and LENGTH, else the first whose OPCODEs hold the OPCODE, as only version 2.0
has ``mgmt``, ``xsrv`` and ``spcl``, else
:class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1`, whose parse refuses
octets of no OPCODE :rfc:`3094` defines; fields and data of none are refused.
Version 1.0 comes first, as each end assumes it until a ``moni`` announces 2.0
(:rfc:`3094#section-4.3`). One context covers an extraction:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.tali.protocol import TALIContext

   extraction = pcapkit.extract('tali.pcap', context=TALIContext('1.0'))

.. autoclass:: pcapkit.protocols.application.tali.protocol.TALIContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: version

   .. rubric:: Methods

   .. automethod:: protocol

   .. rubric:: Data Models

   .. automethod:: __repr__

.. _mimic-mode-tali:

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
   * - TALI, :class:`~pcapkit.protocols.application.tali.protocol.TALI`
     - unset
     - a LENGTH outside the values its OPCODE takes in the member's version,
       those of Table 3 for version 1.0 (:rfc:`3094#section-3.1`) and of Table
       11 for version 2.0 (:rfc:`3094#section-4.5`), and in version 1.0 an
       ``mgmt``, ``xsrv`` or ``spcl`` OPCODE with its PRIMITIVE, warn on a parse
       and are refused on a construction; without a
       :class:`~pcapkit.protocols.application.tali.protocol.TALIContext`, a
       LENGTH either version takes is accepted, as the base then gives the
       member whose values take it. Such an OPCODE whose LENGTH is too short for
       the PRIMITIVE is refused in either member, and SCTP keeps it as ``Raw``:
       the format of version 2.0, the only one the OPCODE has, opens with the
       PRIMITIVE, and version 1.0 gives none other to read on by
   * -
     - ``wireshark``
     - as unset, since Wireshark binds TALI to no PPID:
       ``proto_reg_handoff_tali`` adds ``dissect_tali_heur`` as a TCP heuristic
       alone (:file:`dissectors/packet-tali.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no TALI dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no TALI layer: ``_SCTPChunkDataField.m2i``
       finds no binding for the PPID and reads the user data as ``Raw``
       (:file:`scapy/layers/sctp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.tali.schema

.. autoclass:: pcapkit.protocols.application.tali.schema.TALI
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.tali.data

.. autoclass:: pcapkit.protocols.application.tali.data.TALI
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.tali.const

.. autodata:: pcapkit.protocols.application.tali.const.TALI_SYNC

.. autodata:: pcapkit.protocols.application.tali.const.TALI_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.tali.const.TALI_PRIMITIVE_LENGTH

.. autodata:: pcapkit.protocols.application.tali.const.TALI_OPERATION_LENGTH

.. autodata:: pcapkit.protocols.application.tali.const.TALI_VERSIONS
   :no-value:

.. autodata:: pcapkit.protocols.application.tali.const.TALI_OPCODES
   :no-value:

.. autodata:: pcapkit.protocols.application.tali.const.TALI_PRIMITIVE
   :no-value:

.. autodata:: pcapkit.protocols.application.tali.const.TALI_OPERATION
