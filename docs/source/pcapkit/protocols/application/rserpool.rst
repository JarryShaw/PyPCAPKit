RSerPool - Reliable Server Pooling
==================================

.. module:: pcapkit.protocols.application.rserpool
.. module:: pcapkit.protocols.application.rserpool.protocol

:mod:`pcapkit.protocols.application.rserpool.protocol` holds
:class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool`, the abstract base
of the Reliable Server Pooling (RSerPool) protocol family [:rfc:`5351`], whose two
protocols share a message header and the parameters of :rfc:`5354`. Each is a member
of its own:

.. list-table::
   :header-rows: 1

   * - Payload protocol identifier
     - Class
     - Specification
   * - 11
     - :class:`~pcapkit.protocols.application.asap.protocol.ASAP`
     - :rfc:`5352`
   * - 12
     - :class:`~pcapkit.protocols.application.enrp.protocol.ENRP`
     - :rfc:`5353`

Each member is bound to its own payload protocol identifier on
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`,
so the base parses no message. The Member Selection Policies of :rfc:`5356` are
read as the Policy-specific Data of a Member Selection Policy parameter.
An error cause's Cause-Specific Information is kept as octets, including the whole TLV or
message that an Unrecognized Parameter, Unrecognized Message, Invalid Values, Inconsistent
Pool Policy or Inconsistent Transport Type cause carries
(:rfc:`5354#section-3.12.2` to :rfc:`5354#section-3.12.8`), as no superset of a
cause's own format is decoded: what it carries is reported, not a parameter of the
message, and may be one its sender could not read or found invalid.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.rserpool.protocol.RSerPool
   :no-members:
   :show-inheritance:

   .. rubric:: Methods

   .. automethod:: id

   .. rubric:: Utilities

   .. automethod:: _read_header
   .. automethod:: _read_flags
   .. automethod:: _read_message_padding
   .. automethod:: _read_parameters
   .. automethod:: _make_message
   .. automethod:: _make_parameters

.. _mimic-mode-rserpool:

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
   * - RSerPool parameters,
       :class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool`
     - unset
     - padding that is not zeros, that is short, or that the enclosing Length
       counts (:rfc:`5354#section-2`, :rfc:`5354#section-4`), a Transport Use
       other than DATA ONLY and DATA plus CONTROL (:rfc:`5354#section-3.4`), a
       transport parameter holding other than its address parameters
       (:rfc:`5354#section-3.3` to :rfc:`5354#section-3.7`), Policy-specific
       Data of another length than its Policy Type's fields
       (:rfc:`5356#section-4`), a Pool Element or Server Information parameter
       holding other than its parameters (:rfc:`5354#section-3.10`,
       :rfc:`5354#section-3.11`), and an Operation Error parameter holding no
       error cause (:rfc:`5354#section-3.12`) warn on a parse and are refused on
       a construction
   * -
     - ``wireshark``
     - each rule is read and built silently, as ``dissect_parameters`` and
       ``dissect_error_causes`` check none of them
       (:file:`dissectors/packet-asap.c`, :file:`dissectors/packet-enrp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no RSerPool dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no RSerPool layer:
       ``_SCTPChunkDataField.m2i`` finds no binding for the PPID and reads the
       user data as ``Raw`` (:file:`scapy/layers/sctp.py`)
   * - RSerPool nesting,
       :data:`~pcapkit.protocols.application.rserpool.const.RSERPOOL_DEPTH`
     - unset
     - parameters nested past
       :data:`~pcapkit.protocols.application.rserpool.const.RSERPOOL_DEPTH`
       levels are refused, a bound for safety alone, as :rfc:`5354` sets none;
       a parameter nested where :rfc:`5354` does not place it is read on, its
       encloser warning by the rules above
   * -
     - ``wireshark``
     - as unset: ``dissect_parameter`` of :file:`dissectors/packet-enrp.c`
       stops decoding at the same bound, ``ENRP_MAX_RECURSION_DEPTH``, and flags
       it (``enrp.max_recursion_depth_reached``), and a parameter it leaves
       undecoded could not be rebuilt byte for byte; that of
       :file:`dissectors/packet-asap.c` is bound only by the dissection depth
       every dissector shares (``increment_dissection_depth``)
   * -
     - ``dpkt``
     - as unset, since DPKT has no RSerPool dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no RSerPool layer

Data Models
-----------

.. module:: pcapkit.protocols.application.rserpool.data

.. autoclass:: pcapkit.protocols.application.rserpool.data.Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.AddressParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.DCCPTransportParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.SCTPTransportParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.TransportParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.PolicyParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.PoolHandleParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.PoolElementParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.ServerInformationParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.OperationErrorParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.CookieParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.PEIdentifierParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.PEChecksumParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.OpaqueTransportParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.UnknownParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rserpool.data.ErrorCause
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.rserpool.const

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_TLV_LENGTH

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_ALIGN

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_DEPTH

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_ADDRESS_LENGTHS
   :no-value:

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_TRANSPORTS
   :no-value:

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_USER_TRANSPORTS
   :no-value:

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_TRANSPORT_USES
   :no-value:

.. autodata:: pcapkit.protocols.application.rserpool.const.RSERPOOL_POLICY_FIELDS
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.rserpool.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.rserpool.mimic.MIMIC_RULES
   :no-value:

