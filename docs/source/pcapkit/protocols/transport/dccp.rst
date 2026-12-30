DCCP - Datagram Congestion Control Protocol
===========================================

.. module:: pcapkit.protocols.transport.dccp
.. module:: pcapkit.protocols.transport.dccp.protocol

:mod:`pcapkit.protocols.transport.dccp.protocol` contains
:class:`~pcapkit.protocols.transport.dccp.protocol.DCCP`,
which implements the extractor for Datagram Congestion
Control Protocol (DCCP) [*]_, whose generic header is:

======= ========= ========================= =======================================
Octets      Bits        Name                    Description
======= ========= ========================= =======================================
  0           0   ``dccp.srcport``          Source Port
  2          16   ``dccp.dstport``          Destination Port
  4          32   ``dccp.hdr_len``          Data Offset
  5          40   ``dccp.ccval``            HC-Sender CCID Value (CCVal)
  5          44   ``dccp.cscov``            Checksum Coverage (CsCov)
  6          48   ``dccp.checksum``         Checksum
  8          64   ``dccp.reserved``         Reserved (Res)
  8          67   ``dccp.type``             Packet Type
  8          71   ``dccp.x``                Extended Sequence Numbers (X)
  9          72   ``dccp.seq_reserved``     Reserved (if X set)
  10         80   ``dccp.seq``              Sequence Number (48 bits if X set)
======= ========= ========================= =======================================

With ``X`` clear, the Sequence Number is 24 bits at octet 9 and the generic
header 12 octets long. The fields of the packet type, then the options, follow.

.. versionadded:: 1.6.0

.. autoclass:: pcapkit.protocols.transport.dccp.protocol.DCCP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. autoattribute:: __proto__
      :no-value:

   .. autoattribute:: __proto_bits__

   .. autoattribute:: __proto_key__
      :no-value:

   .. autoattribute:: __option__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: src
   .. autoproperty:: dst

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_option
   .. automethod:: index_member
   .. automethod:: unpack

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_dccp_options
   .. automethod:: _make_dccp_options
   .. automethod:: _read_opt_unassigned
   .. automethod:: _read_opt_padding
   .. automethod:: _read_opt_mandatory
   .. automethod:: _read_opt_slow_receiver
   .. automethod:: _read_opt_change
   .. automethod:: _read_opt_confirm
   .. automethod:: _read_opt_init_cookie
   .. automethod:: _read_opt_ndp_count
   .. automethod:: _read_opt_ack_vector
   .. automethod:: _read_opt_data_dropped
   .. automethod:: _read_opt_timestamp
   .. automethod:: _read_opt_timestamp_echo
   .. automethod:: _read_opt_elapsed_time
   .. automethod:: _read_opt_data_checksum
   .. automethod:: _make_opt_unassigned
   .. automethod:: _make_opt_padding
   .. automethod:: _make_opt_mandatory
   .. automethod:: _make_opt_slow_receiver
   .. automethod:: _make_opt_change
   .. automethod:: _make_opt_confirm
   .. automethod:: _make_opt_init_cookie
   .. automethod:: _make_opt_ndp_count
   .. automethod:: _make_opt_ack_vector
   .. automethod:: _make_opt_data_dropped
   .. automethod:: _make_opt_timestamp
   .. automethod:: _make_opt_timestamp_echo
   .. automethod:: _make_opt_elapsed_time
   .. automethod:: _make_opt_data_checksum
   .. automethod:: _check_option_length

.. _mimic-mode-dccp:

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
   * - DCCP, an option's Length, :meth:`DCCP._check_option_length
       <pcapkit.protocols.transport.dccp.protocol.DCCP._check_option_length>`
     - unset
     - an NDP Count Length outside ``3`` to ``8`` (:rfc:`4340#section-7.7`), a
       Timestamp or Data Checksum Length other than ``6``
       (:rfc:`4340#section-13.1`, :rfc:`4340#section-9.3`), a Timestamp Echo
       Length other than ``6``, ``8`` or ``10`` (:rfc:`4340#section-13.3`), an
       Elapsed Time Length other than ``4`` or ``6`` (:rfc:`4340#section-13.2`)
       and a CCID 3 Loss Event Rate or Receive Rate Length other than ``6``
       (:rfc:`4342#section-8.5`, :rfc:`4342#section-8.3`) warn on a parse and
       are refused on a construction, and the option is read by its Length.
       Those two are checked whatever CCID was negotiated, which a packet
       cannot tell, as Wireshark's ``dissect_options`` does: though
       :rfc:`4340#section-10.3` lets another CCID give them another meaning, a
       construction of either at a Length other than ``6`` is refused under any
       CCID. A Loss Intervals Length is not checked, as
       :rfc:`4342#section-8.6` leaves it variable
   * -
     - ``wireshark``
     - as unset, as ``dissect_options`` flags each with
       ``ei_dccp_option_len_bad`` and reads on, and checks no Loss Intervals
       Length either; but an NDP Count of Length ``2`` is refused, as on a
       protocol tree its zero-octet ``FT_UINT64`` makes ``get_uint64_value``
       throw ``ReportedBoundsError`` (:file:`dissectors/packet-dccp.c`,
       :file:`proto.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no DCCP: ``IP.unpack`` and ``IP6.unpack``
       keep the payload of protocol 33 as octets, as ``__load_protos`` finds
       no module for its ``IP_PROTO_SEP`` (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DCCP layer: ``IP`` and ``IPv6`` keep the
       payload of protocol 33 as ``Raw``, through
       ``Packet.default_payload_class`` and ``ipv6nhcls``
       (:file:`scapy/packet.py`, :file:`scapy/layers/inet6.py`)
   * - DCCP, a Reserved field set, :meth:`DCCP.read
       <pcapkit.protocols.transport.dccp.protocol.DCCP.read>`
     - unset
     - it is read on and warned of, rebuilt as read, and refused on
       construction: the ``Res`` bits, the octet ahead of a 48-bit Sequence
       Number and the Acknowledgement Number Subheader's, each where the packet
       holds it, as a sender zeroes them (:rfc:`4340#section-5.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_dccp`` reads them as the
       hidden ``dccp.res1``, ``dccp.res2`` and ``dccp.ack_res``, with no expert
       info (:file:`dissectors/packet-dccp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no DCCP (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DCCP layer (:file:`scapy/packet.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.transport.dccp.schema

.. autofunction:: pcapkit.protocols.transport.dccp.schema.header_length

.. autoclass:: pcapkit.protocols.transport.dccp.schema.DCCP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.Coverage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.TypeField
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.Padding
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.Mandatory
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.SlowReceiver
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.Change
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.Confirm
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.InitCookie
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.NDPCount
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.AckVector
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.DataDropped
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.Timestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.TimestampEcho
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.ElapsedTime
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.schema.DataChecksum
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.transport.dccp.data

.. autoclass:: pcapkit.protocols.transport.dccp.data.DCCP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.Padding
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.Mandatory
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.SlowReceiver
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.Change
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.Confirm
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.InitCookie
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.NDPCount
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.AckVector
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.AckVectorRun
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.DataDropped
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.DataDroppedBlock
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.Timestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.TimestampEcho
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.ElapsedTime
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.dccp.data.DataChecksum
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.transport.dccp.const

.. versionadded:: 1.7.0

.. autodata:: pcapkit.protocols.transport.dccp.const.DCCP_MIN_HEADER_LEN

.. autodata:: pcapkit.protocols.transport.dccp.const.DCCP_MAX_HEADER_LEN

.. autodata:: pcapkit.protocols.transport.dccp.const.DCCP_SINGLE_OCTET_OPTION_MAX

.. autodata:: pcapkit.protocols.transport.dccp.const.OPTION_LENGTHS
   :no-value:

.. autodata:: pcapkit.protocols.transport.dccp.const.ACK_TYPES
   :no-value:

.. autodata:: pcapkit.protocols.transport.dccp.const.SERVICE_TYPES
   :no-value:

.. autodata:: pcapkit.protocols.transport.dccp.const.RESET_TYPE

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.transport.dccp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.transport.dccp.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Datagram_Congestion_Control_Protocol
