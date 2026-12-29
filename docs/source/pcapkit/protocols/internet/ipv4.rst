IPv4 - Internet Protocol Version 4
==================================

.. module:: pcapkit.protocols.internet.ipv4
.. module:: pcapkit.protocols.internet.ipv4.protocol

:mod:`pcapkit.protocols.internet.ipv4.protocol` contains
:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` only,
which implements the extractor for Internet Protocol
version 4 (IPv4) [*]_, whose structure is:

======= ========= ======================= ============================================
Octets      Bits        Name                    Description
======= ========= ======================= ============================================
  0           0   ``ipv4.version``        Version (``4``)
  0           4   ``ipv4.hdr_len``        Internet Header Length (IHL)
  1           8   ``ipv4.tos.pre``        Precedence
  1          11   ``ipv4.tos.del``        Delay
  1          12   ``ipv4.tos.thr``        Throughput
  1          13   ``ipv4.tos.rel``        Reliability
  1          14   ``ipv4.tos.ecn``        Explicit Congestion Notification (ECN)
  2          16   ``ipv4.len``            Total Length
  4          32   ``ipv4.id``             Identification
  6          48   ``ipv4.flags.reserved`` Reserved Bit (must be ``0``)
  6          49   ``ipv4.flags.df``       Don't Fragment (DF)
  6          50   ``ipv4.flags.mf``       More Fragments (MF)
  6          51   ``ipv4.offset``         Fragment Offset
  8          64   ``ipv4.ttl``            Time To Live (TTL)
  9          72   ``ipv4.protocol``       Protocol (Transport Layer)
  10         80   ``ipv4.checksum``       Header Checksum
  12         96   ``ipv4.src``            Source IP Address
  16        128   ``ipv4.dst``            Destination IP Address
  20        160   ``ipv4.options``        IP Options (if IHL > ``5``)
======= ========= ======================= ============================================

.. autoclass:: pcapkit.protocols.internet.ipv4.protocol.IPv4
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. autoattribute:: __option__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: protocol
   .. autoproperty:: src
   .. autoproperty:: dst

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: unpack
   .. automethod:: id
   .. automethod:: register_option
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_ipv4_options
   .. automethod:: _make_ipv4_options
   .. automethod:: _read_opt_unassigned
   .. automethod:: _read_opt_eool
   .. automethod:: _read_opt_nop
   .. automethod:: _read_opt_rr
   .. automethod:: _read_opt_mtup
   .. automethod:: _read_opt_mtur
   .. automethod:: _read_opt_qs
   .. automethod:: _read_opt_ts
   .. automethod:: _read_opt_tr
   .. automethod:: _read_opt_sec
   .. automethod:: _read_opt_lsr
   .. automethod:: _read_opt_e_sec
   .. automethod:: _read_opt_sid
   .. automethod:: _read_opt_ssr
   .. automethod:: _read_opt_rtralt
   .. automethod:: _make_opt_unassigned
   .. automethod:: _make_opt_eool
   .. automethod:: _make_opt_nop
   .. automethod:: _make_opt_rr
   .. automethod:: _make_opt_mtup
   .. automethod:: _make_opt_mtur
   .. automethod:: _make_opt_qs
   .. automethod:: _make_opt_ts
   .. automethod:: _make_opt_tr
   .. automethod:: _make_opt_sec
   .. automethod:: _make_opt_lsr
   .. automethod:: _make_opt_e_sec
   .. automethod:: _make_opt_sid
   .. automethod:: _make_opt_ssr
   .. automethod:: _make_opt_rtralt
   .. automethod:: _ah_input

.. _mimic-mode-ipv4:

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
   * - IPv4, a Total Length below the header length, :meth:`IPv4.read
       <pcapkit.protocols.internet.ipv4.protocol.IPv4.read>`
     - unset
     - it is read on and warned of, on a construction too, since
       :rfc:`791#section-3.1` is silent on it: one of 0 as TCP segmentation
       offload leaves it, the rest of the data its payload, and another with
       the rest of the data its trailer (:issue:`1547`)
   * -
     - ``wireshark``
     - one of 0 is read and built silently, as ``dissect_ip_v4`` takes it as
       TSO's while its ``tso_support`` preference is on, as by default; another
       is as unset, as ``dissect_ip_v4`` flags it ``ei_ip_bogus_ip_length`` and
       dissects no further, its payload left empty as unset leaves it. The
       fields after the Total Length, which it leaves undecoded, are read, as
       they lie inside the header the IHL declares
       (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP.unpack`` takes the octets from
       the header to the Total Length as the data, none for one below the
       header length, and the rest of the data for 0, "very likely due to TCP
       segmentation offload" (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - it is read and built silently, the rest of the data the payload for
       one other than 0 too, as ``IP.extract_padding`` keeps no padding where
       the Total Length less the header length is below zero
       (:file:`scapy/layers/inet.py`)
   * - IPv4, a Total Length longer than the octets on the wire, :meth:`IPv4.read
       <pcapkit.protocols.internet.ipv4.protocol.IPv4.read>`
     - unset
     - read silently as a capture cut short of it, every octet past the header
       the payload, and built as given, as a rebuild of such a capture keeps
       its declared length (:issue:`1155`)
   * -
     - ``wireshark``
     - warns on a parse and a rebuild, and is refused on a fresh construction
       (:issue:`3537`), as ``dissect_ip_v4`` flags a Total Length, which counts
       the header (:rfc:`791#section-3.1`), longer than the octets its frame
       reports from the header on, with ``ip.bogus_ip_length`` (``PI_ERROR``):
       tshark 5.0.1 reads Total Length 40 beside a 20-octet header and an
       8-octet UDP datagram as "IPv4 total length exceeds packet length (28
       bytes)". The octets a capture cut off the frame count, as the frame's
       original length gives them, so that frame flags 32 bytes with 4 octets
       cut and reads silently with 12. Inside another IP layer, they are the
       octets that layer had, no more than it declares, as tshark counts them
       and as for :ref:`IPv6 <mimic-mode-ipv6>`, so IPv4 of Total Length 100
       over 68 octets carrying IPv6 of Payload Length 16 over 8 flags both.
       Behind a Total Length of 0, which declares none, they are all that layer
       had, a cut counted, so IPv6 of Payload Length 175 there over 8 octets,
       20 more cut off the frame, flags 28 bytes (:issue:`3541`). A packet
       parsed on its own is not checked, since its data's end is a cut
       (:issue:`2880`), nor is a header that the capture, or an enclosing
       layer's declared length, leaves under 20 octets, which tshark flags
       once it holds the Total Length, the latter beside "Malformed Packet":
       octets that run short there are a structural failure, so :mod:`pcapkit`
       keeps the layer as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
       (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - as unset, as dpkt 1.9.8's ``IP.unpack`` reads what the frame holds up
       to the Total Length silently, and ``IP.__bytes__`` writes a ``len`` as
       given beside a ``sum`` given (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``IP.extract_padding`` reads what the frame
       holds up to the Total Length silently, and ``IP.post_build`` writes a
       ``len`` as given (:file:`scapy/layers/inet.py`)
   * - IPv4, the header checksum of a header cut short of its IHL,
       :attr:`IPv4.__checksum__
       <pcapkit.protocols.internet.ipv4.protocol.IPv4.__checksum__>`
     - unset
     - read as
       :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`,
       with no warning, as the checksum covers the whole header
       (:rfc:`791#section-3.1`), whether the field was captured or not
       (:issue:`4177`)
   * -
     - ``wireshark``
     - as unset, as tshark 5.0.1 verifies no checksum of a header cut short,
       whether the packet or the capture cuts it: it reads one cut after the
       field as ``ip.checksum.status`` unverified, with no bad-checksum flag,
       and one cut before it with no field (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no IPv4 checksum on a parse: dpkt 1.9.8's
       ``IP.unpack`` reads a header cut inside its options silently, and raises
       ``NeedData`` on fewer than 20 octets, which :mod:`pcapkit` does not
       follow, as a header parsed on its own reads short (:issue:`2880`)
       (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, since Scapy verifies no IPv4 checksum on a parse: Scapy 2.8.0's
       ``IP`` reads a header cut inside its options silently, and raises
       :exc:`struct.error` on fewer than 20 octets, which :mod:`pcapkit` does not
       follow, as a header parsed on its own reads short (:issue:`2880`)
       (:file:`scapy/layers/inet.py`)
   * - IPv4, an option pointer, :meth:`IPv4._read_opt_rr
       <pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_rr>` and the LSR,
       SSR and TS readers
     - unset
     - a Record Route, Loose or Strict Source Route pointer below 4, or a
       Timestamp pointer below 5, is warned of on read and on a rebuild, and
       refused on a fresh build (:rfc:`791#section-3.1`)
   * -
     - ``wireshark``
     - a route pointer is as unset, as ``dissect_ipopt_record_route`` and
       ``dissect_ipopt_route`` flag it ``ei_ip_opt_ptr_before_address`` and skip
       the route's addresses (:issue:`3316`); a Timestamp pointer is read and
       built silently, as ``dissect_ipopt_timestamp`` only labels it, with no
       expert info. ``dissect_ip_options`` goes on to the next option either way
       (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - it is read and built, as ``IP.unpack`` keeps the options as raw octets
       (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - it is read and built, as the pointer of ``IPOption_RR``, which
       ``IPOption_LSRR`` and ``IPOption_SSRR`` extend, and of
       ``IPOption_Timestamp`` is a plain ``ByteField`` (:file:`scapy/layers/inet.py`)
   * - IPv4, an option pointer off its boundary, :meth:`IPv4._read_opt_rr
       <pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_rr>` and the LSR,
       SSR and TS readers
     - unset
     - a Record Route, Loose or Strict Source Route pointer that misses an
       address boundary, or a Timestamp pointer that misses an entry boundary
       -- a 32-bit slot's, or an address and timestamp pair's under flags 1 and
       3 -- is read on and warned of, on a construction too, since
       :rfc:`791#section-3.1` is silent on it
   * -
     - ``wireshark``
     - a route pointer is warned of as unset, which
       ``dissect_ipopt_record_route`` and ``dissect_ipopt_route`` flag
       ``ei_ip_opt_ptr_middle_address``; a Timestamp pointer is read and built
       silently, as ``dissect_ipopt_timestamp`` only labels the pointer, with
       no expert info (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP.unpack`` keeps the options as
       raw octets (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - it is read and built silently, as the pointer of ``IPOption_RR``, which
       ``IPOption_LSRR`` and ``IPOption_SSRR`` extend, and of
       ``IPOption_Timestamp`` is a plain ``ByteField`` (:file:`scapy/layers/inet.py`)
   * - IPv4, an option's Length,
       :func:`~pcapkit.protocols.internet.ipv4.mimic.option_length_mimic`
     - unset
     - as for :ref:`TCP <mimic-mode-tcp>` (:rfc:`791#section-3.1`)
   * -
     - ``wireshark``
     - a long one is as unset, as ``ip_fixed_option_header`` flags it; a short
       one is refused, as its dissector reads its fields past the Length
       ``dissect_ip_options`` hands it (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP.unpack`` keeps the options as
       raw octets (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - a Stream ID, MTU Probe, MTU Reply, Traceroute, Address Extension or
       Router Alert option, whose class ``IPOption.dispatch_hook`` picks by
       the option number, ``option & 0x1f``, is read and built silently by its
       fields, the next option where they end, as ``IPOption.extract_padding``
       hands the rest on; another, or one whose fields run past the options,
       of which Scapy keeps the rest as ``Raw``, by its Length, silently.
       Scapy reads a Security option as RFC 791's, a Timestamp option as one
       entry, and a route of Length 2 through a negative length, which
       :mod:`pcapkit` does not follow, as its fields there are RFC 1108's or
       sized by the Length (:file:`scapy/layers/inet.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.ipv4.schema

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.internet.ipv4.schema.option_length_mimic``, no
   longer defined or exported there; import
   :func:`pcapkit.protocols.internet.ipv4.mimic.option_length_mimic`
   (:issue:`4338`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.internet.ipv4``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.internet.ipv4.schema.IPV4_HEADER_LEN``, now
   :data:`pcapkit.corekit.const.ip_header.IPV4_HEADER_LEN` (:issue:`2883`).

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.IPv4
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.EOOLOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.NOPOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.SECOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.LSROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.TSOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.ESECOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.RROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.SIDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.SSROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.MTUPOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.MTUROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.TROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.RTRALTOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema._QSOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.QSOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.QuickStartRequestOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.QuickStartReportOption
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.VerIHLField
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.ToSField
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.TSFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.QuickStartFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.QSTestFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.schema.QSNonce
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.ipv4.schema.option_length
.. autofunction:: pcapkit.protocols.internet.ipv4.schema.takes_rest

.. autofunction:: pcapkit.protocols.internet.ipv4.schema.quick_start_option_length

.. autofunction:: pcapkit.protocols.internet.ipv4.schema.quick_start_data_selector

Data Models
-----------

.. module:: pcapkit.protocols.internet.ipv4.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.internet.ipv4``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.ipv4.data.IPv4
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.ToSField
   :members:
   :show-inheritance:

   .. attribute:: del
      :type: pcapkit.const.ipv4.tos_del.ToSDelay

      Delay.

      .. note::

         This field's name conflicts with the :keyword:`del` keyword, so
         access it with :func:`getattr` instead.

.. autoclass:: pcapkit.protocols.internet.ipv4.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.OptionType
   :members:
   :show-inheritance:

   .. attribute:: class
      :type: pcapkit.const.ipv4.option_class.OptionClass

      Option class.

      .. note::

         This field's name conflicts with the :keyword:`class` keyword, so
         access it with :func:`getattr` instead.

.. autoclass:: pcapkit.protocols.internet.ipv4.data.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.EOOLOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.NOPOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.SECOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.LSROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.TSOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.ESECOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.RROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.SIDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.SSROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.MTUPOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.MTUROption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.TROption
   :members:
   :show-inheritance:

   .. attribute:: return
      :type: int

      Return hop count.

      .. note::

         This field's name conflicts with the :keyword:`return` keyword, so
         access it with :func:`getattr` instead.

.. autoclass:: pcapkit.protocols.internet.ipv4.data.RTRALTOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.QSOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.QuickStartRequestOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv4.data.QuickStartReportOption
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.internet.ipv4.const

:mod:`pcapkit.protocols.internet.ipv4.const` holds the engines' verdicts on a Total
Length below the header length and on a route or Timestamp option's pointer
(:ref:`mimic-mode-ipv4`).

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.ipv4.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.ipv4.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.internet.ipv4.mimic.option_length_mimic

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IPv4
