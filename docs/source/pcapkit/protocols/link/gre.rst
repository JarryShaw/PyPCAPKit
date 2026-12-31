GRE - Generic Routing Encapsulation
====================================

.. module:: pcapkit.protocols.link.gre
.. module:: pcapkit.protocols.link.gre.protocol

:mod:`pcapkit.protocols.link.gre.protocol` contains
:class:`~pcapkit.protocols.link.gre.protocol.GRE`
only, which implements the extractor for the Generic Routing Encapsulation
base header [*]_ and its optional Key and Sequence Number extensions [*]_. It
is reached through IP protocol number 47 behind any layer sharing
:attr:`Internet.__proto__ <pcapkit.protocols.internet.internet.Internet.__proto__>`,
IPv4 and IPv6 among them, or on a ``LINKTYPE_LINUX_SLL``/``LINKTYPE_LINUX_SLL2``
capture whose ``arphrd_type`` is ``ARPHRD_IPGRE`` or ``ARPHRD_IP6GRE``, which
differ only in the outer IP version. With every optional field present, its
structure is:

.. table::

   ====== ==== ========================= ====================================
   Octets Bits Name                      Description
   ====== ==== ========================= ====================================
   0      0    ``gre.checksum_present``  Checksum Present (``C``)
   ------ ---- ------------------------- ------------------------------------
   0      2    ``gre.key_present``       Key Present (``K``), :rfc:`2890`
   ------ ---- ------------------------- ------------------------------------
   0      3    ``gre.sequence_present``  Sequence Number Present (``S``), :rfc:`2890`
   ------ ---- ------------------------- ------------------------------------
   0      13   ``gre.version``           Version Number (``0``)
   ------ ---- ------------------------- ------------------------------------
   2      16   ``gre.protocol_type``     Protocol Type (EtherType)
   ------ ---- ------------------------- ------------------------------------
   4      32   ``gre.checksum``          Checksum, present only if ``C``
   ------ ---- ------------------------- ------------------------------------
   6      48   ``gre.reserved1``         Reserved1, present only if ``C``
   ------ ---- ------------------------- ------------------------------------
   8/4    64   ``gre.key``               Key, present only if ``K``, :rfc:`2890`
   ------ ---- ------------------------- ------------------------------------
   12/8/4 96   ``gre.sequence_number``   Sequence Number, present only if ``S``, :rfc:`2890`
   ====== ==== ========================= ====================================

``C``, ``K`` and ``S`` each gate their own field, so the header is 4, 8, 12 or
16 octets. The Protocol Type is an EtherType, dispatched through
:attr:`Link.__proto__ <pcapkit.protocols.link.link.Link.__proto__>` as for
Ethernet and VLAN; unlike :class:`~pcapkit.protocols.link.frad.protocol.FRAD`, GRE
keeps no registry of its own. A nonzero Version Number (:rfc:`2637`'s Enhanced
GRE, version 1) is a different protocol, so it raises
:exc:`~pcapkit.utilities.exceptions.ProtocolError` rather than being misread.
With :envvar:`PCAPKIT_MIMIC` unset, so does Routing Present (bit 1,
:rfc:`1701`) set, or bit 4 or 5, as :rfc:`2784#section-2.3` has a receiver
that does not implement :rfc:`1701` discard them; bits 6 to 12, Acknowledgment
Present (bit 8, :rfc:`2637`) among them, and Reserved1 set warn on a parse and
are refused on a construction, as declared on the schema's fields. Under an
engine, bit 1, and bit 8 where that engine reads an Acknowledgment Number, are
refused, as it reads the fields they add. Under ``scapy``, a header at Protocol
Type ``0x880B`` that Scapy reads as :rfc:`2637`'s layout is refused too.
Under an engine, the other reserved bits are read silently (:issue:`4323`,
:issue:`4394`, :ref:`mimic-mode-gre`).

Flow tracing and TCP reassembly follow the tunnel's inner flow, keyed by the
IP header nearest the TCP segment as for any tunnel (:issue:`1581`), and IPv4
reassembly of an outer datagram fragmented in transit yields a parsed GRE
layer.

.. versionadded:: 1.6.0

.. autoclass:: pcapkit.protocols.link.gre.protocol.GRE
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: protocol

   .. rubric:: Methods

   .. automethod:: id

   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _import_next_layer
   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.link.gre.schema

.. autoclass:: pcapkit.protocols.link.gre.schema.GRE
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.link.gre.schema.FlagsType
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.link.gre.data

.. autoclass:: pcapkit.protocols.link.gre.data.GRE
   :members:
   :show-inheritance:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.gre.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.gre.mimic.MIMIC_RULES
   :no-value:

.. _mimic-mode-gre:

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
   * - GRE, Routing Present (bit 1) set, :meth:`GRE.read
       <pcapkit.protocols.link.gre.protocol.GRE.read>`
     - unset
     - it is refused on a parse, a rebuild and a construction, as
       :rfc:`2784#section-2.3` has a receiver that does not implement
       :rfc:`1701`'s Routing discard it
   * -
     - ``wireshark``
     - it is refused, as ``dissect_gre`` reads a Checksum, an Offset and
       Routing entries up to a null one after the header
       (:file:`dissectors/packet-gre.c`)
   * -
     - ``dpkt``
     - it is refused, as DPKT's ``GRE`` reads ``sum``, ``off`` and ``sre``
       entries after the header (:file:`dpkt/gre.py`)
   * -
     - ``scapy``
     - it is refused, as Scapy 2.8.0's ``GRE`` reads ``chksum``, ``offset``
       and ``GRErouting`` entries after the header, and its ``GRE_PPTP``, at
       Protocol Type ``0x880B``, ``payload_len``, ``call_id`` and
       ``GRErouting`` entries (:file:`scapy/layers/l2.py`)
   * - GRE, bit 4 or 5 set, :meth:`GRE.read
       <pcapkit.protocols.link.gre.protocol.GRE.read>`
     - unset
     - it is refused on a parse, a rebuild and a construction, as
       :rfc:`2784#section-2.3` has a receiver that does not implement
       :rfc:`1701` discard it
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_gre`` reads them as
       ``gre.flags.strict_source_route`` and ``gre.flags.recursion_control``,
       with no expert info (:file:`dissectors/packet-gre.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as DPKT's ``GRE`` reads them within
       ``flags`` (:file:`dpkt/gre.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``GRE`` reads them as
       ``strict_route_source`` and ``recursion_control``
       (:file:`scapy/layers/l2.py`)
   * - GRE, Acknowledgment Present (bit 8) set, :meth:`GRE.read
       <pcapkit.protocols.link.gre.protocol.GRE.read>`
     - unset
     - it is read on and warned of, rebuilt as read, and refused on
       construction, as :rfc:`2784#section-2.3` has a sender zero it and a
       receiver ignore it
   * -
     - ``wireshark``
     - at a 3GPP2 or CDMA2000 A10 UBS Protocol Type it is refused, as
       ``dissect_gre`` reads an Acknowledgment Number after the header there;
       elsewhere it is read and built silently, as ``gre.flags.reserved``
       (:file:`dissectors/packet-gre.c`)
   * -
     - ``dpkt``
     - it is refused, as DPKT's ``GRE`` reads an ``ack`` after the header at
       any version (:file:`dpkt/gre.py`)
   * -
     - ``scapy``
     - at Protocol Type ``0x880B`` it is refused, as Scapy 2.8.0's
       ``GRE_PPTP`` reads an ``ack_number`` after the header there; elsewhere
       it is read and built silently, within ``flags``
       (:file:`scapy/layers/l2.py`)
   * - GRE, another of bits 6 to 12, or a Reserved1 bit, set, :meth:`GRE.read
       <pcapkit.protocols.link.gre.protocol.GRE.read>`
     - unset
     - it is read on and warned of, rebuilt as read, and refused on
       construction, as a sender zeroes them (:rfc:`2784#section-2.3`,
       :rfc:`2784#section-2.6`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_gre`` reads them as
       ``gre.flags.recursion_control``, ``gre.flags.reserved`` and
       ``gre.offset``, with no expert info (:file:`dissectors/packet-gre.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as DPKT's ``GRE`` reads them within
       ``flags`` and as ``off`` (:file:`dpkt/gre.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``GRE`` reads them as
       ``recursion_control``, ``flags`` and ``offset``
       (:file:`scapy/layers/l2.py`)
   * - GRE, Protocol Type ``0x880B`` (PPP) with ``C`` set or ``K`` clear,
       :meth:`GRE.read <pcapkit.protocols.link.gre.protocol.GRE.read>`
     - unset
     - it is read by :rfc:`2784`'s layout, as at any other Protocol Type
   * -
     - ``wireshark``
     - as unset, as ``dissect_gre`` reads a version 0 header at that type by
       :rfc:`2784`'s layout (:file:`dissectors/packet-gre.c`)
   * -
     - ``dpkt``
     - as unset, as DPKT's ``GRE`` reads ``len`` and ``callid`` at a nonzero
       version alone (:file:`dpkt/gre.py`)
   * -
     - ``scapy``
     - it is refused on a parse, a rebuild and a construction, as
       ``GRE.dispatch_hook`` sends it to ``GRE_PPTP``, which reads
       ``payload_len`` and ``call_id`` after the Protocol Type and never a
       Checksum or Offset; with ``C`` clear and ``K`` set they are the Key's
       octets, so that header is read and built as unset
       (:file:`scapy/layers/l2.py`)

.. rubric:: Footnotes

.. [*] :rfc:`2784`
.. [*] :rfc:`2890`
