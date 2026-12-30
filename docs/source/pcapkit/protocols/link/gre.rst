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
So does Routing Present (bit 1, :rfc:`1701`) set, under every
:envvar:`PCAPKIT_MIMIC` value, as it adds fields :rfc:`2784` does not define and
:rfc:`2784#section-2.3` has a receiver discard it. So does Acknowledgment Present
(bit 8, :rfc:`2637`), departing from that section, which has a receiver ignore
it, as an engine may read an Acknowledgment Number there and shift the payload.
Another Reserved0 bit, but for ``K`` and ``S``, or a Reserved1 bit set warns on
a parse and is refused on a construction, as declared on the schema's fields.
That departs from the section for bits 4 and 5, which it has a receiver discard
too, as they move no field and every engine reads them silently
(:issue:`4323`, :ref:`mimic-mode-gre`).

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

   .. automethod:: _make_data
   .. automethod:: _import_next_layer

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
   * - GRE, Routing Present (bit 1) or Acknowledgment Present (bit 8) set,
       :meth:`GRE.read <pcapkit.protocols.link.gre.protocol.GRE.read>`
     - unset
     - it is refused on a parse, a rebuild and a construction: bit 1 as it
       adds :rfc:`1701`'s Routing, which :rfc:`2784` does not define, and
       :rfc:`2784#section-2.3` has a receiver discard it; bit 8 departing from
       that section, which has a receiver ignore it, as an engine may read
       :rfc:`2637`'s Acknowledgment Number there and shift the payload
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_gre``, which with bit 1 reads a
       Checksum, an Offset and Routing entries up to a null one, and with bit 8
       at a 3GPP2 or CDMA2000 A10 UBS Protocol Type an Acknowledgment Number;
       :mod:`pcapkit` does not follow it, as either shifts the payload past
       fields :rfc:`2784` does not define (:file:`dissectors/packet-gre.c`)
   * -
     - ``dpkt``
     - as unset, departing from DPKT's ``GRE``, which with bit 1 reads ``sum``,
       ``off`` and ``sre`` entries, and with bit 8 an ``ack`` at any version,
       for the reason it does not follow Wireshark (:file:`dpkt/gre.py`)
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``GRE``, which with bit 1 reads
       ``chksum``, ``offset`` and ``GRErouting`` entries, and whose
       ``GRE_PPTP``, at Protocol Type ``0x880B``, reads ``payload_len``,
       ``call_id`` and ``GRErouting`` entries with bit 1 and an ``ack_number``
       with bit 8, for the reason it does not follow Wireshark
       (:file:`scapy/layers/l2.py`)
   * - GRE, another Reserved0 bit but for ``K`` and ``S``, or a Reserved1 bit,
       set, :meth:`GRE.read <pcapkit.protocols.link.gre.protocol.GRE.read>`
     - unset
     - it is read on and warned of, rebuilt as read, and refused on
       construction, as a sender zeroes them (:rfc:`2784#section-2.3`,
       :rfc:`2784#section-2.6`); bits 4 and 5 depart from that section, which
       has a receiver discard them, as they move no field and every engine
       reads them silently
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_gre`` reads them as
       ``gre.flags.strict_source_route``, ``gre.flags.recursion_control``,
       ``gre.flags.reserved`` and ``gre.offset``, with no expert info
       (:file:`dissectors/packet-gre.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``GRE`` reads them within ``flags``
       and as ``off`` (:file:`dpkt/gre.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``GRE`` reads them as
       ``strict_route_source``, ``recursion_control``, ``flags`` and
       ``offset``, and its ``GRE_PPTP``, at Protocol Type ``0x880B``, reads
       Reserved1's octets as ``call_id`` (:file:`scapy/layers/l2.py`)

.. rubric:: Footnotes

.. [*] :rfc:`2784`
.. [*] :rfc:`2890`
