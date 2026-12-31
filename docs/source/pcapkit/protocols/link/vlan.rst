VLAN - 802.1Q/802.1ad VLAN Tag Types
====================================

.. module:: pcapkit.protocols.link.vlan
.. module:: pcapkit.protocols.link.vlan.protocol

:mod:`pcapkit.protocols.link.vlan.protocol` contains
:class:`~pcapkit.protocols.link.vlan.protocol.VLAN` only, an abstract base class holding
the tag layout shared by every VLAN tag [*]_. The concrete tags live in
packages of their own:

.. list-table::
   :header-rows: 1

   * - EtherType
     - Class
   * - ``0x8100`` (customer tag, 802.1Q)
     - :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag`
   * - ``0x88A8`` (service tag, 802.1ad)
     - :class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag`

The tag structure, keyed as for a customer tag (a service tag's keys start
``s_tag``), is:

======= ========= ====================== =============================
Octets      Bits        Name                    Description
======= ========= ====================== =============================
  0           0   ``c_tag.tci``             Tag Control Information
  0           0   ``c_tag.tci.pcp``         Priority Code Point
  0           3   ``c_tag.tci.dei``         Drop Eligible Indicator
  0           4   ``c_tag.tci.vid``         VLAN Identifier
  2          16   ``c_tag.type``            Protocol (Internet Layer)
======= ========= ====================== =============================

The two tags differ only in the tag protocol identifier (TPID) that selects
them, which is not part of either tag but the EtherType field of whatever
encapsulates it. Both read the same four octets with the parsing and
construction code this base holds.

They are distinct classes, not one class bound at two EtherTypes, because
802.1ad *stacks* them: in a Q-in-Q frame the service tag's next EtherType,
``0x8100``, selects a customer tag:

.. code-block:: text

   ethernet.type                = 0x88A8
   ethernet.s_tag.tci.vid       = 100     <- service tag,  802.1ad
   ethernet.s_tag.type          = 0x8100
   ethernet.s_tag.c_tag.tci.vid = 200     <- customer tag, 802.1Q
   ethernet.s_tag.c_tag.type    = 0x0800

:attr:`~pcapkit.protocols.protocol.Protocol.info_name` -- ``s_tag`` against
``c_tag`` -- keeps the two apart in the parsed
:class:`~pcapkit.corekit.infoclass.Info`; one class would nest a ``c_tag`` inside
a ``c_tag``, leaving nothing to say which was the service tag.

Each tag has a package of its own because a package holds one protocol class,
named after it, with only the framework bases in :mod:`pcapkit.protocols.protocol`
exempt (:issue:`2529`). This base is abstract and nothing dispatches to it, so its
:meth:`~pcapkit.protocols.protocol.Protocol.index_member` raises, and its
``__index__`` with it.

.. autoclass:: pcapkit.protocols.link.vlan.protocol.VLAN
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: length
   .. autoproperty:: protocol

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make
   .. automethod:: from_schema
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _import_next_layer
   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.link.vlan.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.link.vlan``, with no alias: the module moved here
   (:issue:`2534`).

Both tags share these, since their layouts are identical.

.. autoclass:: pcapkit.protocols.link.vlan.schema.VLAN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.vlan.schema.TCI
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.vlan.schema.vlan_payload_length

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.link.vlan.schema.TCIType
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.link.vlan.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.link.vlan``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.link.vlan.data.VLAN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.vlan.data.TCI
   :members:
   :show-inheritance:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.vlan.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.vlan.mimic.MIMIC_RULES
   :no-value:

.. _mimic-mode-vlan:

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
   * - VLAN, a Length/Type field up to ``0x05DC``,
       :meth:`VLAN._import_next_layer
       <pcapkit.protocols.link.vlan.protocol.VLAN._import_next_layer>`
     - unset
     - it is a length, as Ethernet's is (:ieee:`802.3-2022` §3.2.6): the
       payload it bounds is read as
       :class:`~pcapkit.protocols.link.llc.protocol.LLC`, handed the pad as an
       EtherType's payload is, and the octets past it are kept as the
       ``trailer``
   * -
     - ``wireshark``
     - in a customer tag, as unset, as ``dissect_vlan`` hands such a field to
       ``dissect_802_3``, which bounds the LLC PDU by it and adds the rest as a
       trailer (:file:`dissectors/packet-vlan.c`,
       :file:`dissectors/packet-ieee8023.c`), but for a payload opening
       ``0xFFFF`` (below); in a service tag, it is read as an EtherType, so the
       payload runs to the frame's end and is kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
       ``dissect_ieee8021ad`` hands the field to the EtherType table, which reads
       a code it holds no dissector for as data
       (:file:`dissectors/packet-ieee8021ah.c`,
       :file:`dissectors/packet-ethertype.c`); in any other tag, as unset. Up to
       ``0x05DC`` the table holds a dissector for five codes, all registered by
       :file:`dissectors/packet-ppp.c`: ``0x0059`` (PPP Muxing), ``0x0061``,
       ``0x0065`` and ``0x0067`` (RTP IPHC headers), and ``0x00FD`` (a
       compressed datagram). :mod:`pcapkit` departs from Wireshark there and
       keeps their payload as ``Raw`` too, as it has no class for any of them
   * -
     - ``dpkt``
     - it is read as an EtherType, so the payload runs to the frame's end and is
       kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
       ``Ethernet._unpack_data`` looks a tag's type up in ``_typesw``, which maps
       no length but EDP's ``0x00BB``, and keeps the rest of the frame where it
       finds none (:file:`dpkt/ethernet.py`)
   * -
     - ``scapy``
     - as unset, as ``Dot1Q`` reads its payload as ``LLC`` where its type is up
       to 1500, and the octets past it as padding (:file:`scapy/layers/l2.py`)
   * - VLAN, a payload a Length/Type field up to ``0x05DC`` bounds that opens
       with ``0xFFFF``, as a Novell raw 802.3 frame's IPX Checksum does,
       :meth:`VLAN._import_next_layer
       <pcapkit.protocols.link.vlan.protocol.VLAN._import_next_layer>`
     - unset
     - it is read as :class:`~pcapkit.protocols.link.llc.protocol.LLC`, as
       Ethernet's is (:ref:`mimic-mode-ethernet`)
   * -
     - ``wireshark``
     - in a customer tag, it is read as
       :class:`~pcapkit.protocols.internet.ipx.protocol.IPX`, as ``dissect_vlan``
       finds no 802.2 header where the two octets past the field are ``0xFFFF``
       and hands the payload to ``dissect_802_3``, which reads it as IPX
       (:file:`dissectors/packet-vlan.c`, :file:`dissectors/packet-ieee8023.c`);
       in a service tag, as the field's own row reads it: the payload runs to
       the frame's end and is kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw`; in any other tag, as
       unset
   * -
     - ``dpkt``
     - as the field's own row reads it: the payload runs to the frame's end and
       is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
   * -
     - ``scapy``
     - as unset, as ``Dot1Q`` reads such a payload as ``LLC``
       (:file:`scapy/layers/l2.py`)

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IEEE_802.1Q
