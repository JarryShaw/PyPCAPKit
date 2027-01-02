Ethernet Protocol
=================

.. module:: pcapkit.protocols.link.ethernet
.. module:: pcapkit.protocols.link.ethernet.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.link.ethernet.PAT_MAC_ADDR``, with no alias:
   :meth:`~pcapkit.protocols.protocol.Protocol._read_mac_addr` and
   :meth:`~pcapkit.protocols.protocol.Protocol._make_mac_addr` read and make the address
   (:issue:`2614`).

:mod:`pcapkit.protocols.link.ethernet.protocol` contains
:class:`~pcapkit.protocols.link.ethernet.protocol.Ethernet`
only, which implements the extractor for Ethernet
Protocol [*]_, whose structure is:

.. table::

   ====== ===== ================= =========================
   Octets Bits  Name              Description
   ====== ===== ================= =========================
   0          0 ``ethernet.dst``  Destination MAC Address
   ------ ----- ----------------- -------------------------
   6         48 ``ethernet.src``  Source MAC Address
   ------ ----- ----------------- -------------------------
   12        96 ``ethernet.type`` Length/Type
   ====== ===== ================= =========================

The Length/Type field is an EtherType from ``0x0600`` up. Up to ``0x05DC`` it is
the length of an IEEE 802.2 :class:`~pcapkit.protocols.link.llc.protocol.LLC`
PDU, and the octets past it are kept as ``ethernet.trailer``
(:ieee:`802.3-2022` clause 3.2.6). Those past the pad that brings the PDU to 46 octets
(clause 3.2.8), such as a captured FCS, warn as a
:class:`~pcapkit.utilities.warnings.TrailerWarning`. Where a sender counts the
pad in the length, it is handed through LLC and SNAP to the layer they carry,
which reads its zero octets past its own length as pad, as an EtherType's
payload does.

.. autoclass:: pcapkit.protocols.link.ethernet.protocol.Ethernet
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: protocol
   .. autoproperty:: src
   .. autoproperty:: dst

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _import_next_layer
   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.link.ethernet.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.link.ethernet``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.link.ethernet.schema.Ethernet
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.ethernet.schema.callback_payload
.. autofunction:: pcapkit.protocols.link.ethernet.schema.ethernet_payload_length

Data Models
-----------

.. module:: pcapkit.protocols.link.ethernet.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.link.ethernet``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.link.ethernet.data.Ethernet
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.link.ethernet.const

.. versionadded:: 1.9.0

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.link.ethernet.const.LENGTH_MAX``, now
   :data:`pcapkit.corekit.const.ethernet_frame.LENGTH_MAX`, as VLAN reads it as
   well (:issue:`4424`).

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.ethernet.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.ethernet.mimic.MIMIC_RULES
   :no-value:

.. _mimic-mode-ethernet:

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
   * - Ethernet, a payload a Length/Type field up to ``0x05DC`` bounds that
       opens with ``0xFFFF``, as a Novell raw 802.3 frame's IPX Checksum does,
       :meth:`Ethernet._import_next_layer
       <pcapkit.protocols.link.ethernet.protocol.Ethernet._import_next_layer>`
     - unset
     - it is read as :class:`~pcapkit.protocols.link.llc.protocol.LLC`, as any
       payload a length bounds is, its DSAP and SSAP octets ``0xFF``
   * -
     - ``wireshark``
     - it is read as :class:`~pcapkit.protocols.internet.ipx.protocol.IPX`, as
       ``check_is_802_2`` finds no 802.2 header where the two octets past the
       field are ``0xFFFF`` (:file:`dissectors/packet-eth.c`), and
       ``dissect_802_3`` hands the payload the field bounds to IPX and adds the
       rest as a trailer (:file:`dissectors/packet-ieee8023.c`)
   * -
     - ``dpkt``
     - as ``wireshark``, as ``Ethernet.unpack`` reads such a payload as IPX
       (:file:`dpkt/ethernet.py`), though it drops the ``0xFFFF``, reads the IPX
       header from the octets after it to the frame's end, and rebuilds the
       frame with EtherType ``0x8137`` and no ``0xFFFF``, which :mod:`pcapkit`
       does not follow: as the ``0xFFFF`` is the Checksum, each IPX field would
       be read two octets late, and the rebuild would not give the frame back;
       nor does it read the packet to the frame's end: the field counts the MAC
       client data, so the octets past it are the frame's pad, not the
       packet's, and are kept as its ``trailer``, as for LLC.
       ``Ethernet.unpack`` also reads IPX at a Length of 0 or 1 where the octets
       past the field open with ``0xFFFF``, which :mod:`pcapkit` does not
       follow, as a payload of fewer than two octets holds no Checksum
   * -
     - ``scapy``
     - as unset, as ``Dot3`` reads its payload as ``LLC`` alone
       (:file:`scapy/layers/l2.py`)

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Ethernet
