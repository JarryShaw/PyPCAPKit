UDP - User Datagram Protocol
============================

.. module:: pcapkit.protocols.transport.udp
.. module:: pcapkit.protocols.transport.udp.protocol

:mod:`pcapkit.protocols.transport.udp.protocol` contains
:class:`~pcapkit.protocols.transport.udp.protocol.UDP` only,
which implements the extractor for User Datagram Protocol
(UDP) [*]_, whose structure is:

======= ========= ===================== ===============================
Octets      Bits        Name                    Description
======= ========= ===================== ===============================
  0           0   ``udp.srcport``             Source Port
  2          16   ``udp.dstport``             Destination Port
  4          32   ``udp.len``                 Length (header included)
  6          48   ``udp.checksum``            Checksum
======= ========= ===================== ===============================

A datagram's next layer is looked up by its ports.
:attr:`UDP.__dstport__ <pcapkit.protocols.transport.udp.protocol.UDP.__dstport__>`
holds a protocol whose RFC assigns it a destination port alone, as
:rfc:`7510#section-3` sends MPLS-in-UDP to port ``6635`` from an entropy value:

.. mermaid::

   flowchart TD
       accTitle: UDP Port Dispatch
       accDescr {
           Flowchart: a destination port UDP.__dstport__ holds gives its protocol,
           whatever the source port. Otherwise UDP.__proto__ gives the lower port's
           protocol where it holds the lower port, else the higher port's where it holds
           the higher port, and else Raw, recording the lower port.
       }

       DST{"UDP.__dstport__ holds<br/>the destination port?"}
       DST -->|yes| BOUND["its protocol,<br/>whatever the source port"]
       DST -->|no| LOW{"UDP.__proto__ holds<br/>the lower port?"}
       LOW -->|yes| LOWP["the lower port's protocol"]
       LOW -->|no| HIGH{"UDP.__proto__ holds<br/>the higher port?"}
       HIGH -->|yes| HIGHP["the higher port's protocol"]
       HIGH -->|no| RAW["Raw, recording the lower port"]

Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, the two are looked up as one, by the
lower port unless only the higher is bound, as :ref:`Mimic Mode <mimic-mode-udp>`
has it.

.. autoclass:: pcapkit.protocols.transport.udp.protocol.UDP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __proto__
      :no-value:

   .. autoattribute:: __proto_bits__

   .. autoattribute:: __proto_key__
      :no-value:

   .. autoattribute:: __dstport__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: src
   .. autoproperty:: dst

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_dstport
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _verify_pseudo_checksum

.. _mimic-mode-udp:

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
   * - UDP, a next layer by destination port,
       :attr:`UDP.__dstport__
       <pcapkit.protocols.transport.udp.protocol.UDP.__dstport__>`
     - unset
     - a datagram to a port it holds is read as that port's protocol, whatever
       its source port, and one from such a port to another is looked up in
       :attr:`UDP.__proto__
       <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`, as
       :rfc:`7510#section-3` sends MPLS-in-UDP to port 6635 from an entropy
       value
   * -
     - ``wireshark``
     - it is looked up with :attr:`UDP.__proto__
       <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>` as one, by the
       lower port unless only the higher is bound, as ``decode_udp_ports``
       tries the lower port and then the higher in ``udp.port``, where
       ``proto_reg_handoff_mpls`` registers 6635
       (:file:`dissectors/packet-udp.c`, :file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - as unset, though ``UDP`` binds no port, keeping every payload as octets,
       which :mod:`pcapkit` does not follow, as IANA and the RFCs assign each
       port it holds (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 binds ``MPLS`` to destination port 6635 alone
       (:file:`scapy/contrib/mpls.py`); but ``Packet.guess_payload_class`` takes
       the first binding a datagram matches, so it hands one to 6635 from port
       53 to ``DNS`` where ``DNS`` was bound first, as when ``load_contrib``
       follows ``scapy.all``, which :mod:`pcapkit` does not follow, as that
       order is Scapy's import order, which the datagram does not carry
       (:file:`scapy/packet.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.transport.udp.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.transport.udp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.transport.udp.schema.UDP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.transport.udp.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.transport.udp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.transport.udp.data.UDP
   :members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/User_Datagram_Protocol
