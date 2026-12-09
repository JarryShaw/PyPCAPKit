IPv6 - Internet Protocol Version 6
==================================

.. module:: pcapkit.protocols.internet.ipv6
.. module:: pcapkit.protocols.internet.ipv6.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.internet.ipv6.IPV6_HEADER_LEN`` and
   ``pcapkit.protocols.internet.ipv6.IPV6_NEXT_HEADER_OFFSET``, with no alias: they are
   in this module, and :mod:`pcapkit.protocols.internet.ipv6` exports the protocol class
   alone (:issue:`2534`).

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.internet.ipv6.protocol.IPV6_HEADER_LEN`` and
   ``pcapkit.protocols.internet.ipv6.protocol.IPV6_NEXT_HEADER_OFFSET``, now
   :data:`pcapkit.corekit.const.ip_header.IPV6_HEADER_LEN` and
   :data:`pcapkit.corekit.const.ip_header.IPV6_NEXT_HEADER_OFFSET` (:issue:`2883`).

:mod:`pcapkit.protocols.internet.ipv6.protocol` contains
:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`,
which implements the extractor for Internet Protocol
version 6 (IPv6) [*]_, whose structure is:

======= ========= ===================== =======================================
Octets      Bits        Name                    Description
======= ========= ===================== =======================================
  0           0   ``ipv6.version``            Version (``6``)
  0           4   ``ipv6.class``              Traffic Class
  1          12   ``ipv6.label``              Flow Label
  4          32   ``ipv6.payload``            Payload Length (header excluded)
  6          48   ``ipv6.next``               Next Header
  7          56   ``ipv6.limit``              Hop Limit
  8          64   ``ipv6.src``                Source Address
  24        192   ``ipv6.dst``                Destination Address
======= ========= ===================== =======================================

.. autoclass:: pcapkit.protocols.internet.ipv6.protocol.IPv6
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: protocol
   .. autoproperty:: src
   .. autoproperty:: dst
   .. autoproperty:: extension_headers

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: unpack
   .. automethod:: id

   .. rubric:: Data Models

   .. automethod:: __index__
   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _decode_next_layer
   .. automethod:: _read_ip_hextet
   .. automethod:: _import_next_layer

.. _mimic-mode-ipv6:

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
   * - IPv6, a jumbogram, :meth:`IPv6.read
       <pcapkit.protocols.internet.ipv6.protocol.IPv6.read>`
     - unset
     - each error :rfc:`2675#section-3` has a receiver detect -- a Payload
       Length of 0 beside a Hop-by-Hop Options header and no Jumbo Payload
       option, the option beside a non-zero Payload Length or a Fragment
       header, and a Jumbo Payload Length below 65,536 -- warns on a parse and
       is refused on a construction
   * -
     - ``wireshark``
     - as unset, as ``dissect_ipv6`` and ``dissect_opt_jumbo`` flag each with
       expert info; but ``dissect_fraghdr`` flags a Fragment header only beside
       a jumbogram it sizes, so beside another error one is read silently
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - each is read and built silently, as ``IP6.unpack`` checks none of them
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - each is read and built silently, as ``IPv6.extract_padding`` checks
       none of them (:file:`scapy/layers/inet6.py`)
   * - IPv6, a Payload Length or Jumbo Payload Length shorter than its
       payload, :meth:`IPv6.make
       <pcapkit.protocols.internet.ipv6.protocol.IPv6.make>`
     - unset
     - a fresh construction whose ``payload_length`` is shorter than its
       ``payload``, extension headers counted as :rfc:`8200#section-3` counts
       them, is refused, naming ``trailer`` for the octets past it; a zero one
       beside a Hop-by-Hop Options header is a jumbogram's, as above, refused
       alike if its Jumbo Payload Length, which counts that header as
       :rfc:`2675#section-2` has it, is above 65,535 but shorter. A parse reads
       those octets as the trailer, and its rebuild is byte-exact
   * -
     - ``wireshark``
     - as unset. ``dissect_ipv6`` ends the packet at its Payload Length, so
       tshark 5.0.0 reads an Ethernet frame's octets past it as the Ethernet
       trailer, silently beside a whole upper layer, as ``Trailer: aabb`` past
       a UDP datagram of Payload Length 8. A Router Solicitation of Payload
       Length 6 reads as ``Trailer: 0000`` and "Malformed Packet: ICMPv6",
       since its 8-octet fixed part is cut at 6, as
       :ref:`mimic-mode-icmpv6` has it. A jumbogram ends at its Jumbo Payload
       Length, past which the frame reads as a trailer and a frame check
       sequence, silently (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset, where dpkt 1.9.8 builds a ``plen`` as given: the octets past it
       are no part of the payload :rfc:`8200#section-3` counts, ``IP6.unpack``
       drops them, and ``trailer`` builds the same frame. It reads a zero one's
       whole frame as the payload, the Jumbo Payload option unread, so it keeps
       the octets past a jumbogram's length (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, where Scapy 2.8.0's ``IPv6.post_build`` writes a ``plen`` as
       given, for the reason the row above gives: ``IPv6.extract_padding``
       reads the octets past it as ``Padding``, and ``trailer`` builds the same
       frame. It reads a Jumbo Payload Length in host byte order, the
       Hop-by-Hop Options header added, so on a little-endian host it keeps
       the octets past one as payload (:file:`scapy/layers/inet6.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.ipv6.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.internet.ipv6``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.internet.ipv6.jumbo_payload_length``, now
   :func:`pcapkit.corekit.schema.jumbogram.jumbo_payload_length` (:issue:`2674`).

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.internet.ipv6.schema.IP_MAX_LENGTH``, now
   :data:`pcapkit.corekit.const.ip_header.IP_MAX_LENGTH` (:issue:`2883`).

.. autoclass:: pcapkit.protocols.internet.ipv6.schema.IPv6
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.ipv6.schema.IPv6Hextet
   :members:
   :show-inheritance:

   .. attribute:: version
      :type: int

      Version.

   .. attribute:: class
      :type: int

      Traffic class.

   .. attribute:: label
      :type: int

      Flow label.

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.ipv6.schema.jumbogram_error

.. autofunction:: pcapkit.protocols.internet.ipv6.schema.jumbogram_errors

Data Models
-----------

.. module:: pcapkit.protocols.internet.ipv6.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.internet.ipv6``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.ipv6.data.IPv6
   :members:
   :show-inheritance:

   .. attribute:: class
      :type: int

      Traffic class.

      .. note::

         This field's name conflicts with the :keyword:`class` keyword, so
         access it with :func:`getattr` instead.

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IPv6_packet
