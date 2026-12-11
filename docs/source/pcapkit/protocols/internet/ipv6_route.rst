IPv6-Route - Routing Header for IPv6
====================================

.. module:: pcapkit.protocols.internet.ipv6_route
.. module:: pcapkit.protocols.internet.ipv6_route.protocol

:mod:`pcapkit.protocols.internet.ipv6_route.protocol` contains
:class:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route`
only, which implements the extractor for Routing Header for IPv6
(IPv6-Route) [*]_, whose structure is:

======= ========= ==================== ===============================
Octets      Bits        Name                    Description
======= ========= ==================== ===============================
  0           0   ``route.next``            Next Header
  1           8   ``route.length``          Header Extension Length
  2          16   ``route.type``            Routing Type
  3          24   ``route.seg_left``        Segments Left
  4          32   ``route.data``            Type-Specific Data
======= ========= ==================== ===============================

.. autoclass:: pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __routing__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: payload
   .. autoproperty:: protocol
   .. autoproperty:: protochain

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_routing
   .. automethod:: id
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _make_hdr_ext_len
   .. automethod:: _read_data_type_none
   .. automethod:: _read_data_type_src
   .. automethod:: _read_data_type_2
   .. automethod:: _read_data_type_rpl
   .. automethod:: _make_data_type_none
   .. automethod:: _make_data_type_src
   .. automethod:: _make_data_type_2
   .. automethod:: _make_data_type_rpl

.. _mimic-mode-ipv6-route:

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
   * - IPv6-Route, an odd ``Hdr Ext Len``, :meth:`IPv6_Route.read
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.read>`
     - unset
     - it is read by its routing type's own rules, as :rfc:`8200#section-4.4`
       gives ``Hdr Ext Len`` no parity
   * -
     - ``wireshark``
     - as unset: ``dissect_routing6_rt0`` alone flags one for being odd, with
       ``ei_ipv6_routing_invalid_length``, which a Source Route header's own
       rule follows (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset, as ``IP6RoutingHeader.unpack`` reads ``Hdr Ext Len // 2``
       addresses of every routing type and steps over the header by its
       ``Hdr Ext Len`` (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently as Scapy 2.8.0 reads it, but for a
       Segment Routing Header: ``IPv6ExtHdrRouting``'s
       ``IP6ListField.getfield`` reads the whole addresses of the
       ``8 * Hdr Ext Len`` octets held and leaves the rest to the next layer,
       which :attr:`IPv6_Route.length
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.length>` is
       then short of: the last eight octets, or, where the capture ends before
       them, those past the whole addresses it holds. The routing type's reader
       takes the octets before them, an RPL header losing its ``Pad`` octets
       first. A capture ending past ``Hdr Ext Len`` but before the first eight
       octets is refused whatever the routing type, a ``Routing Type`` it cuts
       reading as ``0``, as the fixed fields of ``IPv6ExtHdrRouting`` and
       ``IPv6ExtHdrSegmentRouting`` fail there. Past them a Segment Routing
       Header is as unset, as ``IPv6ExtHdrSegmentRouting`` reads it by its own
       fields, which end with its ``Hdr Ext Len`` while ``Last Entry``'s
       addresses fit in it; past that :mod:`pcapkit` does not follow it, as it
       has no reader of that type (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Source Route header, :meth:`IPv6_Route._read_data_type_src
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_src>`
     - unset
     - an odd ``Hdr Ext Len`` (:rfc:`2460#section-4.4`) warns on a parse and is
       refused on a construction, and the eight octets it declares past the
       addresses are read as ``padding``, so a rebuild keeps them; it is not
       checked where the capture cut ``Hdr Ext Len`` or ``Routing Type``
   * -
     - ``wireshark``
     - as unset, as ``dissect_routing6_rt0`` reads on but flags it with
       error-level expert info, ``ei_ipv6_routing_invalid_length``
       (:file:`dissectors/packet-ipv6.c`, :issue:`3316`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader.unpack`` reads
       ``Hdr Ext Len // 2`` addresses, drops the eight octets past them and
       reads on. Its rebuild leaves them out, which :mod:`pcapkit` does not
       follow, as a rebuild gives the octets parsed back (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as any odd ``Hdr Ext Len`` is: Scapy
       2.8.0's ``IPv6ExtHdrRouting`` reads ``Hdr Ext Len // 2`` addresses and
       leaves the eight octets past them to the next layer
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Source Route header's ``Segments Left``,
       :meth:`IPv6_Route._read_data_type_src
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_src>`
     - unset
     - one greater than ``n``, ``Hdr Ext Len`` over ``2``
       (:rfc:`2460#section-4.4`), warns on a parse and is refused on a
       construction
   * -
     - ``wireshark``
     - as unset, as ``dissect_routing6_rt0`` reads on but flags it with
       warning-level expert info, ``ei_ipv6_routing_invalid_segleft``
       (:file:`dissectors/packet-ipv6.c`, :issue:`3316`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader`` reads
       ``segs_left`` as a plain octet and checks it nowhere (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrRouting`` reads
       ``segleft`` as a plain ``ByteField`` and checks it nowhere
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Source Route header's last address an odd
       ``Hdr Ext Len`` cuts, :meth:`IPv6_Route.read
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.read>`
     - unset
     - its ``padding`` is the routing data's short read, which the info
       records, so where segments are left :meth:`IP_Pseudo._destination
       <pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo._destination>`
       takes no final destination from the header (:rfc:`8200#section-8.1`),
       nor its last whole address, and a checksum behind it has no
       pseudo-header
   * -
     - ``wireshark``
     - as unset, as the odd ``Hdr Ext Len`` is. ``dissect_routing6_rt0``
       reads ``Hdr Ext Len / 2`` whole addresses and sets ``pinfo->dst``,
       which TCP's checksum reads, to the last of them where there is one.
       :mod:`pcapkit` takes that address only under ``scapy``, which hands the
       eight octets past it to the next layer, and keeps
       :rfc:`8200#section-8.1`'s derivation here
       (:file:`dissectors/packet-ipv6.c`, :file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - as unset. ``IP6.__bytes__`` puts the IPv6 Destination Address in the
       pseudo-header behind any Routing header, a derivation :mod:`pcapkit`
       follows under no value (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is no short read, as ``IPv6ExtHdrRouting`` reads the whole addresses
       and leaves the eight octets past them to the next layer, so the
       pseudo-header takes the last of them, as ``in6_pseudoheader`` takes
       ``addresses[-1]``. Under ``1`` there is none, and the pseudo-header
       takes no destination where ``in6_pseudoheader`` falls back to the IPv6
       Destination Address, a derivation :mod:`pcapkit` follows under no value
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Type 2 header, :meth:`IPv6_Route._read_data_type_2
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_2>`
     - unset
     - a ``Hdr Ext Len`` other than ``2`` (:rfc:`6275#section-6.4.1`) warns on
       a parse and is refused on a construction, and the header is read by it
   * -
     - ``wireshark``
     - one above ``2`` is as unset, and one below refused, as
       ``dissect_routing6_mipv6`` flags it with expert info and reads the home
       address past a shorter header (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader.unpack`` checks no
       ``Hdr Ext Len`` (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrRouting`` reads its
       addresses whole and checks no ``Hdr Ext Len``
       (:file:`scapy/layers/inet6.py`). An odd one leaves its last eight octets
       to the next layer, as Scapy 2.8.0 reads any odd ``Hdr Ext Len``, so
       under ``1``, or a capture ending before the home address does, the home
       address is a short read of no octets
   * - IPv6-Route, a Type 2 header's ``Segments Left``,
       :meth:`IPv6_Route._read_data_type_2
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_2>`
     - unset
     - one other than ``1`` (:rfc:`6275#section-6.4.1`) warns on a parse and is
       refused on a construction
   * -
     - ``wireshark``
     - as unset, as ``dissect_routing6_mipv6`` reads on but flags it with
       warning-level expert info, ``ei_ipv6_routing_invalid_segleft``, so it is
       warned of on a parse and refused on a construction
       (:file:`dissectors/packet-ipv6.c`, :issue:`3316`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader`` reads
       ``segs_left`` as a plain octet and checks it nowhere (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrRouting`` reads
       ``segleft`` as a plain ``ByteField`` and checks it nowhere
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Type 2 home address its ``Hdr Ext Len`` cuts,
       :meth:`IPv6_Route.read
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.read>`
     - unset
     - it is the routing data's short read, which the info records, so where
       segments are left :meth:`IP_Pseudo._destination
       <pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo._destination>`
       takes no final destination from it (:rfc:`8200#section-8.1`) and a
       checksum behind it has no pseudo-header
   * -
     - ``wireshark``
     - the header is refused, as for a Type 2 header above, so the
       pseudo-header takes no destination from it either:
       ``dissect_routing6_mipv6`` throws reading the home address past the
       octets ``Hdr Ext Len`` gives it, before it sets ``pinfo->dst``, which
       TCP's checksum reads, to that address (:file:`dissectors/packet-ipv6.c`,
       :file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - as unset. ``IP6.__bytes__`` puts the IPv6 Destination Address in the
       pseudo-header behind any Routing header, a derivation :mod:`pcapkit`
       follows under no value, keeping :rfc:`8200#section-8.1`'s, so it does
       not here either (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset. ``in6_pseudoheader`` falls back to the IPv6 Destination
       Address where ``addresses`` is empty, as under ``0`` and ``1`` it is,
       and otherwise takes the last 16 octets it holds, those of compressed RPL
       addresses included. :mod:`pcapkit` follows that derivation under no
       value, keeping :rfc:`8200#section-8.1`'s, so it does not here either
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, an RPL header, :meth:`IPv6_Route._read_data_type_rpl
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_rpl>`
     - unset
     - a ``Hdr Ext Len``, ``Pad``, ``CmprI`` and ``CmprE`` giving no whole
       number of addresses, at least one (:rfc:`6554#section-4.2`), warn on a
       parse and on a construction, as the RFC refuses none, but not where the
       capture cut ``CmprI``, ``CmprE`` or ``Pad``; a ``Pad`` other
       than ``0`` where ``CmprI`` and ``CmprE`` are both ``0``
       (:rfc:`6554#section-3`) warns on a parse and is refused on a
       construction
   * -
     - ``wireshark``
     - they are read and built silently, as ``dissect_routing6_rpl`` truncates
       the count, and reads no address under a ``Hdr Ext Len`` of ``0``;
       otherwise a count the truncation leaves below ``0`` is as unset, and one
       of ``1`` whose ``Addresses[n]`` overruns the header is refused. Such a
       ``Pad`` is as unset, as ``dissect_routing6_rpl`` flags it
       ``ei_ipv6_routing_rpl_cmpri_cmpre_pad`` (:issue:`3316`), and so is a
       header whose ``CmprI``, ``CmprE`` or ``Pad`` the capture cut, as it
       stops at the cut before it counts (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - they are read and built silently, as ``IP6RoutingHeader.unpack`` checks
       no ``Hdr Ext Len`` and reads the ``CmprI``, ``CmprE`` and ``Pad`` word
       as reserved bits (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - they are read and built silently, as Scapy has no RPL class and
       ``IPv6ExtHdrRouting`` reads the ``CmprI``, ``CmprE`` and ``Pad`` word as
       its ``reserved`` field (:file:`scapy/layers/inet6.py`). An odd
       ``Hdr Ext Len`` leaves the header's last eight octets, or more where the
       capture cuts it, to the next layer, as Scapy 2.8.0 reads any, so ``Pad``
       loses its octets first, and the addresses keep the offsets
       ``Hdr Ext Len`` gives them
   * - IPv6-Route, an RPL header's ``Segments Left``,
       :meth:`IPv6_Route._read_data_type_rpl
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_rpl>`
     - unset
     - one greater than ``n`` (:rfc:`6554#section-4.2`) warns on a parse and is
       refused on a construction, after the address count is checked; an
       ``n`` that is not whole is exceeded where its floor is, and one whose
       ``CmprI``, ``CmprE`` or ``Pad`` the capture cut is not checked
   * -
     - ``wireshark``
     - as unset where ``dissect_routing6_rpl`` flags it with warning-level
       expert info, ``ei_ipv6_routing_invalid_segleft``: against the count it
       truncates toward zero, ``0`` under a ``Hdr Ext Len`` of ``0``, but not
       against one below ``0``, which it flags as
       ``ei_ipv6_routing_rpl_addr_count_ge0`` instead; elsewhere it is read and
       built silently (:file:`dissectors/packet-ipv6.c`, :issue:`3316`)
   * -
     - ``dpkt``
     - as for a Source Route header's
   * -
     - ``scapy``
     - as for a Source Route header's

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.ipv6_route.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.internet.ipv6_route``, with no alias: the module moved
   here (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.IPv6_Route
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.RoutingType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.UnknownType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.SourceRoute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.Type2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.RPL
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.CmprInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.PadInfo
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_data_selector
.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_data_length
.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_header_length
.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_scapy_tail

Data Models
-----------

.. module:: pcapkit.protocols.internet.ipv6_route.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.internet.ipv6_route``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.IPv6_Route
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.UnknownType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.SourceRoute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.Type2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.RPL
   :members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IPv6_packet#Routing
