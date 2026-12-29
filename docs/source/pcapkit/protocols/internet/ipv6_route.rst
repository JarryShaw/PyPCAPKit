IPv6-Route - Routing Header for IPv6
====================================

.. module:: pcapkit.protocols.internet.ipv6_route
.. module:: pcapkit.protocols.internet.ipv6_route.protocol

:mod:`pcapkit.protocols.internet.ipv6_route.protocol` contains
:class:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route`,
which implements the extractor for Routing Header for IPv6
(IPv6-Route) [*]_, and the types that verify a Segment Routing Header's
HMAC (:ref:`srh-hmac-verification`). IPv6-Route's structure is:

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
   .. autoattribute:: __srh_tlv__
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
   .. automethod:: register_srh_tlv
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
   .. automethod:: _read_data_type_srh
   .. automethod:: _read_data_type_crh
   .. automethod:: _read_srh_tlv_none
   .. automethod:: _read_srh_tlv_pad
   .. automethod:: _read_srh_tlv_hmac
   .. automethod:: _make_data_type_none
   .. automethod:: _make_data_type_src
   .. automethod:: _make_data_type_2
   .. automethod:: _make_data_type_rpl
   .. automethod:: _make_data_type_srh
   .. automethod:: _make_data_type_crh
   .. automethod:: _make_srh_tlv_none
   .. automethod:: _make_srh_tlv_pad
   .. automethod:: _make_srh_tlv_hmac
   .. automethod:: _read_srh_tlvs
   .. automethod:: _make_srh_tlvs
   .. automethod:: _verify_hmac

.. _srh-reduced:

Reduced Segment Routing Headers
-------------------------------

A reduced SRH leaves the first segment of its SR Policy out of the Segment
List (:rfc:`8754#section-4.1.1`), and :rfc:`8754` Errata ID 7081 (verified)
adds: "When an SRH includes TLVs and only one 128-bit Segment, the reduced SRH
MUST NOT be used to avoid errors of SRH TLV processing defined in section
2.1." Its notes give the error: the reduced SRH of a one-segment SR Policy
holds no segment, but ``Last Entry`` cannot fall below ``0``, so a node reads
the first 16 octets of its TLVs as ``Segment List[0]``.

* :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_srh`
  refuses an empty Segment List, so a construction never builds one.
* A parse cannot tell one from a header holding a segment, so reads it as that
  node does.
* A reduced SRH that holds one segment, ``Last Entry`` ``0`` with
  ``Segments Left`` ``1``, is not flagged: its TLVs are where ``Last Entry``
  puts them, and the erratum's notes find no error in it (:issue:`3764`).

.. _srh-hmac-verification:

HMAC Verification
-----------------

Given an :class:`~pcapkit.protocols.internet.ipv6_route.protocol.SRHContext`,
the HMAC TLVs of a Segment Routing Header are verified as
:rfc:`8754#section-2.1.2.1` has it, each against the pre-shared key and hash
algorithm its HMAC Key ID names (:issue:`3748`). The context is supplied as
AH's is, through :mod:`pcapkit.corekit.context`:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.internet.ipv6_route.protocol import SRHContext, SRHKey

   key = SRHKey(0x01020304, bytes.fromhex('00' * 32))   # SHA-256 unless algorithm= names another
   extraction = pcapkit.extract('srh.pcap', context=SRHContext(key))

Each TLV's ``hmac_status`` records the outcome, an
:class:`~pcapkit.protocols.internet.ipv6_route.protocol.SRHAuthStatus`, and a
mismatch warns with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`.
Without a context, a TLV has no ``hmac_status``.

.. mermaid::

   flowchart TD
       accTitle: SRH HMAC Status
       accDescr {
           Flowchart: _read_srh_tlv_hmac gives TRUNCATED for a TLV cut short, NO_KEY
           with no key for its HMAC Key ID, and NO_IP_HEADER with no IPv6 layer carrying
           it. Once that layer is parsed, _verify_hmac checks the Destination Address,
           giving DST_MISMATCH with a warning where it fails, then the HMAC over the
           Text, giving AUTH_FAILED with a warning where it differs, and VERIFIED where
           it matches.
       }

       READ["_read_srh_tlv_hmac"] --> CUT{"is the TLV<br/>cut short?"}
       CUT -->|"yes"| TRUNCATED["TRUNCATED"]
       CUT -->|"no"| KEY{"a key for its<br/>HMAC Key ID?"}
       KEY -->|"no"| NO_KEY["NO_KEY"]
       KEY -->|"yes"| IP{"an IPv6 layer<br/>carrying it?"}
       IP -->|"no"| NO_IP_HEADER["NO_IP_HEADER"]
       IP -->|"yes, once it is parsed"| DA{"_verify_hmac<br/>the Destination<br/>Address check"}
       DA -->|"fails"| DST_MISMATCH["DST_MISMATCH, warns"]
       DA -->|"passes"| MAC{"the HMAC<br/>over the Text"}
       MAC -->|"differs"| AUTH_FAILED["AUTH_FAILED, warns"]
       MAC -->|"matches"| VERIFIED["VERIFIED"]

       click READ "ipv6_route.html#pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlv_hmac"
       click DA "ipv6_route.html#pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._verify_hmac"

The check and the Text are those of :rfc:`8754#section-2.1.2.1`, over the
fields as captured:

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - :rfc:`8754#section-2.1.2.1`
     - :mod:`pcapkit`
   * - The check "is successful when either: HMAC D bit is 1 and Segments Left
       is greater than Last Entry, or HMAC Segments Left is less than or equal
       to Last Entry, and the destination address is equal to Segment
       List[Segments Left]"
     - the ``D`` bit is the TLV's ``dst_disabled``, and the destination
       address the enclosing IPv6 layer's ``dst``
   * - "IPv6 header: Source address (16 octets)"
     - the enclosing IPv6 layer's ``src``, so a header parsed on its own or
       behind IPv4 is ``NO_IP_HEADER``, with no warning
   * - "SRH: Last Entry (1 octet)", "SRH: Flags (1 octet)"
     - ``last_entry`` and ``flags``, its unassigned bits included
   * - "SRH: HMAC 16 bits following Length"
     - the TLV's ``dst_disabled`` and ``reserved``
   * - "SRH: HMAC Key ID (4 octets)"
     - the TLV's ``key_id``
   * - "SRH: All addresses in the Segment List (variable octets)"
     - ``segments``; ``Tag`` and ``Segments Left`` are not covered
   * - "The HMAC digest is truncated to 32 octets", and one "less than 32
       octets long [...] is placed in the lowest-order octets of the HMAC
       field. Subsequent octets MUST be set to zero such that the HMAC length
       is a multiple of 8 octets"
     - an HMAC other than the key's digest so placed, in "multiples of 8
       octets, at most 32 octets" (:rfc:`8754#section-2.1.2`), is
       ``AUTH_FAILED``

The HMAC Key ID "uniquely identifies the pre-shared key and HMAC algorithm"
(:rfc:`8754#section-2.1.2.2`), so an
:class:`~pcapkit.protocols.internet.ipv6_route.protocol.SRHKey` carries both.
Its algorithm is any :mod:`hmac` applies, SHA-256 by default, since "An
implementation supporting HMAC MUST implement SHA-2 [FIPS180-4] in its SHA-256
variant", and one :mod:`hmac` cannot apply is refused when the key is made,
before any packet is read. A Key ID the context holds no key for is
``NO_KEY``, with no warning: "Local configuration determines when to check for
an HMAC" (:rfc:`8754#section-2.1.2.1`), and a key rollover has "two key IDs in
use" (:rfc:`8754#section-2.1.2.2`), so a capture holding one the caller has no
key for is expected.

Known Limitations
~~~~~~~~~~~~~~~~~

* The HMAC is *verified*, never computed: :meth:`IPv6_Route.make
  <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.make>` writes
  ``hmac`` as given.
* ``Segment List[Segments Left]`` is compared with the destination address as
  it is, a direct copy. :rfc:`10094#section-3.3` lets the address be mapped from
  it by another function, such as the compressed SIDs of :rfc:`9800`, which
  :mod:`pcapkit` does not expand, so such a header is ``DST_MISMATCH``.
* Linux's ``seg6_hmac_compute`` (``net/ipv6/seg6_hmac.c``) leaves
  "SRH: HMAC 16 bits following Length" out of its Text, so an HMAC it computes
  is ``AUTH_FAILED`` here, even when those bits are zero. :mod:`pcapkit` keeps
  the Text of :rfc:`8754#section-2.1.2.1`, since those bits hold the ``D`` bit,
  which can disable the Destination Address check, and a Text without them
  leaves that bit unauthenticated.
* As for AH, a failure is reported rather than raised.

.. autoclass:: pcapkit.protocols.internet.ipv6_route.protocol.SRHAuthStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.protocol.SRHKey
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: key

   .. rubric:: Methods

   .. automethod:: compute_hmac

   .. rubric:: Data Models

   .. automethod:: __repr__

.. autoclass:: pcapkit.protocols.internet.ipv6_route.protocol.SRHContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: keys

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: register
   .. automethod:: match

   .. rubric:: Data Models

   .. automethod:: __repr__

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
       addresses fit in it; past that it is refused, as its ``Last Entry``
       below is (:file:`scapy/layers/inet6.py`)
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
   * - IPv6-Route, an RPL header with no IPv6 Destination Address, as behind
       IPv4, :meth:`RPL.post_process
       <pcapkit.protocols.internet.ipv6_route.schema.RPL.post_process>`
     - unset
     - each address is the octets the header carries, an
       :class:`~ipaddress.IPv6Address` only where its ``CmprI`` or ``CmprE`` is
       ``0``, as the prefix it elides is the IPv6 Destination Address's
       (:rfc:`6554#section-3`), and the next layer is read on. Behind IPv4,
       which the RFC is silent on, an address eliding a prefix is warned of on
       a parse and a rebuild, which hand the header its carrier's address, as
       :ref:`rfc-conformance` has such a site report what it observed
   * -
     - ``wireshark``
     - as unset, though ``dissect_routing6_rpl`` reads nothing where the source
       or destination address is not IPv6, leaving the routing data to the data
       dissector: :mod:`pcapkit` reads ``CmprI``, ``CmprE``, ``Pad`` and the
       addresses, and checks the rules above, as they are the header's own
       octets and need no IPv6 address. It flags none, so behind IPv4 none is
       warned of (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no IPv6 extension header behind IPv4:
       ``IP.unpack`` keeps the payload as octets, as ``IP._protosw`` holds no
       class for one (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, since Scapy reads no IPv6 extension header behind IPv4:
       ``IPv6.default_payload_class`` picks one by ``ipv6nhcls``, and ``IP``
       binds none, so the payload is ``Raw`` (:file:`scapy/layers/inet6.py`,
       :file:`scapy/layers/inet.py`)
   * - IPv6-Route, a Segment Routing Header's ``Last Entry``,
       :meth:`IPv6_Route._read_data_type_srh
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_srh>`
     - unset
     - one whose Segment List runs past ``Hdr Ext Len`` is a structural
       failure, as the header cannot hold the list, so the layer is kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` whatever
       ``Segments Left`` is, though :rfc:`8754#section-4.3.1.1` refuses such a
       ``Last Entry``, one above ``max_last_entry``, only where
       ``Segments Left`` is not ``0``; it is not checked where the capture cut
       ``Last Entry``
   * -
     - ``wireshark``
     - as unset, as ``dissect_routing6_srh`` throws reading a segment past the
       octets ``Hdr Ext Len`` gives it (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset, though ``IP6RoutingHeader.unpack`` reads ``Hdr Ext Len // 2``
       addresses of any routing type and no ``Last Entry``, as such a Segment
       List is a structural failure (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, though ``IPv6ExtHdrSegmentRouting`` reads ``Last Entry + 1``
       addresses on into the next layer, as such a Segment List is a
       structural failure (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's ``Segments Left``,
       :meth:`IPv6_Route._read_data_type_srh
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_srh>`
     - unset
     - one greater than ``Last Entry`` plus ``1`` (:rfc:`8754#section-4.3.1.1`)
       warns on a parse and is refused on a construction; it is not checked
       where the capture cut ``Last Entry``
   * -
     - ``wireshark``
     - as unset, as ``dissect_routing6_srh`` reads on but flags it with
       ``ei_ipv6_routing_invalid_segleft`` (:file:`dissectors/packet-ipv6.c`,
       :issue:`3316`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader`` reads
       ``segs_left`` as a plain octet and checks it nowhere (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrSegmentRouting`` reads
       ``segleft`` as a plain ``ByteField`` and checks it nowhere
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's ``Flags``,
       :meth:`IPv6_Route._read_data_type_srh
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_srh>`
     - unset
     - a flag but the O-flag (:rfc:`9259#section-2`), which the IANA registry
       leaves unassigned and :rfc:`8754#section-2` has sent as ``0``, warns on
       a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_routing6_srh`` reads
       ``Flags`` as a plain octet (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader.unpack`` reads the
       octet as part of a Type 0 header's ``sl_bits`` (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrSegmentRouting`` reads the
       octet as the flags of draft-ietf-6man-segment-routing-header-06 and
       checks none. :mod:`pcapkit` names the O-flag alone, as
       :rfc:`8754#section-2` keeps none of the draft's
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's TLVs,
       :meth:`IPv6_Route._read_srh_tlvs
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlvs>`
     - unset
     - each is read by the layout :rfc:`8754#section-2.1` gives its type, and
       one of no format of its own as its type, ``Length`` and data. One whose
       ``Length`` falls short of its fields, as an HMAC TLV's below ``6`` does,
       warns on a parse and a rebuild and is refused on a construction, and a
       rebuild writes the octets its ``Length`` declares; one past the header,
       which the RFC has hold each TLV whole, is a structural failure
   * -
     - ``wireshark``
     - as unset: ``dissect_routing6_srh`` reads on past the octets an HMAC
       TLV's ``Length`` below ``6`` declares, but flags it with
       ``ei_ipv6_routing_invalid_length`` (:issue:`3316`). It flags one past
       the header and reads no TLV after it, which :mod:`pcapkit` does not
       follow, as such a TLV is a structural failure
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - a ``Length`` short of its fields is read and built silently, as
       ``IP6RoutingHeader.unpack`` reads the octets past the fixed fields as
       Type 0 addresses and no TLV; one past the header is refused, as unset,
       though it reads no TLV: such a TLV is a structural failure
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - a ``Length`` short of its fields is read and built silently, as the
       ``IPv6ExtHdrSegmentRoutingTLV`` classes check none; one past the header
       is refused, as unset, though Scapy 2.8.0 reads it silently, its data
       cut where ``Hdr Ext Len`` ends, as such a TLV is a structural failure.
       Types ``1`` and ``2`` Scapy reads as the Ingress and Egress Node TLVs of
       draft-ietf-6man-segment-routing-header-06, which :mod:`pcapkit` does not
       follow, as :rfc:`8754#section-8.2` reserves them
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's padding TLVs,
       :meth:`IPv6_Route._read_srh_tlv_pad
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlv_pad>`
     - unset
     - a PadN TLV's ``Length`` above ``5`` or padding other than ``0``
       (:rfc:`8754#section-2.1.1.2`), and a run of padding TLVs holding a Pad1
       TLV, as more than one octet of padding (:rfc:`8754#section-2.1.1.1`),
       warn on a parse, a run once, and are refused on a construction
   * -
     - ``wireshark``
     - they are read and built silently, as ``dissect_routing6_srh`` reads a
       PadN TLV's padding as given and checks neither rule
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - they are read and built silently, as ``IP6RoutingHeader.unpack`` reads
       no TLV (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - they are read and built silently, as ``IPv6ExtHdrSegmentRoutingTLVPadN``
       reads its padding as given and checks neither rule
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's HMAC TLV,
       :meth:`IPv6_Route._read_srh_tlv_hmac
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlv_hmac>`
     - unset
     - a ``RESERVED`` other than ``0``, or an HMAC other than a multiple of 8
       octets up to 32 (:rfc:`8754#section-2.1.2`), warns on a parse and is
       refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_routing6_srh`` reads
       ``RESERVED`` and the HMAC as given (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader.unpack`` reads no
       TLV (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrSegmentRoutingTLVHMAC``
       checks neither rule. It reads ``Length`` as two octets, taking the next
       one, which holds the ``D`` flag, as their low octet, so a ``Length`` of
       ``14`` with ``D`` clear reads as ``3584``, and the HMAC as
       ``Length - 48`` octets. :mod:`pcapkit` follows neither, as the
       ``Length`` is one octet and counts the HMAC and the 6 octets before it
       (:rfc:`8754#section-2.1.2`, :file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's HMAC TLV's offset,
       :meth:`IPv6_Route._read_srh_tlvs
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlvs>`
     - unset
     - one other than a multiple of 8 octets from the start of the header,
       the TLV's alignment of ``8n`` (:rfc:`8754#section-2.1.2`), which source
       nodes keep (:rfc:`8754#section-2.1`), warns on a parse and is refused on
       a construction; :meth:`IPv6_Route._make_srh_tlvs
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_srh_tlvs>`
       aligns the TLVs of a list
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_routing6_srh`` reads each
       TLV where the last ends and checks no alignment
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader.unpack`` reads no
       TLV (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrSegmentRouting`` reads
       each TLV where the last ends and checks no alignment
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's HMAC, :meth:`IPv6_Route._verify_hmac
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._verify_hmac>`
     - unset
     - under an :class:`~pcapkit.protocols.internet.ipv6_route.protocol.SRHContext`,
       it is verified as :rfc:`8754#section-2.1.2.1` has it
       (:ref:`srh-hmac-verification`)
   * -
     - ``wireshark``
     - as unset, since ``dissect_routing6_srh`` shows the ``D`` flag, the HMAC
       Key ID and the HMAC as given and verifies no HMAC
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset, since ``IP6RoutingHeader.unpack`` reads no TLV
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since ``IPv6ExtHdrSegmentRoutingTLVHMAC`` declares the TLV's
       fields alone and verifies no HMAC (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Segment Routing Header's final destination,
       :meth:`IP_Pseudo._destination
       <pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo._destination>`
     - unset
     - where ``Segments Left`` is not ``0``, it is ``Segment List[0]``, the
       last segment (:rfc:`8754#section-2`), whatever ``Segments Left`` counts
       against ``Last Entry``, so a checksum behind the header is verified and
       computed over it (:rfc:`8200#section-8.1`); a Segment List the capture
       cut gives none, and ``dst`` is to be given
   * -
     - ``wireshark``
     - as unset, as ``dissect_routing6_srh`` sets ``pinfo->dst``, which UDP's
       checksum reads, to ``Segment List[0]`` where ``Segments Left`` is above
       ``0``, whatever it counts against ``Last Entry``
       (:file:`dissectors/packet-ipv6.c`, :file:`dissectors/packet-udp.c`)
   * -
     - ``dpkt``
     - as unset. ``IP6.__bytes__`` puts the IPv6 Destination Address in the
       pseudo-header behind any Routing header, a derivation :mod:`pcapkit`
       follows under no value, keeping :rfc:`8200#section-8.1`'s
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, as ``in6_pseudoheader`` takes ``addresses[0]`` of an
       ``IPv6ExtHdrSegmentRouting`` whose ``segleft`` is not ``0``. It falls
       back to the IPv6 Destination Address where ``addresses`` is empty, as in
       the header of no segment Scapy 2.8.0 builds from ``addresses=[]``, which
       :mod:`pcapkit` refuses on a construction and keeps as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` on a parse
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a CRH's ``Segments Left``,
       :meth:`IPv6_Route._read_data_type_crh
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_crh>`
     - unset
     - one greater than the SIDs ``Hdr Ext Len`` holds, where the minimum
       length of :rfc:`9631#section-5.1` exceeds it (:rfc:`9631#section-5`),
       warns on a parse and is refused on a construction; one equal to them is
       read and built silently, as the RFC decrements ``Segments Left`` before
       it indexes the SIDs. Those SIDs are every octet past the fixed fields,
       padding included, so padding other than ``0`` (:rfc:`9631#section-3`)
       is not checked: the header counts no SIDs, and :rfc:`9631#section-9`
       gives a SID of ``0`` a representation, so a CRH-16 of 5 SIDs and its 2
       octets of padding cannot be told from one of 6
   * -
     - ``wireshark``
     - both are refused, as ``dissect_routing6_crh`` flags the first with
       ``ei_ipv6_routing_invalid_length``, then, as for the second, reads
       ``SID[Segments Left]`` past the octets ``Hdr Ext Len`` gives it and
       throws. Its SID list stops at a SID of ``0``, which :mod:`pcapkit` does
       not follow, as :rfc:`9631#section-9` gives such a SID a representation
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader`` reads
       ``segs_left`` as a plain octet and checks it nowhere (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrRouting`` reads
       ``segleft`` as a plain ``ByteField`` and checks it nowhere; an odd
       ``Hdr Ext Len`` leaves the header's last eight octets to the next layer,
       as Scapy 2.8.0 reads any (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a CRH's final destination, :meth:`IP_Pseudo._destination
       <pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo._destination>`
     - unset
     - where ``Segments Left`` is not ``0``, the header holds none, as each SID
       names a CRH-FIB entry, which holds the address (:rfc:`9631#section-4`),
       so ``dst`` is to be given and a checksum behind the header has no
       pseudo-header; under ``0`` it is the IPv6 Destination Address
   * -
     - ``wireshark``
     - as unset, though ``dissect_routing6_crh`` sets no ``pinfo->dst``, which
       UDP's checksum reads, so it stays the IPv6 Destination Address, a
       derivation :mod:`pcapkit` follows under no value, keeping
       :rfc:`8200#section-8.1`'s (:file:`dissectors/packet-ipv6.c`,
       :file:`dissectors/packet-udp.c`)
   * -
     - ``dpkt``
     - as unset. ``IP6.__bytes__`` puts the IPv6 Destination Address in the
       pseudo-header behind any Routing header, a derivation :mod:`pcapkit`
       follows under no value, keeping :rfc:`8200#section-8.1`'s
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, though ``in6_pseudoheader`` takes the last of the addresses
       ``IPv6ExtHdrRouting`` reads, 16 octets of SIDs taken as one, where
       ``Hdr Ext Len`` is ``2`` or more, and the IPv6 Destination Address
       otherwise, derivations :mod:`pcapkit` follows under no value, as a SID
       is no address (:rfc:`9631#section-4`, :file:`scapy/layers/inet6.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.ipv6_route.schema

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_scapy_tail``, no
   longer defined or exported there; import
   :func:`pcapkit.protocols.internet.ipv6_route.mimic.ipv6_route_scapy_tail`
   (:issue:`4338`).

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

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.TLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.UnknownTLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.PadTLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.HMACTLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.SRH
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.CRH16
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.CRH32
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

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.SRHFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.schema.HMACFlags
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_data_selector
.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_data_length
.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_header_length
.. autofunction:: pcapkit.protocols.internet.ipv6_route.schema.srh_tlv_length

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

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.SRHFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.SRH
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.CRH
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.TLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.UnknownTLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.PadTLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ipv6_route.data.HMACTLV
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.internet.ipv6_route.const

:mod:`pcapkit.protocols.internet.ipv6_route.const` holds the engines' verdicts on a
Routing header breaking a rule, some worked out from the header
(:ref:`mimic-mode-ipv6-route`).

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.ipv6_route.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.ipv6_route.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.internet.ipv6_route.mimic.ipv6_route_scapy_tail

.. autofunction:: pcapkit.protocols.internet.ipv6_route.mimic.srh_tlv_length_mimic

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IPv6_packet#Routing
