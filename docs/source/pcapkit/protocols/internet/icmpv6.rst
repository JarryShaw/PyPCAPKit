ICMPv6 - Internet Control Message Protocol for IPv6
=======================================================

.. module:: pcapkit.protocols.internet.icmpv6
.. module:: pcapkit.protocols.internet.icmpv6.protocol

:mod:`pcapkit.protocols.internet.icmpv6.protocol` contains
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6` only,
which implements the extractor for Internet Control
Message Protocol for IPv6 (ICMPv6) [*]_, whose structure
is:

======= ========= ======================= ===================================
Octets      Bits        Name                    Description
======= ========= ======================= ===================================
  0           0   ``icmpv6.type``           Type
  1           8   ``icmpv6.code``           Code
  2          16   ``icmpv6.checksum``       Checksum
  4          32   ``icmpv6.data``           Message Body
======= ========= ======================= ===================================

A Duplicate Address Request or Confirmation, type 157 or 158, is laid out by
its Code Suffix, see
:func:`~pcapkit.protocols.internet.icmpv6.schema.duplicate_address_edar`:

.. mermaid::

   flowchart TD
       accTitle: Duplicate Address Message Layouts
       accDescr {
           Flowchart: by the Code Suffix, 0 lays the message out as Status, TID,
           Lifetime, EUI-64 and Registered Address, and 5 to 15 as data, its octets. 1
           to 4 go by the type: 158, EDAC, is Status, TID, Lifetime, ROVR and Registered
           Address, and 157, EDAR, goes by the P-Field, 0 to 2 as P-Field, TID,
           Lifetime, ROVR and Registered Address, and 3 as P-Field, TID, Lifetime, ROVR,
           Prefix, r and Prefix Length. Each layout but the data is followed by options,
           read by _read_nd_options.
       }

       SFX{"Code Suffix"}
       SFX -->|"0"| DA["Status, TID, Lifetime, EUI-64,<br/>Registered Address"]
       SFX -->|"1 to 4"| TYPE{"the type"}
       SFX -->|"5 to 15"| RAW["data, its octets"]
       TYPE -->|"158, EDAC"| EDAC["Status, TID, Lifetime, ROVR,<br/>Registered Address"]
       TYPE -->|"157, EDAR"| P{"P-Field"}
       P -->|"0 to 2"| ADDR["P-Field, TID, Lifetime, ROVR,<br/>Registered Address"]
       P -->|"3"| PREFIX["P-Field, TID, Lifetime, ROVR,<br/>Prefix, r, Prefix Length"]
       DA --> OPT["options, _read_nd_options"]
       EDAC --> OPT
       ADDR --> OPT
       PREFIX --> OPT

.. versionadded:: 1.6.0

.. versionchanged:: 1.13.0

   Destination Unreachable and Time Exceeded read the length attribute of
   :rfc:`4884` from their second word, so ``unused`` keeps what is left of it,
   and the ICMP Extension Structure after the original datagram field; the
   Experimental Mobility message of :rfc:`4065` and the Extended Echo Request
   and Reply of :rfc:`8335` are read and made (:issue:`3750`), and so are the
   Router Renumbering message of :rfc:`2894`, the Multicast Router Discovery
   messages of :rfc:`4286`, the ILNPv6 Locator Update of :rfc:`6743` and the
   MPL Control Message of :rfc:`7731` (:issue:`3752`).

   The Mobile IPv6 messages of :rfc:`6275` and :rfc:`3963`, the SEND
   Certification Path messages of :rfc:`3971`, and the FMIPv6 messages of
   :rfc:`5568` with the HI and HAck of :rfc:`5268` are read and made
   (:issue:`3751`), and so are those of :rfc:`4068`, of type 150
   (:issue:`3768`).

   The Node Information Query and Reply of :rfc:`4620` are read and made
   (:issue:`3753`).

   The Duplicate Address Request and Confirmation of :rfc:`6775`, :rfc:`8505`,
   :rfc:`9685` and :rfc:`9926` are read and made (:issue:`3753`).

   The CGA, RSA Signature, Timestamp, Trust Anchor and Certificate options of
   :rfc:`3971`, the Proxy Signature option of :rfc:`6496`, the Address
   Registration option of :rfc:`8505`, the 6LoWPAN Context and Authoritative
   Border Router options of :rfc:`6775`, the 6LoWPAN Capability Indication
   option of :rfc:`7400`, and the Crypto-ID Parameters and NDP Signature
   options of :rfc:`8928` are read and made (:issue:`3545`).

   A reserved bit set is warned of, and refused on a construction
   (:issue:`3808`).

.. autoclass:: pcapkit.protocols.internet.icmpv6.protocol.ICMPv6
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:
   .. autoattribute:: __type__
      :no-value:
   .. autoattribute:: __option__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: unpack
   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_type
   .. automethod:: register_option
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _fixed_part
   .. automethod:: _read_data_type_none
   .. automethod:: _read_data_type_destination_unreachable
   .. automethod:: _read_data_type_packet_too_big
   .. automethod:: _read_data_type_time_exceeded
   .. automethod:: _read_data_type_parameter_problem
   .. automethod:: _read_data_type_echo
   .. automethod:: _read_data_type_mld_query
   .. automethod:: _read_data_type_mldv1
   .. automethod:: _read_data_type_router_solicitation
   .. automethod:: _read_data_type_router_advertisement
   .. automethod:: _read_data_type_neighbor_solicitation
   .. automethod:: _read_data_type_neighbor_advertisement
   .. automethod:: _read_data_type_redirect
   .. automethod:: _read_data_type_router_renumbering
   .. automethod:: _read_data_type_node_information_query
   .. automethod:: _read_data_type_node_information_response
   .. automethod:: _read_data_type_inverse_neighbor_discovery
   .. automethod:: _read_data_type_mldv2_report
   .. automethod:: _read_data_type_haad_request
   .. automethod:: _read_data_type_haad_reply
   .. automethod:: _read_data_type_mp_solicitation
   .. automethod:: _read_data_type_mp_advertisement
   .. automethod:: _read_data_type_cp_solicitation
   .. automethod:: _read_data_type_cp_advertisement
   .. automethod:: _read_data_type_experimental_mobility
   .. automethod:: _read_data_type_multicast_router_advertisement
   .. automethod:: _read_data_type_multicast_router_discovery
   .. automethod:: _read_data_type_fmipv6
   .. automethod:: _read_data_type_ilnpv6_locator_update
   .. automethod:: _read_data_type_duplicate_address
   .. automethod:: _read_data_type_mpl_control_message
   .. automethod:: _read_data_type_extended_echo_request
   .. automethod:: _read_data_type_extended_echo_reply
   .. automethod:: _read_opt_none
   .. automethod:: _read_opt_link_layer_address
   .. automethod:: _read_opt_prefix_information
   .. automethod:: _read_opt_redirected_header
   .. automethod:: _read_opt_mtu
   .. automethod:: _read_opt_advertisement_interval
   .. automethod:: _read_opt_home_agent_information
   .. automethod:: _read_opt_address_list
   .. automethod:: _read_opt_cga
   .. automethod:: _read_opt_signature
   .. automethod:: _read_opt_timestamp
   .. automethod:: _read_opt_nonce
   .. automethod:: _read_opt_trust_anchor
   .. automethod:: _read_opt_certificate
   .. automethod:: _read_opt_route_information
   .. automethod:: _read_opt_rdnss
   .. automethod:: _read_opt_ra_flags_extension
   .. automethod:: _read_opt_dnssl
   .. automethod:: _read_opt_address_registration
   .. automethod:: _read_opt_sixlowpan_context
   .. automethod:: _read_opt_authoritative_border_router
   .. automethod:: _read_opt_sixlowpan_capability
   .. automethod:: _read_opt_captive_portal
   .. automethod:: _read_opt_pref64
   .. automethod:: _read_opt_crypto_id_parameters
   .. automethod:: _read_opt_ndp_signature
   .. automethod:: _make_data_type_none
   .. automethod:: _make_data_type_destination_unreachable
   .. automethod:: _make_data_type_packet_too_big
   .. automethod:: _make_data_type_time_exceeded
   .. automethod:: _make_data_type_parameter_problem
   .. automethod:: _make_data_type_echo
   .. automethod:: _make_data_type_mld_query
   .. automethod:: _make_data_type_mldv1
   .. automethod:: _make_data_type_router_solicitation
   .. automethod:: _make_data_type_router_advertisement
   .. automethod:: _make_data_type_neighbor_solicitation
   .. automethod:: _make_data_type_neighbor_advertisement
   .. automethod:: _make_data_type_redirect
   .. automethod:: _make_data_type_router_renumbering
   .. automethod:: _make_data_type_node_information_query
   .. automethod:: _make_data_type_node_information_response
   .. automethod:: _make_data_type_inverse_neighbor_discovery
   .. automethod:: _make_data_type_mldv2_report
   .. automethod:: _make_data_type_haad_request
   .. automethod:: _make_data_type_haad_reply
   .. automethod:: _make_data_type_mp_solicitation
   .. automethod:: _make_data_type_mp_advertisement
   .. automethod:: _make_data_type_cp_solicitation
   .. automethod:: _make_data_type_cp_advertisement
   .. automethod:: _make_data_type_experimental_mobility
   .. automethod:: _make_data_type_multicast_router_advertisement
   .. automethod:: _make_data_type_multicast_router_discovery
   .. automethod:: _make_data_type_fmipv6
   .. automethod:: _make_data_type_ilnpv6_locator_update
   .. automethod:: _make_data_type_duplicate_address
   .. automethod:: _make_data_type_mpl_control_message
   .. automethod:: _make_data_type_extended_echo_request
   .. automethod:: _make_data_type_extended_echo_reply
   .. automethod:: _make_opt_none
   .. automethod:: _make_opt_link_layer_address
   .. automethod:: _make_opt_prefix_information
   .. automethod:: _make_opt_redirected_header
   .. automethod:: _make_opt_mtu
   .. automethod:: _make_opt_advertisement_interval
   .. automethod:: _make_opt_home_agent_information
   .. automethod:: _make_opt_address_list
   .. automethod:: _make_opt_cga
   .. automethod:: _make_opt_signature
   .. automethod:: _make_opt_timestamp
   .. automethod:: _make_opt_nonce
   .. automethod:: _make_opt_trust_anchor
   .. automethod:: _make_opt_certificate
   .. automethod:: _make_opt_route_information
   .. automethod:: _make_opt_rdnss
   .. automethod:: _make_opt_ra_flags_extension
   .. automethod:: _make_opt_dnssl
   .. automethod:: _make_opt_address_registration
   .. automethod:: _make_opt_sixlowpan_context
   .. automethod:: _make_opt_authoritative_border_router
   .. automethod:: _make_opt_sixlowpan_capability
   .. automethod:: _make_opt_captive_portal
   .. automethod:: _make_opt_pref64
   .. automethod:: _make_opt_crypto_id_parameters
   .. automethod:: _make_opt_ndp_signature
   .. automethod:: _make_address_record
   .. automethod:: _make_ilnp_locator
   .. automethod:: _make_mpl_seed
   .. automethod:: _make_prefix_control_operation
   .. automethod:: _make_use_prefix_part
   .. automethod:: _make_match_report
   .. automethod:: _read_nd_options
   .. automethod:: _make_nd_options
   .. automethod:: _nd_option_maker
   .. automethod:: _make_nd_length
   .. automethod:: _check_nd_code
   .. automethod:: _read_dnssl_name
   .. automethod:: _read_dnssl_labels
   .. automethod:: _read_dnssl_m2i
   .. automethod:: _read_ni_flags
   .. automethod:: _make_ni_flags
   .. automethod:: _read_node_name
   .. automethod:: _make_node_name
   .. automethod:: _read_mobility_rtsolpr
   .. automethod:: _read_mobility_prrtadv
   .. automethod:: _read_mobility_hi
   .. automethod:: _read_mobility_hack
   .. automethod:: _make_mobility_rtsolpr
   .. automethod:: _make_mobility_prrtadv
   .. automethod:: _make_mobility_hi
   .. automethod:: _make_mobility_hack
   .. automethod:: _read_fmipv6_body
   .. automethod:: _make_fmipv6_body
   .. automethod:: _read_card_nd_option
   .. automethod:: _make_card_nd_option
   .. automethod:: _make_cga_extension

.. _mimic-mode-icmpv6:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. The sites of the ICMP
Extension Structure are on :ref:`the ICMP page <mimic-mode-icmp>`. Wireshark
reads the octets after an Extended Echo Reply's second word as an extension
structure (:file:`dissectors/packet-icmpv6.c`), which :mod:`pcapkit` keeps as
their octets, as :rfc:`8335#section-3` lays out none there, with no superset
decoding, ruled in review of :pr:`2874` (:issue:`2853`). So too, Wireshark
decodes every flag of a Node Information message whatever its Qtype, a Reply's
Data by its Qtype whatever its Code, and a NOOP Query's by its Code
(:file:`dissectors/packet-icmpv6.c`), and Scapy 2.8.0 every flag
(:file:`scapy/layers/inet6.py`), which :mod:`pcapkit` keeps in ``unused`` and
``data``, as :rfc:`4620#section-4` and :rfc:`4620#section-6` define no flag or
Data there.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - ICMPv6 behind IPv4, the checksum,
       :attr:`ICMPv6.__checksum__
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__checksum__>`
       and :meth:`ICMPv6.make <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.make>`
     - unset
     - :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
       on a parse, a rebuild writing it as parsed, and computed none where it is
       not given, directly behind IPv4 or past an Authentication Header, as
       :rfc:`4443#section-2.3` defines it over the IPv6 pseudo-header alone
       (:issue:`4160`); one given, zeros too, is built as given
   * -
     - ``wireshark``
     - verified, and computed where it is not given, over the IPv4
       pseudo-header, as ``dissect_icmpv6`` sums the IPv4 source and
       destination addresses in its place, a source route's final destination
       as ``dissect_ip_v4`` sets it, and flags a wrong one with
       ``icmpv6.checksum_bad.expert``, reading on (:file:`dissectors/packet-icmpv6.c`,
       :file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no ICMPv6 checksum, and ``IP.__bytes__``
       computes a TCP or UDP one alone, so a message left as zeros is built as
       zeros (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, since Scapy reads no ICMPv6 message behind IPv4: ``IP`` binds no
       class to protocol number 58, so its payload reads as ``Raw``
       (:file:`scapy/packet.py`), and ``in6_chksum`` finds no IPv6 layer under one
       built there, logs a warning and leaves the checksum as zeros
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, :meth:`ICMPv6._read_opt_dnssl
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_dnssl>`
     - unset
     - a DNS Search List name holding a compression pointer ends the list, the
       field kept from its first octet as padding; it is warned of on a parse
       and refused on construction (:rfc:`8106#section-5.2`)
   * -
     - ``wireshark``
     - it is read silently as a
       :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`, and
       built, and the list goes on. A name whose own labels hold a ``0x41``
       bitstring label or run past the option, which unset refuses
       (:rfc:`8106#section-5.2`, :rfc:`1035#section-3.1`), is read silently as
       a :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of its octets
       in the option, and built; one running past ends the list, as the loop of
       ``dissect_icmpv6_nd_opt`` ends past the option's end, and the options
       after it are read as well. ``get_dns_name`` reads a name from its own
       first octet into the rest of the ICMPv6 message, counts its pointers
       from that octet, an offset no RFC defines, and refuses as malformed a
       read past the message, or a name longer than a pointer alone whose text
       holds no plain label. The name is :obj:`None` where ``expand_dns_name``
       takes the pointers as looping or the name as too long for
       ``MAX_DNAME_LEN``, and the root where it is the pointer alone and leads
       to the root label or to a label opening with a zero octet, as
       ``get_dns_name`` keys ``<Root>`` on that octet. A bitstring label is
       named ``\[x<hex>/<count>]`` as ``expand_dns_name`` writes it
       (:rfc:`2673#section-3.2`), not as Wireshark shows the name, which
       ``format_text`` cuts at ``name_len``, a count leaving bitstring labels
       out: ``a\[xab/8]`` shows as ``a``, naming fewer octets than were read.
       Another extended label among a name's own labels, which unset refuses
       (:rfc:`8106#section-5.2`, :rfc:`6891#section-5`), is read silently as a
       :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of the name's
       octets through that label's first, whose name is :obj:`None` as for
       Wireshark's other placeholders, and built; the next name is read from
       the octet after it. ``expand_dns_name`` knows no length for the label,
       so names the name ``<Unknown extended label>``, with no expert info, and
       ends it there. A name of that octet alone is refused, as
       ``get_dns_name`` refuses one shorter than ``MIN_DNAME_LEN``. At a
       target, another extended label is refused, as Wireshark reads the next
       name from the octet after that label's first, an offset no list of
       names rebuilds. A message its frame declares ending inside the
       padding, which unset refuses as the option runs past it, is read as cut
       there, a short read, silently: tshark 5.0.1 reads it with no expert
       info, as ``dissect_icmpv6_nd_opt`` adds the padding from its first
       octet, zero, as an ``FT_NONE`` item, which ``proto_tree_add_item`` cuts
       at the end of the data. One ending ahead of the padding, inside a name
       or past the last, is refused, as tshark throws at the octet it lacks,
       marking the frame "Malformed Packet: ICMPv6" (:issue:`3524`). A cut the
       capture makes reads as unset, but one inside a name is refused, as the
       name is read from the octets captured; tshark marks a frame so cut
       ahead of the padding "Packet size limited during capture"
       (:file:`dissectors/packet-icmpv6.c`, :file:`dissectors/packet-dns.c`,
       :file:`proto.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read silently as ``DomainNameListField.m2i`` reads it, as a
       :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of its octets,
       and built, as are a name whose own labels hold a label type other than
       a plain label or a pointer, or run past the option, a pointer cut there
       included, which unset refuses (:rfc:`8106#section-5.2`,
       :rfc:`1035#section-3.1`), one of plain labels holding an octet over
       ``0x7F``, which unset reads by its octets (:rfc:`2181#section-11`), and
       one after a run of zero octets, from the first of them, which unset
       reads as padding (:rfc:`8106#section-5.2`); one running past ends the
       list. ``m2i`` decodes the names as UTF-8, an octet that is not as a
       backslash escape of four characters, and reads each label as the code
       point of its first character, then that many characters, cut at the
       option's end, up to a zero character, a pointer's octets read like any
       others, and skips each zero character that starts no name; the name is
       those labels in presentation form, each as UTF-8
       (:file:`scapy/layers/inet6.py`, :file:`scapy/compat.py`)
   * - ICMPv6, a DNS Search List name over 255 octets, :meth:`ICMPv6._read_opt_dnssl
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_dnssl>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8106#section-5.2`, :rfc:`1035#section-2.3.4`)
   * -
     - ``wireshark``
     - it is read silently as a
       :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of its octets
       whose name is :obj:`None`, as a name ending at a pointer has when too
       long, and built, and the list goes on. ``expand_dns_name`` stops
       writing a name's text once it fills ``MAX_DNAME_LEN`` and names it
       ``<Name too long>``, with no expert info: for plain labels, a name over
       255 octets (:file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DomainNameListField.m2i`` and
       ``i2m`` check no length (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a CGA option's Pad Length and CGA Parameters,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_cga`
     - unset
     - a Pad Length running past the option (:rfc:`3971#section-5.1`), and
       CGA Parameters that do not hold a Modifier, Subnet Prefix, Collision
       Count, DER encoded Public Key and whole Extension Fields up to the
       Padding (:rfc:`4581#section-3`), keep the octets as captured, and a
       Collision Count other than 0, 1 or 2, or a Public Key that is not one
       DER SEQUENCE or not shaped as a ``SubjectPublicKeyInfo``
       (:rfc:`5280#section-4.1`), is read so (:rfc:`3972#section-4`); each is
       warned of on a parse and a rebuild and refused on a construction
   * -
     - ``wireshark``
     - that Pad Length, and fixed fields or a Public Key running past the
       option, are refused, as ``dissect_icmpv6_nd_opt`` reads them past it,
       which tshark 5.0.1 ends "Malformed Packet"; a Collision Count other
       than 0, 1 or 2, and a Public Key's BER length DER bars, are read
       silently, as tshark reads them. A Public Key that is no SEQUENCE, or not
       shaped as a ``SubjectPublicKeyInfo``, is as unset, as tshark flags the
       shape or stops on it, which :ref:`rfc-conformance` has as unset
       (:issue:`3316`), save an ``AlgorithmIdentifier`` of no element, unused
       bits of no octet, an OBJECT IDENTIFIER of no whole subidentifier or one
       led by ``0x80``, and a length DER bars inside the key, indefinite or not
       of the fewest octets, which tshark reads silently, as
       ``dissect_ber_any_oid`` checks no subidentifier and
       ``dissect_ber_length`` no length's form (:file:`dissectors/packet-ber.c`,
       :issue:`4163`), and parameters of a constructed encoding holding no
       whole encodings, or of a tag DER bars, read silently for every
       algorithm, as tshark reads rsaEncryption's and those of an algorithm it
       decodes no parameters of, though it flags them or ends "Malformed
       Packet" on those of one it does, as id-dsa's, since :mod:`pcapkit`
       keeps no table of those algorithms (:issue:`4174`); so are fixed fields
       or a Public Key running past the CGA Parameters but not the option, and
       an Extension Field running past them, as tshark reads on into the
       Padding and the octets after the option, silently or ending the message
       "Malformed Packet" by what those octets hold, which the option's reader
       does not see (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown``, none
       of its fields (:file:`scapy/layers/inet6.py`), so with no reading to
       mimic it follows its RFC (:ref:`rfc-conformance`)
   * - ICMPv6, a CGA option's Extension Fields,
       :func:`~pcapkit.corekit.cga.reader.read_extension_fields`
     - unset
     - a Multi-Prefix extension whose Ext Len leaves part of a prefix
       (:rfc:`5535#section-5`) keeps the CGA Parameters as captured, and an
       extension whose Extension Data Length is short of its fields is read
       from them and rebuilt from the octets it declares, as the Mobility
       Header reads them (:issue:`3259`); each is warned of on a parse and a
       rebuild and refused on a construction
   * -
     - ``wireshark``
     - neither is warned of nor refused, as tshark 5.0.1 reads every
       Extension Field as Ext Type, Ext Length and Ext Data, with no
       Multi-Prefix extension decoded and no length checked
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown``, none
       of its fields (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Trust Anchor option's Pad Length and Name,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_trust_anchor`
     - unset
     - a Pad Length running past the option keeps the octets after it whole
       as the Name, and a Name not of its Name Type, of Name Type 1 not one
       DER encoded SEQUENCE, as an X.501 Name is
       (:rfc:`5280#section-4.1.2.4`), of Name Type 2 not one domain name of
       at most 255 octets (:rfc:`1035#section-3.1`), or of an SKI's Name Type
       not its hash's octets (:rfc:`6495`), and a Name Type reserved or
       unassigned, are read as captured (:rfc:`3971#section-6.4.3`); each is
       warned of on a parse and a rebuild and refused on a construction
   * -
     - ``wireshark``
     - that Pad Length, and a DER encoding running past the option, are
       refused, as ``dissect_icmpv6_nd_opt`` and ``dissect_x509if_Name`` read
       past it, which tshark 5.0.1 ends "Malformed Packet"; a Name Type 2
       Name holding a nonzero octet past its first zero is as unset where it
       is not one such domain name, and is otherwise warned of on a parse, a
       rebuild and a construction and built (:issue:`3354`), as tshark reads
       the Name as an ASCII string, each octet over 0x7F as the 3 octets of
       U+FFFD, and flags a nonzero octet past its first zero, up to the
       Name's length, "Trailing stray characters"; any other such Name, and a
       reserved or unassigned Name Type, are read silently, as tshark reads
       them with no expert info, an FQDN as a string and an SKI not at all
       (:file:`dissectors/packet-icmpv6.c`, :file:`proto.c`,
       :file:`dissectors/packet-x509if.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown``, none
       of its fields (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Certificate option's X.509v3 Certificate,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_certificate`
     - unset
     - one whose encoding runs past the option, or opens with an indefinite
       length, which DER bars (:rfc:`5280#section-4.1`), is kept whole as the
       Certificate, which the Padding begins after (:rfc:`3971#section-6.4.4`);
       one whose element is no SEQUENCE, as an X.509v3 certificate is, or
       whose definite length takes more octets than it needs, which DER bars
       too (ITU-T X.690 section 10.1), is read by its length; each is warned
       of on a parse and a rebuild and refused on a construction
   * -
     - ``wireshark``
     - one running past the option is refused, as
       ``dissect_x509af_Certificate`` reads the encoding past it, which tshark
       5.0.1 ends "Malformed Packet" where the message ends first; where the
       octets after the option end it, tshark reads on, flagging a BER error,
       which :mod:`pcapkit`, reading an option to its Length, does not. One
       of a length DER bars is read silently, an indefinite one up to its
       end-of-contents, as tshark reads and splits it. One whose element is
       no SEQUENCE is as unset, as tshark reads it by its length, flagging the
       BER error "Sequence expected". A SEQUENCE that is no certificate is read
       silently, as :mod:`pcapkit` reads no X.509 field, where tshark flags a
       BER error (:file:`dissectors/packet-icmpv6.c`,
       :file:`dissectors/packet-x509af.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown``, none
       of its fields (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an Address Registration option's I field and Length,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_address_registration`
     - unset
     - an I field other than 0, which :rfc:`8505#section-4.1` reserves, is
       read as captured, warned of on a parse and a rebuild and refused on a
       construction. So is a Length other than 2 to 5 of a T flag set or not
       yet read, whose ROVR is not of 64, 128, 192 or 256 bits. So is a Length
       other than 2 of a T flag unset, which makes the option an ARO
       (:rfc:`8505#section-5.1`, :rfc:`6775#section-4.1`). So is a Status other
       than 0 in an NS (:rfc:`8505#section-4.1`) but one of P-Field 3, whose
       Status octet holds the F flag and a Prefix Length
       (:rfc:`9926#section-7.2`), and so is that Prefix Length outside 16 to
       120. The Status octet is otherwise read as an NA carries it
       (:rfc:`9010#section-8`). A capture's cut ahead of the T flag leaves it
       unknown, so the option's Length is held to an EARO's (:issue:`2880`)
   * -
     - ``wireshark``
     - that I field is read and built silently, as tshark 5.0.1 shows it "I:
       Unknown (1)" with no expert info. A Length other than 2 to 5 is as
       unset, as tshark flags it "Invalid ROVR length" and reads on
       (:issue:`3316`). An ARO's Length other than 2 is as unset, as
       ``dissect_icmpv6_nd_opt`` reads the ARO's EUI-64, flags the octets
       past it "Unknown Data (not interpreted)" and reads on. An ARO's Status
       is its whole octet, an :class:`int` past the registry, as tshark reads
       it. An ARO of Length 1 is refused where fewer than 8 octets follow it
       before the message's end, as tshark reads its EUI-64 past the option
       and marks the frame "Malformed Packet: ICMPv6" (:issue:`3296`).
       Elsewhere such an ARO is as unset, its ROVR empty, as :mod:`pcapkit`
       reads no option past its Length, where tshark reads the next 8 octets
       as its EUI-64, flags nothing, and reads them again as the next option.
       One the capture cuts short of those 8 octets is as unset, as tshark
       marks the frame "Packet size limited during capture". In an NS of a T
       flag set, the Status octet is read as the F flag and a Prefix Length
       whatever the P-Field, and that Prefix Length silently, as tshark reads
       them (:rfc:`9926#section-7.2`). An NS's Status of a T flag unset is
       read silently, as tshark shows it with no expert info
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown``, none
       of its fields (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a 6LoWPAN Context option's Length and Context Length,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_sixlowpan_context`
     - unset
     - a Length of 1, or a Context Length over 128 or past the bits its
       Context Prefix carries, which takes a Length of 3 past 64
       (:rfc:`6775#section-4.2`), is read as captured, warned of on a parse
       and a rebuild and refused on a construction; a Length past 3 holds a
       Context Prefix of 16 octets, and the octets past it as the row for a
       Neighbor Discovery option's Length has them
   * -
     - ``wireshark``
     - that Length of 1 and that Context Length are read and built silently,
       as ``dissect_icmpv6_nd_opt`` reads them with no check; a Length past 3
       is as unset, as tshark 5.0.1 flags it "Invalid Option Length" and the
       octets past the first 8 "Unknown Data", reading on
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, but a Length past 3 is read and built silently, as the row
       for a Neighbor Discovery option's Length has it: Scapy 2.8.0 reads the
       option as ``ICMPv6NDOptUnknown``, by its Length and none of its fields
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a 6LoWPAN Capability Indication option's Capability Bits,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_sixlowpan_capability`
     - unset
     - an unassigned bit set, those a Length past 1 adds among them, is
       warned of on a parse and a rebuild and refused on a construction; a
       Length past 1 is otherwise read and built silently, as
       :rfc:`7400#section-3.4` has a receiver accept it
   * -
     - ``wireshark``
     - at a Length of 1, an unassigned bit set is read and built silently, as
       tshark 5.0.1 shows it "Reserved: Set" with no expert info; past 1, it
       is as unset, and a Length past 1 is otherwise warned of on a parse, a
       rebuild and a construction and built (:issue:`3354`), as
       ``dissect_icmpv6_nd_opt`` flags the octets past the Capability Bits
       "Unknown Data" (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown``, none
       of its fields (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Crypto-ID Parameters or NDP Signature option's lengths,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_crypto_id_parameters`,
       :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_ndp_signature`
     - unset
     - a Public Key Length or Signature Length past the octets after the
       option's fields keeps them all as the Public Key or Digital Signature,
       and is warned of on a parse and a rebuild and refused on a
       construction. So is a Length leaving 8 octets or more of Padding, which
       only completes the field to the next 8-octet boundary
       (:rfc:`8928#section-4.3`, :rfc:`8928#section-4.4`)
   * -
     - ``wireshark``
     - as unset: tshark 5.0.1 reads none of the option's fields, noting
       "Dissector for ICMPv6 Option (39) code not implemented", or (40), and
       showing its octets as Data. One whose Length runs past the message is
       refused, as unset refuses it, where tshark ends the frame "Malformed
       Packet"; one the capture cuts is the short read, as unset reads it,
       where tshark marks the frame "Packet size limited during capture"
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown``, none
       of its fields (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Neighbor Discovery option's Length, the ``nd_option_length``
       site of :data:`~pcapkit.protocols.internet.icmpv6.mimic.MIMIC_RULES`
     - unset
     - as for :ref:`TCP <mimic-mode-tcp>` (:rfc:`4861#section-4.6`)
   * -
     - ``wireshark``
     - a long one is as unset, as ``dissect_icmpv6_nd_opt`` flags the octets
       it leaves, but for an RDNSS, Source Address List or Target Address
       List option of an even Length, whose last address it reads from the
       eight octets past the whole ones on into the octets after: that one is
       read and built silently by its Length, and refused where fewer than
       eight octets of the message follow it, that address then running past
       the message, which tshark 5.0.1 ends "Malformed Packet". A short one
       is read and built silently, its fields read past it, and refused where
       they run past the data (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - a Source or Target Link-Layer Address, Prefix Information, MTU,
       Advertisement Interval, Home Agent Information or PREF64 option is read
       and built silently by its fields, whether or not they run past the
       message (:issue:`3517`),
       the octets after them read as the next option, as its class's
       ``guess_payload_class`` hands them on, and so is an RDNSS, Source
       Address List or Target Address List option of an even Length by its
       whole addresses, as Scapy 2.8.0's ``IP6ListField.getfield`` reads the
       ``8 * (Length - 1)`` octets of ``ICMPv6NDOptRDNSS``,
       ``ICMPv6NDOptSrcAddrList`` and ``ICMPv6NDOptTgtAddrList`` as whole
       addresses and leaves the eight past them to the next option; another,
       or such a list whose whole addresses run past the message, by its
       Length, silently. So
       is an NBMA Shortcut Limit (Type 6), IP Address/Prefix (Type 17), New
       Router Prefix Information (Type 18), Link-layer Address (Type 19) or
       MAP option (Type 23), as :mod:`pcapkit` decodes none of them, reading
       each as an option it does not recognise, which a receiver ignores
       (:rfc:`4861#section-9`, :rfc:`3122#section-2.1`,
       :rfc:`3122#section-2.2`) and steps over by the Length
       :rfc:`4861#section-4.6` defines, where Scapy's class for it reads its
       fields whatever the Length, 8 octets for Type 6, 9 for Type 19 and 24
       for the others, and keeps the octets from the option to the end of the
       message as ``Raw`` where they are fewer: a Type 19 option of Length 1
       ending the message, and a Type 17, 18 or 23 option of Length 1 or 2
       beginning fewer than 24 octets before its end. So is an RA Flags
       Extension option (Type 26), which ``ICMPv6NDOptEFA`` reads as 8 octets
       whatever the Length, as :rfc:`5175#section-4` has a receiver check its
       Length to skip the bits it does not recognise. So is an RSA Signature
       (Type 12) or Proxy Signature option (Type 32) of Length 1 or 2, short of
       the 20 octets of its fields (:rfc:`3971#section-5.2`,
       :rfc:`6496#section-5.1`), which :mod:`pcapkit` reads as one it does not
       decode, as Scapy 2.8.0 reads both as ``ICMPv6NDOptUnknown`` whatever the
       Length, so that it builds as captured (:issue:`3545`). An
       option of Length 0 past one read by its fields, which Scapy reads as
       ``ICMPv6NDOptUnknown``, :mod:`pcapkit` refuses, as
       :rfc:`4861#section-4.6` has a node discard such a message. In a frame
       holding the message whole, the options read from the eight octets past
       an RDNSS or Address List option's whole addresses may run past the
       message, read as cut there, as Scapy reads the octets the message
       holds, and octets Scapy keeps as ``Raw``, since its class for their
       Type cannot read them, read as that option cut short. Where
       :mod:`pcapkit` refuses one of those options ahead of the next such
       list, that list is read to its Length instead, as unset reads it but
       silently, rather than refused (:issue:`3498`): so it is for an option of
       Length 0; for one cut short that does not rebuild as captured, such as
       a PREF64 (Type 38) or Prefix Information option (Type 3), whose makers
       write the Length :rfc:`8781#section-4` and :rfc:`4861#section-4.6.2`
       fix; and for one its reader refuses, such as a DNSSL option of Length
       1, under the minimum of :rfc:`8106#section-5.2`. On its own, where the
       end of the data is a cut, such a message is refused, as in a frame the
       capture cuts, where an option whose fields or Length run past the
       message the frame declares reads as the cut, a short read, as
       ``IPv6.extract_padding`` gives Scapy the octets captured alone as the
       message (:issue:`3450`). In a frame holding the message whole, such an
       option other than an RDNSS or Address List one (:issue:`3499`) reads as
       where the capture cuts the message at its end, a short read where it
       ends inside the octets the option is read by, as Scapy reads the octets
       the message holds whichever ends them; octets it keeps as ``Raw``,
       since its class for their Type cannot read them, read as that option
       cut short. Where :mod:`pcapkit` refuses that reading, as for an option
       of Length 0 or one cut short that does not rebuild as captured, such
       as a Prefix Information option its Length leaves short of its fields,
       so it refuses this one (:issue:`3517`) (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Source or Target Link-Layer Address option's address,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.link_layer_address_length`
     - unset
     - it is the octets the Length declares past the Type and Length, laid
       out as the link's own specification gives (:rfc:`4861#section-4.6.1`)
   * -
     - ``wireshark``
     - as unset: ``dissect_icmpv6_nd_opt`` reads it silently as the
       ``opt_len - 2`` octets past the Type and Length, and goes on at the
       Length (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently as six octets whatever the Length, 0
       included, as Scapy 2.8.0's ``ICMPv6NDOptSrcLLAddr`` and
       ``ICMPv6NDOptDstLLAddr`` read a ``SourceMACField``, the octets past
       them read as the next option, as the ``nd_option_length`` site has it,
       and rebuilt with the Length read. Eight zero octets among
       them, a longer address's padding, read as an option of Length 0, which
       :mod:`pcapkit` refuses where Scapy reads ``ICMPv6NDOptUnknown``, as
       :rfc:`4861#section-4.6` has a node discard such a message; that reason
       does not reach a Link-Layer Address option of Length 0, which Scapy
       frames by its fields, not its Length. A fresh construction of an
       address other than six octets is refused, where Scapy zero-pads or cuts
       it to six, since it would not read back as given
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Source or Target Address List option's Length below 3,
       :meth:`ICMPv6._read_opt_address_list
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_address_list>`
     - unset
     - a Length of 1 or 2, holding no address, is warned of on a parse and a
       rebuild, and refused on a fresh construction, which an empty list of
       addresses makes (:rfc:`3122#section-3.1`); one of 0 is refused, as for
       any option (:rfc:`4861#section-4.6`)
   * -
     - ``wireshark``
     - a Length of 1 or 2 is read and built silently, as
       ``dissect_icmpv6_nd_opt`` reads the Reserved and the addresses to the
       Length without flagging either, a Length of 2 as for any even Length;
       one of 0 is as unset, as it flags "Invalid option length (Zero)" and
       ends the list (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - a Length of 1 or 2 is read and built silently, as Scapy 2.8.0's
       ``ICMPv6NDOptSrcAddrList`` and ``ICMPv6NDOptTgtAddrList`` read no
       address from the ``8 * (Length - 1)`` octets past the Reserved, and
       write an empty ``addrlist`` at Length 1. One of 0 is refused, as
       :rfc:`4861#section-4.6` has a node discard such a message, where Scapy
       reads the addresses of the octets past the Reserved but the message's
       last eight, the ``-8`` that ``8 * (Length - 1)`` gives
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Neighbor Discovery or Inverse Neighbor Discovery message's
       Code other than 0, :meth:`ICMPv6._check_nd_code
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._check_nd_code>`
     - unset
     - it is warned of on a parse and a rebuild, and refused on a
       construction (:rfc:`4861#section-6.1.1`, :rfc:`4861#section-6.1.2`,
       :rfc:`4861#section-7.1.1`, :rfc:`4861#section-7.1.2`,
       :rfc:`4861#section-8.1`, :rfc:`3122#section-4.3.1`,
       :rfc:`3122#section-4.3.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` reads the Code of
       a type 133 to 137, 141 or 142 message without checking it
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery or Inverse Neighbor
       Discovery message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``ICMPv6ND_RS``,
       ``ICMPv6ND_RA``, ``ICMPv6ND_NS``, ``ICMPv6ND_NA``,
       ``ICMPv6ND_Redirect``, ``ICMPv6ND_INDSol`` and ``ICMPv6ND_INDAdv``
       read ``code`` as a ``ByteField`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an Inverse Neighbor Discovery message's required options,
       :data:`~pcapkit.protocols.internet.icmpv6.const.IND_REQUIRED_OPTIONS`
     - unset
     - a Solicitation lacking a Source or Target Link-layer Address option,
       or an Advertisement lacking either or a Target Address List, is warned
       of on a parse and a rebuild, and refused on a construction; a message
       the capture cuts is not checked, as the options may lie past the cut
       (:rfc:`3122#section-4.3.1`, :rfc:`3122#section-4.3.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6_nd_opt`` reads the
       options a type 141 or 142 message holds without checking for any
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Inverse Neighbor Discovery message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``ICMPv6ND_INDSol``
       and ``ICMPv6ND_INDAdv`` hand the octets past the Reserved to the option
       class ``_ICMPv6NDGuessPayload.guess_payload_class`` picks by each Type,
       whichever options they are (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an RDNSS option's Length of 1,
       :meth:`ICMPv6._read_opt_rdnss
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_rdnss>`
     - unset
     - holding no address, under the minimum of 3 below which a host
       discards the option (:rfc:`8106#section-5.3.1`), it is warned of on a
       parse and a rebuild and read on, and refused on a fresh construction,
       which an empty list of addresses makes (:rfc:`8106#section-5.1`)
   * -
     - ``wireshark``
     - it is read and built silently, a fresh construction of no address
       included, as ``dissect_icmpv6_nd_opt`` reads the Reserved and the
       Lifetime, and no address, without flagging the Length
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, a fresh construction of no address
       included, as Scapy 2.8.0's ``ICMPv6NDOptRDNSS`` reads an empty ``dns``
       from the ``8 * (Length - 1)`` octets past the Lifetime, and writes an
       empty ``dns`` at Length 1 (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an RDNSS, Source Address List or Target Address List option's
       addresses past the message,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.rdnss_address_length`,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.address_list_length`
     - unset
     - it is refused, as the Length overruns the message, but in a message
       parsed on its own, whose end of the data is a cut, a list the data
       ends inside is read as a cut, the addresses missing as zeros
       (:rfc:`8106#section-5.1`, :rfc:`3122#section-3.1`)
   * -
     - ``wireshark``
     - as unset: ``dissect_icmpv6_nd_opt`` reads the fields and each address
       to the Length and throws at the first the message does not hold,
       ending the frame "Malformed Packet" (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently as Scapy 2.8.0 reads it:
       ``IP6ListField.getfield`` reads ``ICMPv6NDOptRDNSS``'s ``dns`` and
       ``ICMPv6NDOptSrcAddrList``'s and ``ICMPv6NDOptTgtAddrList``'s
       ``addrlist`` as the whole addresses the message holds and leaves the
       octets of one it ends inside to the next option, rebuilt with the
       Length read. A list the capture cuts short of the message its frame
       declares is read so from the octets captured, as
       ``IPv6.extract_padding`` gives Scapy those alone as the message
       (:issue:`3450`), and so is one running past a message its frame holds
       whole, read as where the capture cuts it at the message's end, as
       Scapy reads the octets the message holds whichever ends them, but
       recorded as a short read only where it ends inside an option, its
       frame declaring no octet it lacks (:issue:`3499`): the octets past the
       whole addresses captured read as the next options, the last a cut, and
       at an even Length a cut past the whole addresses reads the eight octets
       past them as one more option.
       A lone octet past them, which Scapy keeps as ``Raw`` since
       ``guess_payload_class`` names no class for it, reads as an option cut
       after its Type, as such a cut reads under every value, so the message
       rebuilds as captured; so do octets that Scapy's class for their Type
       cannot read and keeps as ``Raw``, read as that option cut short. Where
       :mod:`pcapkit` refuses those octets, the message is read again with the
       list read to its Length, as unset reads a list the capture cuts, rather
       than refused. So it is for an option of Length 0, which Scapy reads as
       ``ICMPv6NDOptUnknown``, as :rfc:`4861#section-4.6` has a node silently
       discard a message holding one; for an option cut short that does not
       rebuild as captured, such as a PREF64 option (Type 38) Scapy keeps as
       ``Raw``, whose maker writes the Length of 2 :rfc:`8781#section-4` fixes
       rather than the one captured; and for one its reader refuses.
       A cut in the option's fixed fields is the short read, as under every
       value: Scapy keeps an RDNSS option so cut as ``Raw``, and reads an
       Address List option's Reserved octets captured and no address, which
       :mod:`pcapkit` does not follow, as the data of a cut option holds the
       addresses its Length declares, the cut ones as zeros, so that a
       rebuild writes that Length back. Where the list read to its Length is
       refused too, so is the message: at an even Length, a cut ahead of the
       last whole address, whose rebuild writes an odd Length, as under every
       value, or a cut inside the eight octets past the whole addresses whose
       octets :mod:`pcapkit` refuses as the next option. Where the capture
       cuts the message, the list read to its Length is cut at the capture
       even where that Length runs past the message its frame declares, which
       unset refuses, so that the frame reads alike whatever it declares past
       the capture, as Scapy reads it: a Router Solicitation, then a Source
       Address List option of Length 3 with 10 octets held
       (``8500abcd0000000009030102030405060708``), reads as
       ``ICMPv6ND_RS / ICMPv6NDOptSrcAddrList / Raw(2)`` with an IPv6 Payload
       Length of 18, 19 or 23, and :mod:`pcapkit` reads the list to its
       Length at each (:issue:`3527`) (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Neighbor Discovery or Inverse Neighbor Discovery message the
       capture cuts, or its IPv6 Payload Length declares, short of its
       options,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :data:`~pcapkit.protocols.internet.icmpv6.const.ND_OPTIONS_OFFSET`
     - unset
     - it is the built-in short read: the field the capture ends inside is
       read with its missing octets as zeros, and a rebuild holds the octets
       captured alone (:issue:`2880`). Behind IPv6, fewer octets than the 4
       of the ICMPv6 header are kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as is any payload
       short of its header, so as to fill no field the capture never held
       (:issue:`1170`). The options follow the fields
       :rfc:`4861#section-4.1` to :rfc:`4861#section-4.5`,
       :rfc:`3122#section-2.1` and :rfc:`3122#section-2.2` lay out. A message
       its IPv6 Payload Length declares that short is read as cut at that
       length, as a capture cut there is read, and so as ``Raw`` short of the
       ICMPv6 header; the octets captured past that length are the IPv6
       trailer, and its frame rebuilds byte-exactly. A receiver discards such a
       message (:rfc:`4861#section-6.1.1`, :rfc:`4861#section-6.1.2`,
       :rfc:`4861#section-7.1.1`, :rfc:`4861#section-7.1.2`,
       :rfc:`4861#section-8.1`, :rfc:`3122#section-4.3.1`,
       :rfc:`3122#section-4.3.2`), so a fresh construction of one short of
       its options is refused (:issue:`3516`); the last two require 24 and 48
       octets of an Inverse Neighbor Discovery Solicitation and Advertisement,
       their required options counted, where that length is checked here
       against their 8-octet fixed part
   * -
     - ``wireshark``
     - as unset: ``dissect_icmpv6`` throws at the first field the data does
       not hold, ending the frame "Packet size limited during capture", as
       tshark 5.0.1 does at every such cut. It reads the Type and Code of a
       cut inside the ICMPv6 header too, which is kept as ``Raw`` as unset
       keeps it. For a message its IPv6 Payload Length declares that short,
       tshark 5.0.1 reads each field that length holds, then throws at the
       next, marking the frame "Malformed Packet: ICMPv6": it is read as
       unset reads it, warned of on a parse and a rebuild, and refused on a
       fresh construction, as for a value its engine flags (:issue:`3316`).
       One that length leaves short of the ICMPv6 header is kept as ``Raw``
       silently, as unset keeps it, as any IPv6 payload short of its header
       is (:issue:`1170`): no ICMPv6 header is read to warn of, where tshark
       reads the fields that length holds (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery or Inverse Neighbor
       Discovery message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is refused silently, so kept as ``Raw`` behind IPv6, where its frame
       rebuilds byte-exactly. ``IPv6.extract_padding`` gives Scapy 2.8.0 the
       octets captured as the whole message, and ``_IPv6GuessPayload`` reads
       it as ``Raw`` where they are fewer than ``icmp6typesminhdrlen`` gives
       for its type, the octets ahead of its options; given such a message
       on its own, ``ICMPv6ND_RS``, ``ICMPv6ND_RA``, ``ICMPv6ND_NS``,
       ``ICMPv6ND_NA``, ``ICMPv6ND_Redirect``, ``ICMPv6ND_INDSol`` and
       ``ICMPv6ND_INDAdv`` raise at the first field it does not hold. So is a
       message its IPv6 Payload Length declares that short refused, as
       ``extract_padding`` keeps the octets that length counts. The header
       :meth:`~pcapkit.protocols.protocol.Protocol.from_data` makes from a
       data model another value read so cut reads as that parse read it
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MLDv2 Query's Number of Sources past the message,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_source_length`
     - unset
     - it is read on and warned of, and refused on a fresh construction: the
       sources are the whole addresses the message holds, and the octets of one
       it ends inside the Query's ``data``, rebuilt byte-exactly. A Query the
       capture cuts inside the message, or one parsed on its own, whose end of
       the data is a cut, is read as a cut (:rfc:`9777#section-5.1.10`)
   * -
     - ``wireshark``
     - it is refused, and so is a fresh construction whose count runs past
       the sources and data it builds: ``dissect_icmpv6`` reads each counted
       source with ``proto_tree_add_item`` and throws at the first field the
       data does not hold, ending the frame "Malformed Packet" where that is a
       source running past the message. Where the capture ends first, inside
       the message, Wireshark ends the frame "Packet size limited during
       capture", and the Query reads as unset
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MLD message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently as Scapy 2.8.0 reads it:
       ``IP6ListField.getfield`` reads ``ICMPv6MLQuery2``'s ``sources`` as the
       whole addresses the message holds, up to the count, and leaves the
       octets of one it ends inside to the next layer, here the Query's
       ``data``. A list the capture cuts short of the message its frame
       declares is read so from the octets captured, rebuilt byte-exactly, as
       ``IPv6.extract_padding`` gives Scapy those alone as the message
       (:issue:`3436`), and a cut ahead of the list as below
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MLDv2 Report record's Number of Sources past the message,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_record_source_length`
     - unset
     - it is read on and warned of, and refused on a fresh construction: the
       sources are the whole addresses the message holds, the octets of one
       it ends inside the Report's ``data``, and the record has no Auxiliary
       Data, rebuilt byte-exactly. A Report the capture cuts inside the
       message is read as a cut, even where the first source the capture does
       not hold runs past the message, which ``wireshark`` refuses; so is one
       parsed on its own, whose end of the data is a cut
       (:rfc:`9777#section-5.2.8`)
   * -
     - ``wireshark``
     - it is refused, and so is a fresh construction whose count runs past
       the sources and octets it builds: ``dissect_mldrv2`` reads each counted
       source with ``proto_tree_add_item`` and throws at the first the data
       does not hold, ending the frame "Malformed Packet" where that source
       runs past the message, whether or not the capture ends before it, so a
       Report the capture cuts there is refused too. Where that source ends
       inside the message but past the end of the capture, Wireshark ends the
       frame "Packet size limited during capture", and the Report reads as
       unset (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MLD message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently as Scapy 2.8.0 reads it:
       ``IP6ListField.getfield`` reads ``ICMPv6MLDMultAddrRec``'s ``sources``
       as the whole addresses the message holds and leaves the octets of one
       it ends inside to the next layer, a ``Raw`` past the record: here the
       Report's ``data``, after the record's Auxiliary Data, read from them by
       its Aux Data Len, in octets. A list the capture cuts short of the
       message its frame declares is read so from the octets captured,
       rebuilt byte-exactly, as ``IPv6.extract_padding`` gives Scapy those
       alone as the message (:issue:`3436`), and a cut ahead of the list as
       below (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MLDv2 Report record's Aux Data Len,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_aux_data_length`
     - unset
     - it counts the 32-bit words of the record's Auxiliary Data, on a parse
       and a construction, which refuses an ``aux_data`` of no whole number of
       words where ``aux_data_len`` is not given, and one of octets past the
       words ``aux_data_len`` counts, which a parse would not read as it
       (:rfc:`9777#section-5.2.7`, :issue:`3444`)
   * -
     - ``wireshark``
     - as unset: ``dissect_mldrv2`` reads ``aux_data_len * 4`` octets of
       Auxiliary Data (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MLD message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it counts octets, read and built silently and rebuilt byte-exactly, as
       Scapy 2.8.0 has it: ``ICMPv6MLDMultAddrRec`` reads its ``auxdata``, a
       ``StrLenField``, as the octets ``auxdata_len`` counts, up to those the
       message holds, so one past the message is no cut. The octets past them
       are read as the next record, or as the Report's ``data`` where Scapy
       leaves a ``Raw``, as for Additional Data below. A construction builds
       the ``aux_data`` given, whatever ``aux_data_len`` counts, and writes
       ``aux_data_len`` as given, or, where it is not given, derives it from
       the octets of ``aux_data``, refusing more than 255, as Scapy does
       ``auxdata_len``, a ``FieldLenField``. Auxiliary Data the capture cuts
       short of the message its frame declares is the octets captured, as
       for a source list the capture cuts above (:issue:`3436`), and a cut
       ahead of it as below (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MLDv2 Report's Additional Data,
       :class:`~pcapkit.protocols.internet.icmpv6.schema.MLDv2RecordField`
     - unset
     - the octets past the records Number of Records counts are the Report's
       ``data``, read and rebuilt silently whatever their length, and no record
       is read from them; inside a frame, nor from those of a record it counts
       whose first 20 octets the message ends inside, which are ``data`` too,
       warned of as a count past the records below. On its own, where the end
       of the data is a cut, such a record is read as cut. A fresh construction
       with them is refused, as a sender includes none, whether given fields,
       the message's octets or a parsed data model, which
       :meth:`~pcapkit.protocols.protocol.Protocol.from_data` rebuilds instead;
       the records a ``data`` given holds that Number of Records counts are
       none of them (:rfc:`9777#section-5.2.12`)
   * -
     - ``wireshark``
     - as unset, but warned of on a parse and a rebuild where they are no
       whole number of records, as ``dissect_mldrv2`` reads records to the end
       of the message, whatever Number of Records counts, and ends the frame
       "Malformed Packet" at the first field of one past it. Whole records it
       reads as further records, unflagged, which :mod:`pcapkit` keeps as
       ``data``, as Number of Records does not count them, and a fresh
       construction with them is built. A record counted whose first 20
       octets the message ends inside is refused, as below. A Report the
       capture cuts reads as unset, though Wireshark ends it "Malformed Packet"
       where the field the capture ends inside runs past the message too, as a
       rebuild of the cut Report holds the octets captured alone
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MLD message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, but a fresh construction with them is built, as Scapy builds
       a ``Raw`` past ``ICMPv6MLReport2``'s records, and on its own too a
       record counted whose first 20 octets the data ends inside is ``data``,
       and the records counted past the data no cut, as Scapy reads the octets
       left as a ``Raw``. Scapy 2.8.0 reads each record with the octets past it
       as its payload, as ``ICMPv6MLDMultAddrRec.default_payload_class`` has
       it, so reads on past the records ``records_number`` counts, where it
       counts any: fewer than 20 octets as a ``Raw``, here the Report's
       ``data``, and 20 or more as a further record, which :mod:`pcapkit` keeps
       as ``data``, as Number of Records does not count it and a construction
       of more records than it counts is refused. A ``records_number`` of 0
       leaves them all a ``Raw`` after the Report
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MLDv2 Report's records, or a record's Auxiliary Data, past
       the message,
       :meth:`ICMPv6._read_data_type_mldv2_report
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mldv2_report>`,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_aux_data_length`
     - unset
     - it is read on, warned of once and refused on a fresh construction, as
       a record's Number of Sources above is: where the message ends inside or
       before the first 20 octets of a record counted, the octets it holds of
       them are the Report's ``data``, and a record's Auxiliary Data holds the
       octets of it the message holds, as :issue:`3458` has an IGMPv3 group
       record's, all rebuilt byte-exactly. The warning names Number of
       Records, or the record's Aux Data Len, by the field the message ends
       inside. A construction fills ``aux_data`` out with zeros to the Aux
       Data Len's, and refuses octets past them, as above, where a rebuild
       writes the octets read. A Report the capture cuts inside the message
       is read as a cut, as a capture cut stays a short read (:issue:`2880`),
       even where the field the capture ends inside runs past the message,
       which ``wireshark`` refuses; so is one parsed on its own, whose end of
       the data is a cut (:rfc:`9777#section-5.2`, :rfc:`9777#section-5.2.7`)
   * -
     - ``wireshark``
     - it is refused, and so is a fresh construction whose records run past
       the octets it builds, but a count of records from the message's end on
       is read and built silently. As measured on tshark 5.0.1,
       ``dissect_mldrv2`` reads records while octets of the message are left,
       whatever Number of Records counts, and ends the frame "Malformed
       Packet" where the first of a record's Record Type, Aux Data Len, Number
       of Sources, Multicast Address and Auxiliary Data that the data does not
       hold ends past the message, whether or not the capture ends before it,
       so a Report the capture cuts there is refused too, as is one on its
       own, whose data is the message. Where that field ends inside the
       message, the frame ends "Packet size limited during capture", and the
       Report reads as unset (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MLD message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 reads it: the
       ``PacketListField`` of ``ICMPv6MLReport2`` reads the records
       ``records_number`` counts while octets are left, those of one too few
       to read whole as a ``Raw`` among them or after the record before it,
       here the Report's ``data``, and builds the count given. Auxiliary Data
       is counted in octets and read as for the Aux Data Len above
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MLD Query or MLDv2 Report the capture cuts ahead of a source
       list,
       :meth:`ICMPv6._read_data_type_mld_query
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mld_query>`,
       :meth:`ICMPv6._read_data_type_mldv2_report
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mldv2_report>`,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_query_present`,
       :class:`~pcapkit.protocols.internet.icmpv6.schema.MLDv2RecordField`
     - unset
     - it is the built-in short read: the field the capture ends inside is
       read with its missing octets as zeros, and a rebuild holds the octets
       captured alone. Inside a frame the message runs to the length the frame
       declares, so a Query declaring 28 octets or more is MLDv2's
       (:rfc:`9777#section-8.1`) and a record the capture ends inside is read,
       even inside its 20 octets ahead of its sources; on its own, the end of
       the data is a cut (:issue:`2880`)
   * -
     - ``wireshark``
     - as unset: ``dissect_icmpv6`` and ``dissect_mldrv2`` throw at the first
       field the data does not hold, ending the frame "Packet size limited
       during capture" where that field ends inside the message
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MLD message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read silently as Scapy 2.8.0 reads the octets captured, which
       ``IPv6.extract_padding`` gives it as the whole message, and rebuilt
       byte-exactly. ``_IPv6GuessPayload`` reads fewer than 24 octets of a
       Query, or 8 of a Report, as ``Raw``, so such a message is refused, and
       kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw` behind IPv6;
       and 24 to 27 of a Query as ``ICMPv6MLQuery``, so it is read as an MLDv1
       Query, the octets past its 24 its ``data``. A Query is so read whatever
       its version, which one on its own does not tell. The
       ``PacketListField`` of ``ICMPv6MLReport2`` reads no record from fewer
       than 20 octets, so the records end where the capture leaves fewer for
       one, and those are the Report's ``data``. A message on its own reads so
       too (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MLD message its IPv6 Payload Length declares short of its
       fixed part,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :data:`~pcapkit.protocols.internet.icmpv6.const.MLD_FIXED_LENGTH`
     - unset
     - it is read as cut at that length, as a capture cut there is read, the
       built-in short read (:issue:`2880`), and so as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` short of the ICMPv6
       header (:issue:`1170`); the octets captured past that length are the
       IPv6 trailer, and its frame rebuilds byte-exactly, as the length of a
       received message is the one its IPv6 Payload Length gives
       (:rfc:`2710#section-3.7`). The fixed part is the 24 octets of an MLDv1
       Query, Report or Done (:rfc:`2710#section-3`), whose receiver takes a
       shorter one for no valid message (:rfc:`2710#section-5`,
       :rfc:`2710#section-6`), and the 8 ahead of an MLDv2 Report's records
       (:rfc:`9777#section-5.2`), so a fresh construction of one short of it
       is refused (:issue:`3523`)
   * -
     - ``wireshark``
     - as unset, warned of on a parse and a rebuild and refused on a fresh
       construction, as for a value its engine flags (:issue:`3316`):
       ``dissect_icmpv6`` reads each field that length holds, then throws at
       the next, and tshark 5.0.1 marks the frame "Malformed Packet: ICMPv6"
       at every such length. One that length leaves short of the ICMPv6
       header is kept as ``Raw`` silently, as unset keeps it
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MLD message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is refused silently, so kept as ``Raw`` behind IPv6, where its frame
       rebuilds byte-exactly, as is one the capture cuts there: Scapy 2.8.0's
       ``IPv6.extract_padding`` keeps the octets that length counts, or those
       captured, the rest ``Padding``, and ``_IPv6GuessPayload`` reads them as
       ``Raw`` where they are fewer than ``icmp6typesminhdrlen`` gives for the
       type, 24 for an MLDv1 message and 8 for an MLDv2 Report (:issue:`3471`,
       :issue:`3523`) (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Router Renumbering message's body,
       :meth:`ICMPv6._read_data_type_router_renumbering
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_router_renumbering>`
     - unset
     - a Command's is read as Prefix Control Operations, each the octets its
       OpLength counts: a Match-Prefix Part, the whole Use-Prefix Parts they
       hold, and the rest as its ``data``; a Result's as Match Reports
       (:rfc:`2894#section-3.2`, :rfc:`2894#section-3.3`); and a Sequence
       Number Reset's is kept as ``data``, as any other Code's is, since
       :rfc:`2894#section-5` lays out none. An OpCode other than 1 to 3, an
       OpLength not of the form 4N+3, an Ordinal repeated in a Command, a
       UseLen and KeepLen past 128 together, or a UsePrefix of multicast or
       link-local form, is warned of on a parse and a rebuild and refused on
       construction (:rfc:`2894#section-3.2.1.1`,
       :rfc:`2894#section-3.2.1.2`, :rfc:`2894#section-4.2`); an entry past
       the message, or an OpLength short of its Match-Prefix Part, is
       refused, so kept as ``Raw`` behind IPv6
   * -
     - ``wireshark``
     - a Command's is read and built as one Match-Prefix Part then Use-Prefix
       Parts to its end, whatever its OpLength, and the values above silently,
       as ``dissect_rrenum`` reads it so and flags none of them; a Use-Prefix
       Part past the message is refused, as it throws there
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Router Renumbering message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Router Renumbering message
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Router Renumbering message's MatchLen or MatchedLen past 128,
       :meth:`ICMPv6._read_data_type_router_renumbering
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_router_renumbering>`
     - unset
     - a MatchLen is warned of on a parse and a rebuild and refused on
       construction, as :rfc:`2894#section-3.2.1.1` and
       :rfc:`2894#section-4.2` bound it; a MatchedLen is warned of on a parse,
       a rebuild and a construction, and built, as an anomaly
       (:issue:`3234`): :rfc:`2894#section-3.3` defines it as the Matched
       Prefix's length but sets it no bound, though a prefix's length is 0 to
       128 (:rfc:`2894#section-2.1`)
   * -
     - ``wireshark``
     - as unset, as for a value its engine flags (:issue:`3316`):
       ``dissect_rrenum`` flags "MatchLen is greater than 128" and "MatchedLen
       is greater than 128" (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Router Renumbering message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Router Renumbering message
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Mobile IPv6 message the capture cuts, or its IPv6 Payload
       Length declares, short of its fixed part,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :data:`~pcapkit.protocols.internet.icmpv6.const.MIPV6_FIXED_LENGTH`
     - unset
     - as for a Neighbor Discovery message above: the built-in short read
       (:issue:`2880`), fewer octets than the 4 of the ICMPv6 header kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` behind IPv6
       (:issue:`1170`), and one its IPv6 Payload Length declares that short
       read as cut at that length, the octets captured past it the IPv6
       trailer, so that its frame rebuilds byte-exactly. The fixed part is the
       8 octets of a Mobile IPv6 message (:rfc:`6275#section-6.5` to
       :rfc:`6275#section-6.8`). A fresh construction short of it is refused,
       as it lacks fields those lay out (:issue:`3751`)
   * -
     - ``wireshark``
     - as unset: ``dissect_icmpv6`` throws at the first field the data does
       not hold, ending the frame "Packet size limited during capture". For a
       message its IPv6 Payload Length declares that short, tshark 5.0.1
       reads each field that length holds, then throws at the next, marking
       the frame "Malformed Packet: ICMPv6", so it is warned of on a parse and
       a rebuild, as for a Neighbor Discovery message above (:issue:`3316`).
       One that length leaves short of the ICMPv6 header is kept as ``Raw``
       silently, as unset keeps it (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no such message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is refused silently, so kept as ``Raw`` behind IPv6, where its
       frame rebuilds byte-exactly, as Scapy 2.8.0's
       ``_IPv6GuessPayload`` reads it as ``Raw`` where the octets captured,
       or those its IPv6 Payload Length counts, are fewer than the 8
       ``icmp6typesminhdrlen`` gives for types 144 to 147; given such a
       message on its own, ``ICMPv6HAADRequest``, ``ICMPv6HAADReply``,
       ``ICMPv6MPSol`` and ``ICMPv6MPAdv`` raise at the first field it does
       not hold (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Home Agent Address Discovery Reply's octets past its whole
       addresses,
       :meth:`ICMPv6._read_data_type_haad_reply
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_haad_reply>`,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.haad_address_length`
     - unset
     - the remaining length gives the number of addresses
       (:rfc:`6275#section-6.6`), so fewer than 16 octets past the whole ones
       are warned of on a parse and a rebuild, kept as the message's
       ``data``, and refused on a fresh construction. A message the capture
       cuts is not checked, as an address may lie past the cut
   * -
     - ``wireshark``
     - it is refused, and so is a fresh construction: ``dissect_icmpv6`` reads
       16-octet addresses while octets of the message are left, and throws at
       the one the message ends inside, marking the frame "Malformed Packet"
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Mobile IPv6 message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``ICMPv6HAADReply``
       reads ``addresses`` as the whole addresses the message holds and the
       octets past them as ``Raw``; a Reply the capture cuts is read so from
       the octets captured, as ``IPv6.extract_padding`` gives Scapy those
       alone as the message (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, the options of a Mobile Prefix Solicitation or Advertisement,
       :meth:`ICMPv6._read_data_type_mp_solicitation
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mp_solicitation>`,
       :meth:`ICMPv6._read_nd_options
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_nd_options>`
     - unset
     - they are read as Neighbor Discovery options, each as the rows above
       have it (:rfc:`6275#section-6.7`, :rfc:`6275#section-6.8`)
   * -
     - ``wireshark``
     - those of a type 147 message each as the rows above have it, as
       ``dissect_icmpv6_nd_opt`` reads them. ``dissect_icmpv6`` ends a type
       146 message at the Reserved, reading none of the octets past it, so
       they are read and built silently as the message's ``data``, whatever
       they hold, and an option given to a construction is refused
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no such message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - those of a type 147 message each as the rows above have it, as Scapy
       2.8.0's ``ICMPv6MPAdv`` hands the octets past its fixed part to the
       option class ``_ICMPv6NDGuessPayload.guess_payload_class`` picks by
       each Type. ``ICMPv6MPSol`` keeps the octets past a type 146 message's
       Reserved as ``Raw``, so they are read and built silently as the
       message's ``data``, whatever they hold, and an option given to a
       construction is refused (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Certification Path message the capture cuts, or its IPv6
       Payload Length declares, short of its fixed part,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :data:`~pcapkit.protocols.internet.icmpv6.const.SEND_OPTIONS_OFFSET`
     - unset
     - as for a Neighbor Discovery message above: the built-in short read
       (:issue:`2880`), fewer octets than the 4 of the ICMPv6 header kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` behind IPv6
       (:issue:`1170`), and one its IPv6 Payload Length declares that short
       read as cut at that length, the octets captured past it the IPv6
       trailer, so that its frame rebuilds byte-exactly. The fixed part is the
       8 octets of a Certification Path Solicitation and the 12 of a
       Certification Path Advertisement (:rfc:`3971#section-6.4.1`,
       :rfc:`3971#section-6.4.2`). A fresh construction short of it is
       refused, as it lacks fields those lay out (:issue:`3751`). A receiver
       discards a Certification Path message breaking that format
       (:rfc:`3971#section-6.4.5`, :rfc:`3971#section-6.4.6`), so an
       Advertisement is checked against its 12 octets, where
       :rfc:`3971#section-6.4.2` asks for 8
   * -
     - ``wireshark``
     - as unset: ``dissect_icmpv6`` throws at the first field the data does
       not hold, ending the frame "Packet size limited during capture". For a
       message its IPv6 Payload Length declares that short, tshark 5.0.1
       reads each field that length holds, then throws at the next, marking
       the frame "Malformed Packet: ICMPv6", so it is warned of on a parse and
       a rebuild, as for a Neighbor Discovery message above (:issue:`3316`).
       One that length leaves short of the ICMPv6 header is kept as ``Raw``
       silently, as unset keeps it (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no such message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 reads no such message, keeping it as ``Raw``
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Certification Path Solicitation's or Advertisement's Code
       other than 0,
       :meth:`ICMPv6._read_data_type_cp_solicitation
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_cp_solicitation>`,
       :meth:`ICMPv6._read_data_type_cp_advertisement
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_cp_advertisement>`
     - unset
     - it is warned of on a parse and a rebuild, and refused on a
       construction, as a receiver discards a message breaking the format,
       whose Code is 0 (:rfc:`3971#section-6.4.1`,
       :rfc:`3971#section-6.4.2`, :rfc:`3971#section-6.4.5`,
       :rfc:`3971#section-6.4.6`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` reads the Code of
       a type 148 or 149 message without checking it
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``ICMP6`` reads the Code of any
       message without checking it (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Certification Path message, keeping it
       as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Certification Path Solicitation's Identifier of 0,
       :meth:`ICMPv6._read_data_type_cp_solicitation
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_cp_solicitation>`
     - unset
     - it is warned of on a parse and a rebuild, and refused on a
       construction, as a router discards a Solicitation breaking the format,
       whose Identifier is not zero (:rfc:`3971#section-6.4.1`,
       :rfc:`3971#section-6.4.5`); one the data ends inside, cut by the
       capture or by the length its frame declares, is not checked, as its
       zeros are the cut's (:issue:`2880`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` reads the
       Identifier without checking it (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Certification Path message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Certification Path message, keeping it
       as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, the options of a Certification Path Solicitation or
       Advertisement,
       :meth:`ICMPv6._read_nd_options
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_nd_options>`
     - unset
     - they are read as Neighbor Discovery options, each as the rows above
       have it (:rfc:`3971#section-6.4.1`, :rfc:`3971#section-6.4.2`)
   * -
     - ``wireshark``
     - each as the rows above have it, as ``dissect_icmpv6_nd_opt`` reads
       those of a type 148 or 149 message (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no such message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Certification Path message, keeping it
       as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Multicast Router Advertisement's Advertisement Interval,
       :meth:`ICMPv6._read_data_type_multicast_router_advertisement
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_multicast_router_advertisement>`
     - unset
     - one outside 4 to 180 seconds is warned of on a parse and a rebuild and
       refused on construction (:rfc:`4286#section-3.1.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` checks no range
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Multicast Router Discovery message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``ICMPv6MRD_Advertisement`` takes
       ``advinter`` as any octet (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an FMIPv6 message the capture cuts, or its IPv6 Payload Length
       declares, short of its fixed part,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :meth:`ICMPv6._fixed_part
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._fixed_part>`
     - unset
     - as for a Neighbor Discovery message above: the built-in short read
       (:issue:`2880`), fewer octets than the 4 of the ICMPv6 header kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` behind IPv6
       (:issue:`1170`), and one its IPv6 Payload Length declares that short
       read as cut at that length, the octets captured past it the IPv6
       trailer, so that its frame rebuilds byte-exactly. The fixed part is the
       8 octets of a Router Solicitation for Proxy Advertisement, a Proxy
       Router Advertisement, an HI or an HAck (:rfc:`5568#section-6.1.1`,
       :rfc:`5568#section-6.1.2`, :rfc:`5268#section-6.2.1`,
       :rfc:`5268#section-6.2.2`), and the 5 through the Subtype for another
       Subtype or none. A fresh construction short of it is refused, as it
       lacks fields those lay out (:issue:`3751`)
   * -
     - ``wireshark``
     - as unset: ``dissect_icmpv6`` throws at the first field the data does
       not hold, ending the frame "Packet size limited during capture". For a
       message its IPv6 Payload Length declares that short, tshark 5.0.1
       reads each field that length holds, then throws at the next, marking
       the frame "Malformed Packet: ICMPv6", so it is warned of on a parse and
       a rebuild, as for a Neighbor Discovery message above (:issue:`3316`).
       It does so for a message of 5 to 7 octets of another Subtype too,
       which is read silently as unset reads it, as the next row has it
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no FMIPv6 message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 reads no FMIPv6 message, keeping it as
       ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, the layout and options of an FMIPv6 message,
       :meth:`ICMPv6._read_data_type_fmipv6
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_fmipv6>`,
       :meth:`ICMPv6._read_nd_options
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_nd_options>`
     - unset
     - a Router Solicitation for Proxy Advertisement and a Proxy Router
       Advertisement are read as :rfc:`5568#section-6.1.1` and
       :rfc:`5568#section-6.1.2` lay them out, and an HI and an HAck as
       :rfc:`5268#section-6.2.1` and :rfc:`5268#section-6.2.2` do, as
       :rfc:`5568#section-1` lets a receiver; their options are read as
       Neighbor Discovery options, each as the rows above have it. Another
       Subtype keeps its octets past the Subtype as ``data``, as no
       specification lays out an ICMPv6 message for it, with no superset
       decoding (:issue:`2853`). The Code, and an HI's S flag set with Code
       1, are not checked, as neither RFC gives a receiver a rule to discard
       a message by them
   * -
     - ``wireshark``
     - as unset for Subtypes 2 to 5, the options each as the rows above have
       it, as ``dissect_icmpv6_nd_opt`` reads them. Another Subtype keeps its
       body as unset does, as no specification lays one out, where
       ``dissect_icmpv6`` skips the octet after the Subtype with no field,
       then reads an Identifier and options, as for the Duplicate Address
       messages' Code Suffix 5 to 15 below
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no FMIPv6 message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, its options each as the rows above have them, as each
       option's reader follows its own rows whatever message holds it: Scapy
       2.8.0 reads no FMIPv6 message, keeping it as ``Raw``
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an FMIPv6 HI or HAck, Subtype 4 or 5,
       :meth:`ICMPv6._read_data_type_fmipv6
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_fmipv6>`
     - unset
     - it is warned of on a parse and a rebuild, which stays byte-exact, and
       refused on a construction, as :rfc:`5568#section-1` bars a sender from
       an ICMPv6 HI or HAck, deprecating Subtypes 4 and 5
       (:rfc:`5568#section-11`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` reads it as
       :rfc:`5268` lays it out, with no expert info
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no FMIPv6 message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no FMIPv6 message, keeping it as ``Raw``
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, the layout and options of an FMIPv6 message of type 150,
       :meth:`ICMPv6._read_fmipv6_body
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_fmipv6_body>`
     - unset
     - Subtypes 2 to 5 are read as :rfc:`4068#section-6.1.1` to
       :rfc:`4068#section-6.2.2` lay them out, their options as Neighbor
       Discovery options, each as the rows above have it. None is warned of
       as deprecated, as :rfc:`5568#section-1` bars the HI and HAck of type
       154 alone; the Code, and an HI's S flag set with Code 1, are not
       checked, as for type 154
   * -
     - ``wireshark``
     - as unset, as ``dissect_icmpv6`` reads type 150 as it reads type 154,
       with no expert info (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Experimental Mobility message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Experimental Mobility message, keeping
       it as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an ILNPv6 Locator Update's Num of Locs of zero,
       :meth:`ICMPv6._read_data_type_ilnpv6_locator_update
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_ilnpv6_locator_update>`
     - unset
     - it is warned of on a parse and a rebuild and refused on construction
       (:rfc:`6743#section-2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` reads the locators
       it counts, none, with no expert info (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no ILNPv6 Locator Update (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no ILNPv6 Locator Update
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Duplicate Address Request or Confirmation the capture cuts,
       or its IPv6 Payload Length declares, short of its fixed part,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :meth:`ICMPv6._fixed_part
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._fixed_part>`
     - unset
     - as for a Neighbor Discovery message above: a receiver discards one of
       an ICMP length under 32 (:rfc:`6775#section-8.2.1`), the fixed part of
       Code Suffix 0, which a longer ROVR extends (:rfc:`8505#section-4.2`),
       so a fresh construction of one short of it is refused; a Code Suffix
       sizing no ROVR has none
   * -
     - ``wireshark``
     - as for a Neighbor Discovery message above, warned of as tshark 5.0.1
       marks such a frame "Malformed Packet: ICMPv6"
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Duplicate Address message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Duplicate Address message, keeping it
       as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, the layout and options of a Duplicate Address Request or
       Confirmation,
       :meth:`ICMPv6._read_data_type_duplicate_address
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_duplicate_address>`,
       :meth:`ICMPv6._read_nd_options
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_nd_options>`
     - unset
     - as drawn at the top of this page: the Status takes the low six bits of
       its octet, inferred from :rfc:`9010#section-8`, which narrows the ARO
       and EARO Status so but names no DAR or DAC; an EDAR's octet holds the
       P-Field (:rfc:`9685#section-7.2`), and one of P-Field 3 a Prefix
       (:rfc:`9926#section-7.3`). A message of a Code Suffix that
       :rfc:`8505#section-4.2` sizes no ROVR for keeps its body as ``data``,
       with no superset decoding (:issue:`2853`). An EDAC answering a Prefix is
       not told apart from one answering an address, so reads an address. The
       options are read as Neighbor Discovery options, each as the rows above
       have it: those :rfc:`8929#section-3.1` adds to an EDAR and EDAC, and
       those the checks of :rfc:`6775#section-8.2.1` take a DAR and DAC to hold
   * -
     - ``wireshark``
     - it is read and built as ``dissect_icmpv6`` reads it, each form
       rebuilding byte-exactly: the Status is its whole octet, an :class:`int`
       where that is past the registry, an EDAR's too, so no P-Field or Prefix
       is read; a Registered Address is read under P-Field 3; and no option is
       read, the octets past that address being ``data``, so an option given
       to a construction is refused. A Code Suffix 5 to 15 keeps its body as
       unset does, as no specification lays out one past 4, where
       ``dissect_icmpv6`` reads the 32-octet layout of Code Suffix 0, its
       EUI-64 included, and so flags a message of 4 to 31 octets
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Duplicate Address message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, its options each as the rows above have them, as each
       option's reader follows its own rows whatever message holds it: Scapy
       2.8.0 reads no Duplicate Address message, keeping it as ``Raw``
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Duplicate Address Request or Confirmation breaking a rule of
       its fields,
       :meth:`ICMPv6._read_data_type_duplicate_address
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_duplicate_address>`
     - unset
     - it is warned of on a parse and a rebuild, and refused on a
       construction (:issue:`3234`): a Code Suffix 0 DAR's Status other than 0
       (:rfc:`6775#section-4.4`), a Code Suffix 0 message's multicast
       Registered Address (:rfc:`6775#section-8.2.1`), an EDAR's P-Field 1 for
       an address or Prefix that is not multicast, or another for one that is
       (:rfc:`9685#section-7.3`), and its Prefix Length outside 16 to 120
       (:rfc:`9926#section-7.3`). A field the data ends inside is not checked,
       as its zeros are the cut's (:issue:`2880`). The Code Prefix, reserved
       bits and Prefix padding a receiver ignores are kept as read
       (:rfc:`8505#section-4.2`, :rfc:`9010#section-8` by inference,
       :rfc:`9685#section-7.2`, :rfc:`9926#section-7.3`), checked as a
       reserved bit set is below
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` checks none of
       these fields, reading no P-Field or Prefix Length
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Duplicate Address message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no Duplicate Address message, keeping it
       as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, an MPL Control Message's Code other than 0,
       :meth:`ICMPv6._read_data_type_mpl_control_message
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mpl_control_message>`
     - unset
     - it is read silently and its MPL Seed Info entries decoded, as
       :rfc:`7731#section-6.2` gives Code 0 but no rule for a receiver
   * -
     - ``wireshark``
     - it is warned of on a parse, a rebuild and a construction, and built, as
       for a value its engine flags that the RFC allows (:issue:`3354`), and no
       entry is decoded, the octets after the header kept as ``data``:
       ``dissect_mpl_control`` flags "Code must be 0" and reads no entry
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no MPL Control Message (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no MPL Control Message
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Node Information Query's Subject Name, and a Node Name
       Reply's names,
       :meth:`ICMPv6._read_node_name
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_node_name>`
     - unset
     - a name is read in DNS wire format (:rfc:`4620#section-4`), a
       single-component one as a label and two zero-length labels, and a
       Reply's pointers count from the Data field's first octet
       (:rfc:`4620#section-6.2`). A pointer in a Query, where compression
       "MUST NOT be used" (:rfc:`4620#section-4`), and a name over the 255
       octets of :rfc:`1035#section-2.3.4` are warned of on a parse and a
       rebuild, and refused on a fresh construction. A name whose pointers
       loop, running past the Data, or holding a label other than a plain
       label or a pointer (:rfc:`1035#section-3.1`) is refused, the message
       kept as ``Raw`` behind IPv6
   * -
     - ``wireshark``
     - a pointer in a Query and a name over 255 octets are read and built
       silently, as ``dissect_nodeinfo`` reads a name with ``get_dns_name``,
       which counts the pointers from the name's own first octet, an offset no
       RFC defines. Pointers back to a target followed, or past the 255th, are
       read silently too, the name's text :obj:`None` there and where it is
       over 255 octets, as ``expand_dns_name`` writes
       ``<Name contains a pointer that loops>`` or ``<Name too long>``. A name
       running past the Data is refused, as tshark 5.0.1 marks the frame
       "Malformed Packet: ICMPv6". A label other than a plain label or a
       pointer is refused, where ``expand_dns_name`` reads it, as the labels
       :rfc:`6891#section-5` deprecates have no place in an
       :rfc:`4620#section-4` name, whose model holds plain labels alone
       (:file:`dissectors/packet-icmpv6.c`, :file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Node Information message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - each is read and built silently, and one unset refuses is kept, as
       silently, with the octets after it as the message's ``data``, as Scapy
       2.8.0 keeps a name as its octets, which only ``i2repr`` decodes
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Node Information Query's Data,
       :meth:`ICMPv6._read_data_type_node_information_query
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_node_information_query>`,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.icmpv6_data_selector`
     - unset
     - the Code declares it: an IPv6 address for 0, a name or nothing for 1,
       and an IPv4 address for 2 (:rfc:`4620#section-4`), so Data short of
       the address, none included, is refused, the message kept as ``Raw``
       behind IPv6; the octets past the Subject are kept as the message's
       ``data``. A NOOP Query's Data, whose Code is ignored
       (:rfc:`4620#section-6.1`), another Code's, and that of a message the
       capture cuts, as the Subject may lie past the cut, are kept as captured
   * -
     - ``wireshark``
     - a Query of Code 0 or 2 whose Data is empty is read and built silently,
       with no Subject, as ``dissect_nodeinfo`` reads none there; Data ending
       inside the address is refused, as tshark 5.0.1 marks the frame
       "Malformed Packet: ICMPv6" (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Node Information message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, but a message the capture cuts is read from the octets
       captured, as ``IPv6.extract_padding`` gives Scapy 2.8.0 those alone as
       the message, and one its IPv6 Payload Length declares short of its
       Nonce's end is read as cut there, as ``extract_padding`` keeps the
       octets that length counts and ``NonceField`` reads a short Nonce. One
       that so ends short of its Flags, 8 octets in, is refused silently,
       kept as ``Raw`` behind IPv6, where its frame rebuilds byte-exactly, as
       ``_niquery_guesser`` reads 6 octets or fewer as ``Raw`` and the class
       it guesses for 7 raises inside its Flags, the octets kept as ``Raw``.
       The header :meth:`~pcapkit.protocols.protocol.Protocol.from_data`
       makes from a data model another value read cut short of its Subject's
       end reads as that parse read it. A Query whose Qtype is not 0, 2, 3 or
       4 is refused, kept as ``Raw`` behind IPv6, and so is a fresh
       construction, a rebuild warning of it, as ``_niquery_guesser`` reads
       such a Query as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a successful Node Information Reply's Data,
       :meth:`ICMPv6._read_data_type_node_information_response
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_node_information_response>`,
       :meth:`ICMPv6.unpack
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.icmpv6_data_selector`
     - unset
     - the Qtype lays it out (:rfc:`4620#section-4`). A Node Name Reply's is a
       TTL and names to its end (:rfc:`4620#section-6.2`), so Data of 1 to 3
       octets is refused, the message kept as ``Raw`` behind IPv6, and a zero
       octet where a name would start is the root name. An address Reply's is
       pairs of a TTL and an address (:rfc:`4620#section-6.3`,
       :rfc:`4620#section-6.4`), so octets past the whole pairs are warned of
       on a parse and a rebuild, kept as read, and refused on a fresh
       construction, and so is a TTL other than zero in either Reply, since
       each "MUST be zero". That of a message the capture cuts is kept as
       captured, as a name or a pair may lie past the cut
   * -
     - ``wireshark``
     - as unset, but a zero octet where a name would start ends the names,
       kept with the octets after it as the message's ``data``, so that a
       single-component name is read as fully qualified and its second
       zero-length label as that zero; octets past the whole pairs are
       refused, as tshark 5.0.1 marks the frame "Malformed Packet: ICMPv6",
       but a Reply of Code 1 or 2 holding them is read silently, its Data kept
       in ``data`` with no superset decoding, though tshark marks that frame
       so too; and a TTL other than zero is read and built silently, as
       ``dissect_nodeinfo`` checks no TTL (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Node Information message
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - Data of 1 to 3 octets, octets past the whole pairs and a TTL other than
       zero are read and built silently, as Scapy 2.8.0 reads the first two as
       ``Raw`` and checks no TTL. A message the capture cuts, or its IPv6
       Payload Length declares short of its Nonce's end, is read as for a
       Query, so one short of its Flags, 8 octets in, is refused silently,
       kept as ``Raw`` behind IPv6, as ``_niquery_guesser`` reads one of Code 0
       and 6 octets or fewer so, and the class it guesses for 7, or for Code 1
       or 2, fails to dissect it. A Reply whose Code is not 0, 1 or 2 is
       refused, as for a Query's Qtype (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a reserved or unassigned bit set, in a message or an option or
       entry it holds, :meth:`ICMP._check_reserved
       <pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved>`
     - unset
     - one of :data:`~pcapkit.protocols.internet.icmpv6.const.RESERVED_BITS`,
       which a sender zeroes, is warned of on a parse and a rebuild and
       refused on a construction (:issue:`3234`); one of
       :data:`~pcapkit.protocols.internet.icmpv6.const.SPARE_BITS`, which no
       RFC zeroes, is warned of on a construction too, and built. Either is
       kept as read, as a receiver ignores it (:rfc:`4861#section-6.1.1`); a
       message the capture cuts is checked for the bits captured, as the
       zeros the cut leaves warn of nothing (:issue:`2880`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_icmpv6`` reads each such
       field with no check (:file:`dissectors/packet-icmpv6.c`); tshark 5.0.1
       shows the Reserved of a type 146, 147, 149, 150 or 154 message, and of
       a CGA, RSA Signature, Timestamp, Certificate or Proxy Signature
       option, the Padding of a CGA or Trust Anchor option, the Res and
       Reserved of a 6LoWPAN Context option and its Context Prefix past the
       Context Length, and the flags' Reserved of an Address Registration
       option and its TID of a T flag unset, set with no expert info, and
       its Status octet's reserved bits as the Reserved of an NA's, or in an
       NS as the F flag and a Prefix Length. A Crypto-ID Parameters or NDP
       Signature option's are as unset, as tshark reads none of their fields
   * -
     - ``dpkt``
     - it is read and built silently in a Destination Unreachable or Time
       Exceeded, whose second word ``ICMP6.Error`` reads as ``pad``, and as
       unset elsewhere, as ``ICMP6`` reads no other message holding such a
       field (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 reads each such field
       with no check, but as unset in a Router Renumbering, Certification
       Path Advertisement, Experimental Mobility, FMIPv6, ILNPv6 Locator
       Update, Duplicate Address or Extended Echo message, or a CGA, RSA
       Signature, Timestamp, Trust Anchor, Certificate, Proxy Signature,
       Address Registration, 6LoWPAN Context, Crypto-ID Parameters or NDP
       Signature option, which it reads none
       of, the options as
       ``ICMPv6NDOptUnknown``,
       but for an RSA or Proxy Signature one of Length 1 or 2, which
       :mod:`pcapkit` reads so too, as the row for a Neighbor Discovery
       option's Length has it (:file:`scapy/layers/inet6.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.icmpv6.schema

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.internet.icmpv6.schema.nd_option_length_mimic``, with no
   alias: the ``nd_option_length`` site of
   :data:`pcapkit.protocols.internet.icmpv6.mimic.MIMIC_RULES` holds its verdicts
   (:issue:`4338`, :issue:`4356`).

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ICMPv6
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ICMPv6Type
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.Unknown
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.DestinationUnreachable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.PacketTooBig
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.TimeExceeded
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ParameterProblem
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MLDQuery
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MLDv2QueryExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MLDv1
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MLDv2Report
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MulticastAddressRecord
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MLDv2RecordField
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RouterRenumbering
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NodeInformation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.HomeAgentAddressDiscoveryRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.HomeAgentAddressDiscoveryReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MobilePrefixSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MobilePrefixAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.CertificationPathSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.CertificationPathAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ExperimentalMobility
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MulticastRouterAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MulticastRouterDiscovery
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.FMIPv6
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ILNPv6LocatorUpdate
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.DuplicateAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MPLControlMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ExtendedEchoRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ExtendedEchoReply
   :members:
   :show-inheritance:

Neighbor Discovery Schemas
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RouterSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RouterAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NeighborSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NeighborAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.Redirect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.InverseNeighborDiscovery
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.UnknownOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.LinkLayerAddressOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.PrefixInformationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RedirectedHeaderOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MTUOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.AdvertisementIntervalOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.HomeAgentInformationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.AddressListOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.CGAOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.SignatureOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.TimestampOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NonceOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.TrustAnchorOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.CertificateOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RouteInformationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RDNSSOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RAFlagsExtensionOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.DNSSLOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.AddressRegistrationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.SixLoWPANContextOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.AuthoritativeBorderRouterOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.SixLoWPANCapabilityIndicationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.CaptivePortalOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.PREF64Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.CryptoIDParametersOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NDPSignatureOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NDOptionField
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.icmpv6_data_selector
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.mldv2_query_present
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.mldv2_record_count
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.mldv2_source_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.mldv2_record_source_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.mldv2_aux_data_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.nd_option_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.nd_option_octets
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.link_layer_address_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.address_list_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.rdnss_address_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.haad_address_length
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.nd_options
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.duplicate_address_edar
.. autofunction:: pcapkit.protocols.internet.icmpv6.schema.fmipv6_message_present

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MLDv2QueryFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RAFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.NAFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.PrefixInformationFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RouteInformationFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.SENDTimestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.PREF64Lifetime
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.AddressRegistrationFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.SixLoWPANContextFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.RouterRenumberingFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.HAADFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.MPAFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.FMIPv6HIFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.CryptoIDLength
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.DuplicateAddressStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.EDARFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.EDARPrefixLength
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ExtendedEchoRequestFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.schema.ExtendedEchoReplyFlags
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.internet.icmpv6.data

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.ICMPv6
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.Unknown
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.DestinationUnreachable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.PacketTooBig
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.TimeExceeded
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.ParameterProblem
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MLDv1
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MLDv2Query
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MLDv2Report
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MulticastAddressRecord
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RouterRenumbering
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.PrefixControlOperation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.UsePrefixPart
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MatchReport
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NodeInformationQuery
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NodeInformationResponse
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NodeName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NodeAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.HomeAgentAddressDiscoveryRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.HomeAgentAddressDiscoveryReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MobilePrefixSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MobilePrefixAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CertificationPathSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CertificationPathAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.ExperimentalMobility
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.FMIPv6Message
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MulticastRouterAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MulticastRouterDiscovery
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.FMIPv6
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.ILNPv6LocatorUpdate
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.ILNPLocator
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.DuplicateAddressRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.DuplicateAddressConfirmation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MPLControlMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MPLSeedInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.ExtendedEchoRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.ExtendedEchoReply
   :members:
   :show-inheritance:

Neighbor Discovery Models
~~~~~~~~~~~~~~~~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RouterSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RouterAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NeighborSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NeighborAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.Redirect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.InverseNeighborDiscovery
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.UnknownOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.LinkLayerAddressOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.PrefixInformationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RedirectedHeaderOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.MTUOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.AdvertisementIntervalOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.HomeAgentInformationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.AddressListOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CGAOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CGAParameters
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.SignatureOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.TimestampOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NonceOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.TrustAnchorOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CertificateOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RouteInformationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RDNSSOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RAFlagsExtensionOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.DNSSLOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CompressedName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.RawName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.AddressRegistrationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.SixLoWPANContextOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.AuthoritativeBorderRouterOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.SixLoWPANCapabilityIndicationOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CaptivePortalOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.PREF64Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.CryptoIDParametersOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv6.data.NDPSignatureOption
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.internet.icmpv6.const

.. autodata:: pcapkit.protocols.internet.icmpv6.const.PREF64_PREFIX_LENGTH
.. autodata:: pcapkit.protocols.internet.icmpv6.const.MLDV2_QUERY_SOURCES_OFFSET
.. autodata:: pcapkit.protocols.internet.icmpv6.const.MLD_FIXED_LENGTH
.. autodata:: pcapkit.protocols.internet.icmpv6.const.IND_REQUIRED_OPTIONS
.. autodata:: pcapkit.protocols.internet.icmpv6.const.ND_MESSAGE_TYPES
.. autodata:: pcapkit.protocols.internet.icmpv6.const.ND_OPTIONS_OFFSET
.. autodata:: pcapkit.protocols.internet.icmpv6.const.NI_FLAGS
.. autodata:: pcapkit.protocols.internet.icmpv6.const.MIPV6_FIXED_LENGTH
.. autodata:: pcapkit.protocols.internet.icmpv6.const.SEND_OPTIONS_OFFSET
.. autodata:: pcapkit.protocols.internet.icmpv6.const.FMIPV6_OPTIONS_OFFSET
.. autodata:: pcapkit.protocols.internet.icmpv6.const.DUPLICATE_ADDRESS_ROVR_LENGTH
.. autodata:: pcapkit.protocols.internet.icmpv6.const.DUPLICATE_ADDRESS_OPTIONS_OFFSET
.. autodata:: pcapkit.protocols.internet.icmpv6.const.MPL_SEED_ID_LENGTH
.. autodata:: pcapkit.protocols.internet.icmpv6.const.RESERVED_BITS
.. autodata:: pcapkit.protocols.internet.icmpv6.const.RESERVED_WHERE
.. autodata:: pcapkit.protocols.internet.icmpv6.const.SPARE_BITS
.. autodata:: pcapkit.protocols.internet.icmpv6.const.TRUST_ANCHOR_SKI_HASHES
.. autodata:: pcapkit.protocols.internet.icmpv6.const.TRUST_ANCHOR_EXPERIMENTAL
.. autodata:: pcapkit.protocols.internet.icmpv6.const.CODE_REGISTRIES

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.icmpv6.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.icmpv6.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol_for_IPv6
