ICMPv4 - Internet Control Message Protocol
==========================================

.. module:: pcapkit.protocols.internet.icmpv4
.. module:: pcapkit.protocols.internet.icmpv4.protocol

:mod:`pcapkit.protocols.internet.icmpv4.protocol` contains
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` only,
which implements the extractor for Internet Control
Message Protocol (ICMP) [*]_, whose structure is:

======= ========= ======================= ===================================
Octets      Bits        Name                    Description
======= ========= ======================= ===================================
  0           0   ``icmpv4.type``           Type
  1           8   ``icmpv4.code``           Code
  2          16   ``icmpv4.checksum``       Checksum
  4          32   ``icmpv4.data``           Message Body
======= ========= ======================= ===================================

.. versionadded:: 1.6.0

.. versionchanged:: 1.13.0

   Each type a specification lays out is read and made. Destination
   Unreachable, Time Exceeded and Parameter Problem read the length attribute
   of :rfc:`4884` from their second word, so ``unused`` keeps what is left of
   it, and the ICMP Extension Structure after the original datagram field
   (:issue:`2983`).

   A bit set in an unused or Reserved field, which its specification has the
   sender zero, is warned of on a parse and a rebuild and refused on a
   construction (:issue:`3886`).

.. autoclass:: pcapkit.protocols.internet.icmpv4.protocol.ICMPv4
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. autoattribute:: __type__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_type
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_data_type_none
   .. automethod:: _read_data_type_echo
   .. automethod:: _read_data_type_destination_unreachable
   .. automethod:: _read_data_type_source_quench
   .. automethod:: _read_data_type_redirect
   .. automethod:: _read_data_type_router_advertisement
   .. automethod:: _read_data_type_router_solicitation
   .. automethod:: _read_data_type_time_exceeded
   .. automethod:: _read_data_type_parameter_problem
   .. automethod:: _read_data_type_timestamp
   .. automethod:: _read_data_type_information
   .. automethod:: _read_data_type_address_mask
   .. automethod:: _read_data_type_traceroute
   .. automethod:: _read_data_type_datagram_conversion_error
   .. automethod:: _read_data_type_where_are_you
   .. automethod:: _read_data_type_i_am_here
   .. automethod:: _read_data_type_mobile_registration_request
   .. automethod:: _read_data_type_mobile_registration_reply
   .. automethod:: _read_data_type_domain_name_request
   .. automethod:: _read_data_type_domain_name_reply
   .. automethod:: _read_data_type_skip
   .. automethod:: _read_data_type_photuris
   .. automethod:: _read_data_type_experimental_mobility
   .. automethod:: _read_data_type_extended_echo_request
   .. automethod:: _read_data_type_extended_echo_reply
   .. automethod:: _make_data_type_none
   .. automethod:: _make_data_type_echo
   .. automethod:: _make_data_type_destination_unreachable
   .. automethod:: _make_data_type_source_quench
   .. automethod:: _make_data_type_redirect
   .. automethod:: _make_data_type_router_advertisement
   .. automethod:: _make_data_type_router_solicitation
   .. automethod:: _make_data_type_time_exceeded
   .. automethod:: _make_data_type_parameter_problem
   .. automethod:: _make_data_type_timestamp
   .. automethod:: _make_data_type_information
   .. automethod:: _make_data_type_address_mask
   .. automethod:: _make_data_type_traceroute
   .. automethod:: _make_data_type_datagram_conversion_error
   .. automethod:: _make_data_type_where_are_you
   .. automethod:: _make_data_type_i_am_here
   .. automethod:: _make_data_type_mobile_registration_request
   .. automethod:: _make_data_type_mobile_registration_reply
   .. automethod:: _make_data_type_domain_name_request
   .. automethod:: _make_data_type_domain_name_reply
   .. automethod:: _make_data_type_skip
   .. automethod:: _make_data_type_photuris
   .. automethod:: _make_data_type_experimental_mobility
   .. automethod:: _make_data_type_extended_echo_request
   .. automethod:: _make_data_type_extended_echo_reply
   .. automethod:: _make_router_addresses
   .. automethod:: _read_discovery_extensions
   .. automethod:: _make_discovery_extensions
   .. automethod:: _read_domain_names
   .. automethod:: _make_domain_names
   .. automethod:: _checksum_octets

.. _mimic-mode-icmpv4:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. The sites of the ICMP
Extension Structure are on :ref:`the ICMP page <mimic-mode-icmp>`. Wireshark
reads the octets after an Extended Echo Reply's second word as an extension
structure (:file:`dissectors/packet-icmp.c`), which :mod:`pcapkit` keeps as
their octets, as :rfc:`8335#section-3` lays out none there, with no superset
decoding, ruled in review of :pr:`2874` (:issue:`2853`).

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - ICMPv4, a Router Advertisement code, :meth:`ICMPv4._read_data_type_router_advertisement
       <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_router_advertisement>`
     - unset
     - one other than 0 and 16 is read on and warned of, and refused on construction
       (:rfc:`1256#section-5.2`, :rfc:`5944#section-2.1`)
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_icmp`` names it an unknown code
       and flags none (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - it is read silently and built, as ``ICMP`` checks no code
       (:file:`dpkt/icmp.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``ICMP`` checks no code
       (:file:`scapy/layers/inet.py`)
   * - ICMPv4, a Router Advertisement of no address, :meth:`ICMPv4._read_data_type_router_advertisement
       <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_router_advertisement>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`1256#section-5.2`)
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_icmp`` checks no count
       (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP`` reads no field of a Router Advertisement
       (:file:`dpkt/icmp.py`)
   * -
     - ``scapy``
     - as unset: ``ICMP`` reads no field of a Router Advertisement
       (:file:`scapy/layers/inet.py`)
   * - ICMPv4, a Router Advertisement entry size short of two words, :meth:`ICMPv4._read_data_type_router_advertisement
       <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_router_advertisement>`
     - unset
     - it is read on, its entries not decoded, and warned of, and refused on
       construction (:rfc:`1256#section-5.2`)
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_icmp`` decodes the entries at an
       entry size of 2 alone and flags no other (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP`` reads no field of a Router Advertisement
       (:file:`dpkt/icmp.py`)
   * -
     - ``scapy``
     - as unset: ``ICMP`` reads no field of a Router Advertisement
       (:file:`scapy/layers/inet.py`)
   * - ICMPv4, a Router Solicitation code, :meth:`ICMPv4._read_data_type_router_solicitation
       <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_router_solicitation>`
     - unset
     - one other than 0 is read on and warned of, and refused on construction
       (:rfc:`1256#section-4.2`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_icmp`` flags a code other than 0
       (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - it is read silently and built, as ``ICMP`` checks no code
       (:file:`dpkt/icmp.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``ICMP`` checks no code
       (:file:`scapy/layers/inet.py`)
   * - ICMPv4, an FMIPv4 message code, :meth:`ICMPv4._read_data_type_experimental_mobility
       <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_experimental_mobility>`
     - unset
     - one its subtype does not define is read on and warned of, and refused on
       construction (:rfc:`4988#section-5`)
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_icmp`` names no code of type 41
       and flags none (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - it is read silently and built, as ``ICMP`` checks no code
       (:file:`dpkt/icmp.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``ICMP`` checks no code
       (:file:`scapy/layers/inet.py`)
   * - ICMPv4, an FMIPv4 message's checksum, :meth:`ICMPv4._checksum_octets
       <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._checksum_octets>`
     - unset
     - on a read and on a build, the sum takes the Reserved bits as 0, the octet
       after the subtype but an HI's S and U flags (:rfc:`4988#section-5.3` to
       :rfc:`4988#section-5.6`)
   * -
     - ``wireshark``
     - on a read and on a build, the sum covers the message as it is, as
       ``dissect_icmp`` sums every octet but the checksum's and has no type 41
       case past its name (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as ``wireshark``, as ``ICMP.__bytes__`` sums the message as packed, a type
       41 body kept as octets, and ``ICMP.unpack`` verifies none
       (:file:`dpkt/icmp.py`)
   * -
     - ``scapy``
     - as ``wireshark``, as ``ICMP.post_build`` sums the message as built, and a
       dissection verifies none (:file:`scapy/layers/inet.py`)
   * - ICMPv4, an unused or reserved bit set, :meth:`ICMP._check_reserved
       <pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved>`
     - unset
     - one of :data:`~pcapkit.protocols.internet.icmpv4.const.RESERVED_BITS`,
       which a sender zeroes, is warned of on a parse and a rebuild and
       refused on a construction (:issue:`3234`), and kept as read, as a
       receiver does not use it (:rfc:`792`); a message the capture cuts is
       checked for the octets captured (:issue:`2880`)
   * -
     - ``wireshark``
     - it is read and built silently in a Destination Unreachable, Time
       Exceeded, Parameter Problem or Extended Echo message, whose field
       ``dissect_icmp`` reads with no check, and as unset elsewhere, as it
       decodes no other such field (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - it is read and built silently in a Destination Unreachable, Source
       Quench or Time Exceeded, whose second word ``ICMP`` reads into ``pad``,
       and ``mtu`` too in a Destination Unreachable; as unset elsewhere, as it
       reads no other such field (:file:`dpkt/icmp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``ICMP`` reads the second word of
       any type, which holds each such field, with no check
       (:file:`scapy/layers/inet.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.icmpv4.schema

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.ICMPv4
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.ICMPv4Type
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.Unknown
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.DestinationUnreachable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.TimeExceeded
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.ParameterProblem
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.SourceQuench
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.Redirect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.RouterAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.RouterSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.Timestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.Information
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.AddressMask
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.Traceroute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.DatagramConversionError
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.WhereAreYou
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.IAmHere
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.MobileRegistrationRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.MobileRegistrationReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.DomainNameRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.DomainNameReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.SKIP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.Photuris
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.ExperimentalMobility
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.ExtendedEchoRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.schema.ExtendedEchoReply
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.icmpv4.schema.icmpv4_data_selector

Data Models
-----------

.. module:: pcapkit.protocols.internet.icmpv4.data

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.ICMPv4
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.Unknown
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.DestinationUnreachable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.TimeExceeded
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.ParameterProblem
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.SourceQuench
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.Redirect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.RouterAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.RouterAdvertisement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.RouterSolicitation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.Timestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.Information
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.AddressMask
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.Traceroute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.DatagramConversionError
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.DiscoveryExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.WhereAreYou
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.IAmHere
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.MobileRegistrationRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.MobileRegistrationReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.DomainNameRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.DomainName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.DomainNameReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.SKIP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.Photuris
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.ExperimentalMobility
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.ExtendedEchoRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmpv4.data.ExtendedEchoReply
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.internet.icmpv4.const

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.icmpv4.const.RESERVED_BITS
.. autodata:: pcapkit.protocols.internet.icmpv4.const.RESERVED_WHERE
.. autodata:: pcapkit.protocols.internet.icmpv4.const.CODE_REGISTRIES

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.icmpv4.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.icmpv4.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol
