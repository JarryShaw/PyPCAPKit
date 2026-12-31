RADIUS - Remote Authentication Dial In User Service
===================================================

.. module:: pcapkit.protocols.application.radius
.. module:: pcapkit.protocols.application.radius.protocol

:mod:`pcapkit.protocols.application.radius.protocol` contains
:class:`~pcapkit.protocols.application.radius.protocol.RADIUS`, which implements
the extractor for the Remote Authentication Dial In User Service (RADIUS) [*]_
packet of :rfc:`2865`, whose structure is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``radius.code``            Code
   ------ ----- -------------------------- ------------------------------------
   1          8 ``radius.identifier``      Identifier
   ------ ----- -------------------------- ------------------------------------
   2         16 ``radius.length``          Length of the packet
   ------ ----- -------------------------- ------------------------------------
   4         32 ``radius.authenticator``   Authenticator
   ------ ----- -------------------------- ------------------------------------
   20       160 ``radius.attributes``      Attributes
   ====== ===== ========================== ====================================

UDP ports 1812, 1813 and 3799 carry it, for authentication and authorization
(:rfc:`2865`), accounting (:rfc:`2866`) and dynamic authorization (:rfc:`5176`);
1645, 1646 and 1700, its ports before :rfc:`2865`, :rfc:`2866` and :rfc:`3576`,
IANA assigns to other services. Each
value is decoded by its attribute's data type (:rfc:`8044`), Extended and Long
Extended Type attributes by their ``Type.Extended-Type`` (:rfc:`6929`), and the
EAP-Message attributes are joined and parsed as
:class:`~pcapkit.protocols.link.eap.protocol.EAP` (:rfc:`3579#section-3.1`).
User-Password, Message-Authenticator and the other values of data type
``string`` keep their octets. A value of data type ``enum`` reads as the member of
its attribute's value registry (:mod:`pcapkit.const.radius`) that lists it, and
as an integer otherwise; a Tunnel-Type or Tunnel-Medium-Type reads as one only
with its Tag octet ``0`` (:rfc:`2868#section-3.1`).
A capture cut inside an attribute keeps the attributes before it, and that
attribute's octets as ``remainder``, so the packet rebuilds as captured.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.radius.protocol.RADIUS
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __attribute__
      :no-value:
   .. autoattribute:: __parse_keys__

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: code

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_attribute
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _read_radius_attributes
   .. automethod:: _make_radius_attributes
   .. automethod:: _make_radius_remainder
   .. automethod:: _read_attr_unknown
   .. automethod:: _read_attr_text
   .. automethod:: _read_attr_string
   .. automethod:: _read_attr_ipv4addr
   .. automethod:: _read_attr_integer
   .. automethod:: _read_attr_enum
   .. automethod:: _read_attr_vsa
   .. automethod:: _read_attr_time
   .. automethod:: _read_attr_concat
   .. automethod:: _read_attr_ipv6addr
   .. automethod:: _read_attr_ifid
   .. automethod:: _read_attr_ipv6prefix
   .. automethod:: _read_attr_integer64
   .. automethod:: _read_attr_ipv4prefix
   .. automethod:: _read_attr_tlv
   .. automethod:: _read_attr_extended
   .. automethod:: _read_attr_long_extended
   .. automethod:: _read_attr_evs
   .. automethod:: _make_attr_unknown
   .. automethod:: _make_attr_text
   .. automethod:: _make_attr_string
   .. automethod:: _make_attr_ipv4addr
   .. automethod:: _make_attr_integer
   .. automethod:: _make_attr_enum
   .. automethod:: _make_attr_vsa
   .. automethod:: _make_attr_time
   .. automethod:: _make_attr_concat
   .. automethod:: _make_attr_ipv6addr
   .. automethod:: _make_attr_ifid
   .. automethod:: _make_attr_ipv6prefix
   .. automethod:: _make_attr_integer64
   .. automethod:: _make_attr_ipv4prefix
   .. automethod:: _make_attr_tlv
   .. automethod:: _make_attr_extended
   .. automethod:: _make_attr_long_extended
   .. automethod:: _make_attr_evs
   .. automethod:: _read_radius_value
   .. automethod:: _make_radius_value
   .. automethod:: _read_radius_fragment
   .. automethod:: _check_radius_concat
   .. automethod:: _lookup_radius_attribute
   .. automethod:: _check_radius_size
   .. automethod:: _read_extended_type
   .. automethod:: _make_extended_type
   .. automethod:: _make_radius_octets
   .. automethod:: _make_radius_network
   .. automethod:: _radius_name
   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.application.radius.schema

.. autoclass:: pcapkit.protocols.application.radius.schema.RADIUS
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.radius.schema.radius_attributes_length

Data Models
-----------

.. module:: pcapkit.protocols.application.radius.data

.. autoclass:: pcapkit.protocols.application.radius.data.RADIUS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.Attribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.AttributeValue
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.Integer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.Time
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.Text
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.Address
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.IPv6Prefix
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.IPv4Prefix
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.TLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.TLVs
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.VendorSpecific
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.Extended
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.LongExtended
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.radius.data.ExtendedVendorSpecific
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.radius.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.radius.const.RADIUS_WIRESHARK_MINIMUM`` and
   ``pcapkit.protocols.application.radius.const.RADIUS_WIRESHARK_CODES``, no longer
   defined or exported there; import
   :data:`pcapkit.protocols.application.radius.mimic.RADIUS_WIRESHARK_MINIMUM` and
   :data:`pcapkit.protocols.application.radius.mimic.RADIUS_WIRESHARK_CODES` (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.radius.const.RADIUS_HEADER_LENGTH
.. autodata:: pcapkit.protocols.application.radius.const.RADIUS_MAX_LENGTH
.. autodata:: pcapkit.protocols.application.radius.const.RADIUS_AUTHENTICATOR_LENGTH
.. autodata:: pcapkit.protocols.application.radius.const.RADIUS_FIXED
   :no-value:
.. autodata:: pcapkit.protocols.application.radius.const.RADIUS_MINIMUM
   :no-value:
.. autodata:: pcapkit.protocols.application.radius.const.RADIUS_RESERVED_EXTENDED_TYPES
   :no-value:
.. autodata:: pcapkit.protocols.application.radius.const.RADIUS_FRAGMENT_LENGTH

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.radius.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.radius.mimic.MIMIC_RULES
   :no-value:
.. autodata:: pcapkit.protocols.application.radius.mimic.RADIUS_WIRESHARK_MINIMUM
   :no-value:
.. autodata:: pcapkit.protocols.application.radius.mimic.RADIUS_WIRESHARK_CODES
   :no-value:

.. _mimic-mode-radius:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Wireshark's dissector reads
RADIUS at UDP ports 1645, 1646, 1700, 1812, 1813 and 3799, at TCP ports 1812 and
1813, and over TLS and DTLS at port 2083 (``proto_reg_handoff_radius``,
:file:`dissectors/packet-radius.c`); Scapy 2.8.0's at UDP ports 1812, 1813 and
3799 (:file:`scapy/layers/radius.py`); and DPKT's at none: its ``UDP`` keeps its
payload as octets, dispatching no port to its ``RADIUS`` (:file:`dpkt/udp.py`).
:mod:`pcapkit` reads RADIUS over UDP alone.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - RADIUS, UDP ports 1645, 1646 and 1700, :attr:`UDP.__proto__
       <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
     - unset
     - a datagram at one is not read as RADIUS, as IANA assigns 1645 to
       sightline, 1646 to sa-msg-port and 1700 to mps-raft; RADIUS used 1645
       and 1646 before :rfc:`2865` and :rfc:`2866` took 1812 and 1813, the
       first clashing with another service (:rfc:`2865#section-3`), and
       dynamic authorization used 1700 before :rfc:`3576` took 3799, as
       Wireshark notes (:file:`dissectors/packet-radius.c`)
   * -
     - ``wireshark``
     - as unset, departing from ``proto_reg_handoff_radius``, whose
       ``DEFAULT_RADIUS_PORT_RANGE_UDP`` binds all three: the services IANA
       assigns them would be read as RADIUS wherever their first four octets
       pass ``is_radius`` (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 binds ``Radius`` to UDP ports 1812, 1813 and
       3799 alone (:file:`scapy/layers/radius.py`)
   * - RADIUS, a Code IANA assigns to no packet type, :meth:`RADIUS.read
       <pcapkit.protocols.application.radius.protocol.RADIUS.read>`
     - unset
     - a Code :class:`~pcapkit.const.radius.code.Code` names ``Unassigned``
       or ``Reserved`` is read on and warned of, and refused on construction,
       as :rfc:`2865#section-3` has a packet of an invalid Code discarded
   * -
     - ``wireshark``
     - a Code ``radius_pkt_type_codes`` does not list is refused, as
       ``is_radius`` takes the packet for no RADIUS packet, Protocol-Error,
       ``52``, and the Experimental Use Codes, ``250`` to ``253``, among them,
       though IANA assigns those; a Code it lists is read and built silently,
       ``129`` to ``132``, which it lists for Alcatel-Lucent, among them
       (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``Radius`` reads any
       Code (:file:`scapy/layers/radius.py`)
   * - RADIUS, a packet shorter on the wire than its Length, :meth:`RADIUS.read
       <pcapkit.protocols.application.radius.protocol.RADIUS.read>`
     - unset
     - it is refused, as :rfc:`2865#section-3` has it discarded, and UDP
       keeps the datagram as ``Raw``; a capture cut, which leaves the datagram
       on the wire as long as the Length, is read as captured, the attribute
       it ends inside kept as ``remainder``, as is a packet parsed on its own,
       whose data ends at a cut
   * -
     - ``wireshark``
     - as unset, as ``is_radius`` refuses a packet whose
       ``tvb_reported_length``, its length on the wire, is short of its Length,
       so a capture cut passes it and ``dissect_radius`` reads up to the cut
       (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read silently, as a capture cut is, as Scapy 2.8.0's ``Radius``
       reads its attributes from the octets there are, at most ``len - 20``
       of them (:file:`scapy/layers/radius.py`)
   * - RADIUS, a Length outside 20 to 4096, :meth:`RADIUS.read
       <pcapkit.protocols.application.radius.protocol.RADIUS.read>`
     - unset
     - it is read on and warned of, and refused on construction; one below 20
       leaves no attribute, the octets past the header its trailer
       (:rfc:`2865#section-3`)
   * -
     - ``wireshark``
     - it is refused, as ``is_radius`` takes the packet for no RADIUS packet
       and ``dissect_radius`` leaves it undissected
       (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``Radius`` checks no
       Length and reads the attributes from ``len - 20`` octets; one below 20,
       a negative count of octets, :mod:`pcapkit` does not follow, as such a
       Length leaves no octet to the attributes (:file:`scapy/layers/radius.py`)
   * - RADIUS, a value breaking its data type's format, an invalid attribute,
       :meth:`RADIUS._read_radius_value
       <pcapkit.protocols.application.radius.protocol.RADIUS._read_radius_value>`
     - unset
     - it is read on as raw octets and warned of, and refused on construction
       (:rfc:`8044#section-3`, :rfc:`6929#section-2.8`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``add_avp_to_tree`` decodes it by
       the type its dictionary gives or names it wrong in its item, with no
       expert info; but a ``vsa`` or ``evs`` value short of a Vendor-Id, an
       ``extended`` one short of an Extended-Type, a ``long-extended`` one
       short of its flags, and a ``tlv`` one with a TLV short of its header, a
       TLV-Length below 2 or one past the value is as unset, as
       ``dissect_attribute_value_pairs`` and ``radius_tlv`` flag them with
       ``ei_radius_invalid_length`` (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RadiusAttribute``
       and its subclasses read each value as their fields give with no check,
       and keep the values of Extended Type attributes as octets
       (:file:`scapy/layers/radius.py`)
   * - RADIUS, a Reserved field set in an ``ipv6prefix`` or an ``ipv4prefix``
       value, :meth:`RADIUS._read_attr_ipv6prefix
       <pcapkit.protocols.application.radius.protocol.RADIUS._read_attr_ipv6prefix>`
       and :meth:`RADIUS._read_attr_ipv4prefix
       <pcapkit.protocols.application.radius.protocol.RADIUS._read_attr_ipv4prefix>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8044#section-3.10`, :rfc:`8044#section-3.11`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``radius_ipv6prefix`` names it an
       invalid reserved byte in its item, with no expert info, and the
       dictionary types ``ipv4prefix`` as octets
       (:file:`dissectors/packet-radius.c`, :file:`dissectors/radius_dict.l`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RadiusAttribute``
       keeps both values as octets (:file:`scapy/layers/radius.py`)
   * - RADIUS, an ``ipv4prefix`` of ``0.0.0.0`` with a Prefix-Length other than
       32, :meth:`RADIUS._read_attr_ipv4prefix
       <pcapkit.protocols.application.radius.protocol.RADIUS._read_attr_ipv4prefix>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8044#section-3.11`)
   * -
     - ``wireshark``
     - it is read and built silently, as the dictionary types ``ipv4prefix``
       as octets (:file:`dissectors/radius_dict.l`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RadiusAttribute``
       keeps the value as octets (:file:`scapy/layers/radius.py`)
   * - RADIUS, a reserved Extended-Type, 241 to 255,
       :meth:`RADIUS._read_extended_type
       <pcapkit.protocols.application.radius.protocol.RADIUS._read_extended_type>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6929#section-2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_attribute_value_pairs``
       reads it as an attribute its dictionary does not hold, with no expert
       info (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RadiusAttribute``
       keeps the value of an Extended Type attribute as octets
       (:file:`scapy/layers/radius.py`)
   * - RADIUS, a Long Extended Type attribute whose M flag is set with a Length
       other than 255, or with no fragment of its ``Type.Extended-Type``
       following and its T flag clear, :meth:`RADIUS._read_radius_fragment
       <pcapkit.protocols.application.radius.protocol.RADIUS._read_radius_fragment>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6929#section-2.2`, :rfc:`8044#section-3.16`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_attribute_value_pairs``
       shows the M flag and checks neither, with no expert info
       (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RadiusAttribute``
       keeps the value of a Long Extended Type attribute as octets
       (:file:`scapy/layers/radius.py`)
   * - RADIUS, attributes of data type ``concat`` of one Type that are not
       consecutive, :meth:`RADIUS._check_radius_concat
       <pcapkit.protocols.application.radius.protocol.RADIUS._check_radius_concat>`
     - unset
     - it is read on and warned of, once per Type, and refused on
       construction; the EAP-Message values are joined all the same
       (:rfc:`8044#section-3.6`, :rfc:`3579#section-3.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_attribute_value_pairs``
       names a later EAP-Message attribute non-consecutive in its item, with
       no expert info; it joins the first run of them alone, which
       :mod:`pcapkit` does not follow, as :rfc:`3579#section-3.1` joins them
       all (:file:`dissectors/packet-radius.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RADIUS``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's
       ``RadiusAttr_EAP_Message`` joins the consecutive EAP-Message attributes
       after one too long for a single attribute and checks no order, which
       :mod:`pcapkit` does not follow, as :rfc:`3579#section-3.1` joins them
       all (:file:`scapy/layers/radius.py`)

.. [*] https://en.wikipedia.org/wiki/RADIUS
