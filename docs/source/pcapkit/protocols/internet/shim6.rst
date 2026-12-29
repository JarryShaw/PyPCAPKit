Shim6 - Level 3 Multihoming Shim Protocol for IPv6
==================================================

.. module:: pcapkit.protocols.internet.shim6
.. module:: pcapkit.protocols.internet.shim6.protocol

:mod:`pcapkit.protocols.internet.shim6.protocol` contains
:class:`~pcapkit.protocols.internet.shim6.protocol.Shim6` only, which implements
the extractor for the Shim6 header (:rfc:`5533#section-5`), an IPv6 extension
header at protocol number 140. Its payload extension header is:

======= ========= ========================= ===================================
Octets      Bits        Name                    Description
======= ========= ========================= ===================================
  0           0   ``shim6.next``              Next Header
  1           8   ``shim6.len``               Hdr Ext Len, ``0``
  2          16   ``shim6.p``                 P bit, set
  2          17   ``shim6.context_tag``       Receiver Context Tag
======= ========= ========================= ===================================

and its control message is:

======= ========= ========================= ===================================
Octets      Bits        Name                    Description
======= ========= ========================= ===================================
  0           0   ``shim6.next``              Next Header
  1           8   ``shim6.len``               Hdr Ext Len
  2          16   ``shim6.p``                 P bit, clear
  2          17   ``shim6.type``              Type
  3          24   ``shim6.specific``          Type-specific
  3          31   ``shim6.s``                 S bit
  4          32   ``shim6.checksum``          Checksum
  6          48   ``shim6.r``                 R bit, where the type has a context tag
  6          49   ``shim6.context_tag``       Context tag, where the type has one
  ?           ?   ``shim6.fields``            Rest of the fixed part
  ?           ?   ``shim6.options``           Options
======= ========= ========================= ===================================

The fixed part of each type :rfc:`5533` defines, I1 to Update Acknowledgement, is
followed by options (:rfc:`5533#section-5.15`), each read as its Type, C bit and
Length with its contents kept as octets; the rest of another type's header, as
Keepalive, Probe and Error, is kept as octets.

.. autoclass:: pcapkit.protocols.internet.shim6.protocol.Shim6
   :no-members:
   :show-inheritance:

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
   .. automethod:: id
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.shim6.schema

.. autoclass:: pcapkit.protocols.internet.shim6.schema.Shim6
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.internet.shim6.data

.. autoclass:: pcapkit.protocols.internet.shim6.data.Shim6
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.shim6.data.Option
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.internet.shim6.const

.. autodata:: pcapkit.protocols.internet.shim6.const.SHIM6_FIXED_LENGTH
.. autodata:: pcapkit.protocols.internet.shim6.const.SHIM6_CONTEXT_TAG_TYPES
.. autodata:: pcapkit.protocols.internet.shim6.const.SHIM6_OPTION_HEADER_LENGTH

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.shim6.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.shim6.mimic.MIMIC_RULES
   :no-value:

.. _mimic-mode-shim6:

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
   * - Shim6 over IPv4,
       :meth:`Shim6.__post_init__
       <pcapkit.protocols.internet.shim6.protocol.Shim6.__post_init__>`
     - unset
     - refused: the header is kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, without a warning, and
       nothing behind it is read, since :rfc:`5533` defines Shim6 for IPv6 alone and
       an IPv4 payload of protocol number 140 is not to be walked as a chain of IPv6
       extension headers
   * -
     - ``wireshark``
     - it is read as over IPv6, and its next layer after it, as ``dissect_shim6``,
       which ``proto_reg_handoff_shim6`` registers under ``ip.proto`` for either IP
       version, hands what follows the header on to ``ipv6_dissect_next``
       (:file:`dissectors/packet-shim6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no Shim6 header over IPv4: ``IP.unpack`` keeps
       the payload of a protocol number it has no class for as octets
       (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, since Scapy reads no Shim6 header over IPv4: ``IP`` binds no class
       to protocol number 140, so ``Packet.guess_payload_class`` reads the payload
       as ``Raw`` (:file:`scapy/packet.py`)
   * - A control message's checksum,
       :meth:`Shim6.read <pcapkit.protocols.internet.shim6.protocol.Shim6.read>`
     - unset
     - verified over the header alone under
       :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, a wrong one warning with a
       :exc:`~pcapkit.utilities.warnings.ChecksumWarning` and recorded as
       :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.INVALID`
       (:rfc:`5533#section-5.3`); a rebuild writes it as parsed, and one given to a
       fresh construction is written as given, wrong or not, as
       :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` has it
   * -
     - ``wireshark``
     - as unset, as ``dissect_shim6`` verifies the checksum over the header and
       flags a wrong one with ``shim6.checksum_bad.expert``, reading on
       (:file:`dissectors/packet-shim6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no Shim6 header: ``IP6.unpack`` walks only the
       extension headers ``EXT_HDRS`` lists, and keeps a payload it has no class for
       as octets (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy reads no Shim6 header: ``IPv6`` binds no class to next
       header 140, so its payload reads as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - A payload extension header whose Hdr Ext Len is not ``0``,
       :meth:`Shim6.read <pcapkit.protocols.internet.shim6.protocol.Shim6.read>`
     - unset
     - it warns on a parse and is read by the length it gives, rebuilds
       byte-exactly, and is refused on a fresh construction, as
       :rfc:`5533#section-5.2` has the header 8 octets
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_shim6`` reads every Shim6 header
       by its Hdr Ext Len (:file:`dissectors/packet-shim6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no Shim6 header
   * -
     - ``scapy``
     - as unset, since Scapy reads no Shim6 header
   * - A control message's fixed part or option past its Hdr Ext Len,
       :meth:`Shim6.read <pcapkit.protocols.internet.shim6.protocol.Shim6.read>`
     - unset
     - it is refused, and the header kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as nothing after it can be
       read within the header; a capture cut inside the header is read as captured
   * -
     - ``wireshark``
     - as unset, departing from tshark 5.0.1, which reads the Checksum an octet
       early, from the Type-specific octet and the Checksum's high octet, and each
       field after it an octet early too, and steps past the fixed part twice
       before its options, so reads none of them at the offsets
       :rfc:`5533#section-5` gives (:file:`dissectors/packet-shim6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no Shim6 header
   * -
     - ``scapy``
     - as unset, since Scapy reads no Shim6 header
