OSPFv3 - Open Shortest Path First Version 3
===========================================

.. module:: pcapkit.protocols.application.ospfv3
.. module:: pcapkit.protocols.application.ospfv3.protocol

:mod:`pcapkit.protocols.application.ospfv3.protocol` contains
:class:`~pcapkit.protocols.application.ospfv3.protocol.OSPFv3`, which implements an
extractor for OSPF for IPv6 (OSPFv3) [:rfc:`5340`], whose 16-octet header
(:rfc:`5340#appendix-A.3.1`) has its Instance ID at the octet OSPFv2's sits at
(:rfc:`6549#section-2`), taking a registry of its own (:rfc:`5838#section-2.1`), then a
reserved octet in place of OSPFv2's AuType, and no Authentication:

.. table::

   ====== ===== ==================== ===============================
   Octets Bits  Name                 Description
   ====== ===== ==================== ===============================
   0          0 ``ospf.version``     Version Number
   ------ ----- -------------------- -------------------------------
   1          8 ``ospf.type``        Type
   ------ ----- -------------------- -------------------------------
   2         16 ``ospf.len``         Packet Length (header included)
   ------ ----- -------------------- -------------------------------
   4         32 ``ospf.router_id``   Router ID
   ------ ----- -------------------- -------------------------------
   8         64 ``ospf.area_id``     Area ID
   ------ ----- -------------------- -------------------------------
   12        96 ``ospf.chksum``      Checksum
   ------ ----- -------------------- -------------------------------
   14       112 ``ospf.instance_id`` Instance ID
   ------ ----- -------------------- -------------------------------
   15       120 ``ospf.reserved``    Reserved
   ====== ===== ==================== ===============================

.. versionadded:: 1.8.1

.. autoclass:: pcapkit.protocols.application.ospfv3.protocol.OSPFv3
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-ospfv3:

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
   * - OSPFv3, the checksum,
       :attr:`OSPFv3.__checksum__
       <pcapkit.protocols.application.ospfv3.protocol.OSPFv3.__checksum__>`
       and :meth:`OSPFv3.make <pcapkit.protocols.application.ospfv3.protocol.OSPFv3.make>`
     - unset
     - verified, and computed where it is not given, over the packet to its
       Packet Length behind the IPv6 pseudo-header carrying that length
       (:rfc:`5340#appendix-A.3.1`); one given, zeros too, is built as given.
       Under IPv4, over which the RFC defines none, it is
       :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
       and computed none
   * -
     - ``wireshark``
     - as unset, as ``dissect_ospf`` verifies it, but under IPv4 and for two
       departures (:file:`dissectors/packet-ospf.c`). Under IPv4 it is verified,
       and computed where it is not given, over the IPv4 pseudo-header carrying
       the Packet Length, as ``dissect_ospf`` puts the IPv4 addresses in an
       IPv6-style pseudo-header, which sums the same (:issue:`4175`). It
       verifies no zero checksum, which :mod:`pcapkit` does not follow, as a
       one's-complement sum gives zero as a correct checksum and :rfc:`5340`
       gives zero no other meaning. It covers the octets past the Packet Length
       too, which :mod:`pcapkit` does not follow, as the RFC covers what that
       length counts, and ``dissect_ospf`` marks its own coverage ``XXX``
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no OSPFv3 checksum: ``IP6`` hands next
       header 89, and ``IP`` protocol number 89, to its OSPFv2 ``OSPF`` class,
       whose ``__bytes__`` computes one given as zeros again, over the packet
       without the pseudo-header, which :mod:`pcapkit` does not follow, so that
       a rebuild gives the parsed octets back (:file:`dpkt/ospf.py`,
       :file:`dpkt/ip6.py`, :file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, since Scapy verifies no OSPFv3 checksum: ``OSPFv3_Hdr.post_build``
       computes it only where the field is left out, as ``in6_chksum`` does,
       and builds one given, zeros too, as given. It covers the octets past the
       Packet Length too, with their count in the pseudo-header, which
       :mod:`pcapkit` does not follow, as :rfc:`5340#appendix-A.3.1` puts the
       Packet Length there. Behind IPv4 it binds its OSPFv2 ``OSPF_Hdr`` to
       protocol number 89 instead, whose ``post_build`` likewise computes one
       only where it is left out, over the packet without a pseudo-header or
       the octets where OSPFv2 carries its Authentication, which :mod:`pcapkit`
       does not follow, as the RFC defines the checksum over IPv6 alone
       (:file:`scapy/contrib/ospf.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ospfv3.schema

.. autoclass:: pcapkit.protocols.application.ospfv3.schema.OSPFv3
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.ospfv3.data

.. autoclass:: pcapkit.protocols.application.ospfv3.data.OSPFv3
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.ospfv3.const

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ospfv3.const.OSPFV3_OPTIONS_OFFSET
   :no-value:

.. autodata:: pcapkit.protocols.application.ospfv3.const.OSPFV3_LLS_BIT
   :no-value:

.. autodata:: pcapkit.protocols.application.ospfv3.const.OSPFV3_AT_BIT
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.ospfv3.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ospfv3.mimic.MIMIC_RULES
   :no-value:
