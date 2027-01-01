OSPFv2 - Open Shortest Path First Version 2
===========================================

.. module:: pcapkit.protocols.application.ospfv2
.. module:: pcapkit.protocols.application.ospfv2.protocol

:mod:`pcapkit.protocols.application.ospfv2.protocol` contains
:class:`~pcapkit.protocols.application.ospfv2.protocol.OSPFv2`, which implements an
extractor for Open Shortest Path First version 2 (OSPFv2) [:rfc:`2328`], whose
header (:rfc:`2328#appendix-A.3.1`), with the Instance ID of :rfc:`6549#section-2`, is:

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
   15       120 ``ospf.autype``      Authentication Type
   ------ ----- -------------------- -------------------------------
   16       128 ``ospf.auth``        Authentication
   ====== ===== ==================== ===============================

.. versionadded:: 1.8.1

   Takes over the parsing that :class:`~pcapkit.protocols.application.ospf.protocol.OSPF`
   carried, with its header schema and data model (:issue:`3105`).

.. autoclass:: pcapkit.protocols.application.ospfv2.protocol.OSPFv2
   :no-members:
   :show-inheritance:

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
   .. automethod:: _read_encrypt_auth
   .. automethod:: _make_encrypt_auth
   .. automethod:: _read_extended_auth
   .. automethod:: _make_extended_auth
   .. automethod:: _make_id_numbers

.. _mimic-mode-ospfv2:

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
   * - OSPFv2, the Instance ID and the AuType,
       :class:`~pcapkit.protocols.application.ospfv2.schema.OSPFv2` and
       :meth:`OSPFv2.make <pcapkit.protocols.application.ospfv2.protocol.OSPFv2.make>`
     - unset
     - read and built as an 8-bit Instance ID and an 8-bit AuType
       (:rfc:`6549#section-2`), each reader of the AuType taking the 8-bit one
   * -
     - ``wireshark``
     - as unset, as ``dissect_ospf`` reads ``ospf.instance_id`` and an 8-bit
       ``ospf.auth.type`` (:file:`dissectors/packet-ospf.c`)
   * -
     - ``dpkt``
     - read and built as a 16-bit AuType (:rfc:`2328#appendix-A.3.1`), with no
       Instance ID, which ``make`` refuses but as 0, as ``OSPF`` reads ``atype`` as
       ``H`` (:file:`dpkt/ospf.py`)
   * -
     - ``scapy``
     - read and built as a 16-bit AuType, with no Instance ID, which ``make``
       refuses but as 0, as ``OSPF_Hdr`` reads ``authtype`` as a
       ``ShortEnumField`` (:file:`scapy/contrib/ospf.py`)
   * - OSPFv2, the Authentication of AuType 2 and its digest,
       :func:`~pcapkit.protocols.application.ospfv2.schema.ospf_auth_data_selector`
       and :meth:`OSPFv2.make <pcapkit.protocols.application.ospfv2.protocol.OSPFv2.make>`
     - unset
     - read and built as
       :class:`~pcapkit.protocols.application.ospfv2.schema.CryptographicAuthentication`
       (:rfc:`2328#appendix-D.3`), with Auth Data Len octets after the packet placed
       as its digest (:rfc:`2328#appendix-D.4.3`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_ospf`` reads the Key ID, Auth Data Len and sequence
       number at the same offsets, and Auth Data Len octets after the packet as the
       digest (:file:`dissectors/packet-ospf.c`)
   * -
     - ``dpkt``
     - 8 octets, and no digest placed, as ``OSPF`` reads every Authentication as 8
       octets (:file:`dpkt/ospf.py`)
   * -
     - ``scapy``
     - as unset, but no digest placed, as ``OSPF_Hdr`` reads the Authentication as
       the RFC lays it out and leaves the digest to the octets after the packet
       (:file:`scapy/contrib/ospf.py`)
   * - OSPFv2, the Authentication of AuType 3,
       :func:`~pcapkit.protocols.application.ospfv2.schema.ospf_auth_data_selector`
       and :meth:`OSPFv2.make <pcapkit.protocols.application.ospfv2.protocol.OSPFv2.make>`
     - unset
     - read and built as
       :class:`~pcapkit.protocols.application.ospfv2.schema.ExtendedCryptographicAuthentication`
       (:rfc:`7474#section-3`), with the sequence number read from the 8 octets after
       the packet, and Auth Data Len octets there placed, as AuType 2's digest is;
       an Auth Data Len under 8, which cannot hold the sequence number, is warned of
       on a parse and refused on a fresh construction
   * -
     - ``wireshark``
     - 8 octets, and no digest placed, as ``dissect_ospf`` reads an AuType it does not
       list as unknown octets and appends no digest for it (:file:`dissectors/packet-ospf.c`)
   * -
     - ``dpkt``
     - 8 octets, and no digest placed, as ``OSPF`` reads every Authentication as 8
       octets (:file:`dpkt/ospf.py`)
   * -
     - ``scapy``
     - 8 octets, and no digest placed, as ``OSPF_Hdr`` reads every Authentication but
       AuType 2's as 8 octets (:file:`scapy/contrib/ospf.py`)
   * - OSPFv2, the reserved octets of AuType 2 and 3, :meth:`OSPFv2.read
       <pcapkit.protocols.application.ospfv2.protocol.OSPFv2.read>`
     - unset
     - one not zero is read on and warned of, rebuilt as read, and refused on a
       fresh construction, as :rfc:`2328#appendix-D.3` and :rfc:`7474#section-3`
       give them as zero
   * -
     - ``wireshark``
     - read and built silently, as ``dissect_ospf`` never dissects AuType 2's, and
       reads AuType 3's within its 8 octets (:file:`dissectors/packet-ospf.c`)
   * -
     - ``dpkt``
     - read and built silently, within the 8 octets of ``auth``
       (:file:`dpkt/ospf.py`)
   * -
     - ``scapy``
     - read and built silently, as ``OSPF_Hdr``'s ``reserved`` under AuType 2, and
       within ``authdata`` under AuType 3 (:file:`scapy/contrib/ospf.py`)
   * - OSPFv2, the checksum under AuType 2 and 3,
       :attr:`OSPF.__checksum__
       <pcapkit.protocols.application.ospf.protocol.OSPF.__checksum__>`
     - unset
     - :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`, and
       computed none where it is not given, as cryptographic authentication sets
       it to zero (:rfc:`2328#appendix-D.4.3`), which :rfc:`7474#section-2` keeps
   * -
     - ``wireshark``
     - one not zero is verified, as ``dissect_ospf`` verifies any but zero, whatever
       the AuType; computed none where it is not given, as it reads zero as no
       checksum (:file:`dissectors/packet-ospf.c`). It covers the octets past the
       Packet Length too, which :mod:`pcapkit` does not follow, as the RFC covers
       what that length counts
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no checksum. Its ``__bytes__`` computes one
       given as zeros, whatever the AuType and over the Authentication too, which
       :mod:`pcapkit` does not follow, on a rebuild or a fresh construction, as
       cryptographic authentication sets the checksum to zero
       (:rfc:`2328#appendix-D.4.3`) and no checksum covers the Authentication
       (:rfc:`2328#appendix-A.3.1`) (:file:`dpkt/ospf.py`)
   * -
     - ``scapy``
     - as unset on a parse, since Scapy verifies no checksum; under AuType 3,
       computed where it is not given, as ``OSPF_Hdr.post_build`` zeroes one only
       under AuType 2 (:file:`scapy/contrib/ospf.py`). It sums the octets past the
       Packet Length too, the sequence number and digest among them, which
       :mod:`pcapkit` does not follow, as the checksum covers the packet's contents
       (:rfc:`2328#appendix-A.3.1`) and the digest is not part of the packet
       (:rfc:`2328#appendix-D.3`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ospfv2.schema

.. autoclass:: pcapkit.protocols.application.ospfv2.schema.OSPFv2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ospfv2.schema.CryptographicAuthentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ospfv2.schema.ExtendedCryptographicAuthentication
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.ospfv2.schema.ospf_auth_data_selector

Data Models
-----------

.. module:: pcapkit.protocols.application.ospfv2.data

.. autoclass:: pcapkit.protocols.application.ospfv2.data.OSPFv2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ospfv2.data.CryptographicAuthentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ospfv2.data.ExtendedCryptographicAuthentication
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.ospfv2.const

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ospfv2.const.OSPFV2_OPTIONS_OFFSET
   :no-value:

.. autodata:: pcapkit.protocols.application.ospfv2.const.OSPFV2_LLS_BIT
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.ospfv2.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ospfv2.mimic.MIMIC_RULES
   :no-value:
