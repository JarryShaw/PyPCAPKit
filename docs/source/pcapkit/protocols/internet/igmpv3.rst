IGMPv3 - Internet Group Management Protocol Version 3
==============================================================

.. module:: pcapkit.protocols.internet.igmpv3
.. module:: pcapkit.protocols.internet.igmpv3.protocol

:mod:`pcapkit.protocols.internet.igmpv3.protocol` contains
:class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3`, which implements an
extractor for Internet Group Management Protocol version 3 (IGMPv3)
[:rfc:`3376`]. Unlike :class:`IGMPv1 <pcapkit.protocols.internet.igmpv1.protocol.IGMPv1>`
and :class:`IGMPv2 <pcapkit.protocols.internet.igmpv2.protocol.IGMPv2>`, which reuse the
abstract base's 8-octet schema and data model (see
:mod:`~pcapkit.protocols.internet.igmp.protocol`), IGMPv3 defines its own.

A Membership Query (type ``0x11``, shared with v1/v2) is that 8-octet layout,
followed by a source-list extension when at least 12 octets long overall:

======= ========= ================================== ===================================
Octets      Bits        Name                               Description
======= ========= ================================== ===================================
  0           0   ``igmpv3.type``                    Type
  1           8   ``igmpv3.max_resp_code``           Max Response Code
  2          16   ``igmpv3.checksum``                Checksum
  4          32   ``igmpv3.group``                   Group Address
  8          64   ``igmpv3.resv``                    Reserved (Resv)
  8          68   ``igmpv3.s_flag``                  Suppress Router-Side Processing (S)
  8          69   ``igmpv3.qrv``                     Querier's Robustness Variable (QRV)
  9          72   ``igmpv3.qqic``                    Querier's Query Interval Code
  10         80   ``igmpv3.num_sources``             Number of Sources (N)
  12         96   ``igmpv3.sources``                 Source Address [1..N]
======= ========= ================================== ===================================

A Membership Report (type ``0x22``) has a different shape:

======= ========= ================================== ===================================
Octets      Bits        Name                               Description
======= ========= ================================== ===================================
  0           0   ``igmpv3.type``                    Type
  1           8   ``igmpv3.reserved_1``              Reserved
  2          16   ``igmpv3.checksum``                Checksum
  4          32   ``igmpv3.reserved_2``              Reserved
  6          48   ``igmpv3.num_group_records``       Number of Group Records (M)
  8          64   ``igmpv3.records``                 Group Record [1..M]
======= ========= ================================== ===================================

.. versionadded:: 1.6.0

.. autoclass:: pcapkit.protocols.internet.igmpv3.protocol.IGMPv3
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: version
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _make_group_record

.. _mimic-mode-igmpv3:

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
   * - IGMPv3, a Query's Additional Data,
       :class:`~pcapkit.protocols.internet.igmpv3.schema.QueryExtension`
     - unset
     - the octets past the source list are the Query's payload, read and
       rebuilt silently whatever their length. A fresh construction with them
       is refused, as a sender includes none (:rfc:`3376#section-4.1.10`)
   * -
     - ``wireshark``
     - as unset, but a fresh construction with them is built, as
       ``dissect_igmp_v3_query`` reads the sources Number of Sources counts and
       leaves the octets past them undissected and unflagged
       (:file:`dissectors/packet-igmp.c`)
   * -
     - ``dpkt``
     - as unset: ``IGMP`` reads the 8 octets every IGMP message opens with, and
       no source-list extension (:file:`dpkt/igmp.py`)
   * -
     - ``scapy``
     - as unset, but a fresh construction with them is built, as Scapy 2.8.0's
       ``IGMPv3_MQ`` reads the sources ``numsrc`` counts and the octets past
       them as a ``Raw``, and builds a ``Raw`` past its sources
       (:file:`scapy/layers/igmp.py`)
   * - IGMPv3, a Report's Additional Data,
       :class:`~pcapkit.protocols.internet.igmpv3.schema.GroupRecordField`
     - unset
     - the octets past the records Number of Group Records counts are the
       Report's payload, read and rebuilt silently whatever their length, and
       no record is read from them; inside a frame, so are those of a record it
       counts whose first 8 octets the message ends inside. On its own, where
       the end of the data is a cut, such a record is read as cut. A fresh
       construction with them is refused, as a sender includes none
       (:rfc:`3376#section-4.2.11`)
   * -
     - ``wireshark``
     - as unset, but a fresh construction with them is built, as
       ``dissect_igmp_v3_report`` reads the records Number of Group Records
       counts and leaves the octets past them undissected and unflagged. A
       count past the records present reads as unset, though Wireshark ends
       the frame "Malformed Packet" where a record it counts runs past the
       message, as the record counted is read as one, its refusal left to
       :issue:`3458` (:file:`dissectors/packet-igmp.c`)
   * -
     - ``dpkt``
     - as unset: ``IGMP`` reads the 8 octets every IGMP message opens with, and
       no group record (:file:`dpkt/igmp.py`)
   * -
     - ``scapy``
     - as unset, but a fresh construction with them is built, as Scapy 2.8.0's
       ``IGMPv3_MR`` reads the records ``numgrp`` counts and the octets past
       them as a ``Raw``, and builds a ``Raw`` past its records. Where too few
       octets are left for a record it counts, Scapy keeps them as a ``Raw``
       among its records, while :mod:`pcapkit` reads them as unset, as a record
       takes 8 octets ahead of its sources: inside a frame fewer are no record
       but the Report's payload, and on its own the end of the data is a cut
       (:issue:`2880`), so they are a record cut short
       (:file:`scapy/layers/igmp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.igmpv3.schema

.. autoclass:: pcapkit.protocols.internet.igmpv3.schema.IGMPv3
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.schema.Query
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.schema.QueryExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.schema.Report
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.schema.GroupRecord
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.schema.GroupRecordField
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.igmpv3.schema.QueryFlags
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.igmpv3.schema.igmpv3_body_selector
.. autofunction:: pcapkit.protocols.internet.igmpv3.schema.query_extension_present
.. autofunction:: pcapkit.protocols.internet.igmpv3.schema.report_record_count

Data Models
-----------

.. module:: pcapkit.protocols.internet.igmpv3.data

.. autoclass:: pcapkit.protocols.internet.igmpv3.data.IGMPv3
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.data.Query
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.data.Report
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.igmpv3.data.GroupRecord
   :members:
   :show-inheritance:
