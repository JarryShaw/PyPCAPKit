RIPng - RIPng for IPv6
======================

.. module:: pcapkit.protocols.application.ripng
.. module:: pcapkit.protocols.application.ripng.protocol

:mod:`pcapkit.protocols.application.ripng.protocol` holds
:class:`~pcapkit.protocols.application.ripng.protocol.RIPng`, the extractor for
RIPng for IPv6 of :rfc:`2080`, at UDP port 521, a member of the
:class:`~pcapkit.protocols.application.rip.protocol.RIP` family. Its message opens
with the header of RIP, and its route table entries (:rfc:`2080#section-2.1`) are
laid out as below:

.. table::

   ====== ===== ================================ =======================================
   Octets Bits  Name                             Description
   ====== ===== ================================ =======================================
   0          0 ``ripng.entries[i].prefix``      IPv6 prefix
   ------ ----- -------------------------------- ---------------------------------------
   16       128 ``ripng.entries[i].route_tag``   Route Tag
   ------ ----- -------------------------------- ---------------------------------------
   18       144 ``ripng.entries[i].prefix_len``  Prefix Length
   ------ ----- -------------------------------- ---------------------------------------
   19       152 ``ripng.entries[i].metric``      Metric
   ====== ===== ================================ =======================================

An entry whose metric is ``0xFF`` gives the next hop of the entries after it, its
prefix the next hop's address (:rfc:`2080#section-2.1.1`). It derives from the base
by its name, as DHCPv6 does from DHCP (:ref:`protocol-family-grouping`), but UDP
port 521 binds it, as the base's Version octet cannot give it (:doc:`rip`).

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.ripng.protocol.RIPng
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: info_name
   .. autoproperty:: length
   .. autoproperty:: command

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_entry
   .. automethod:: _make_entry
   .. automethod:: _make_version
   .. automethod:: _check_version

.. _mimic-mode-ripng:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Wireshark's dissector reads
RIPng at UDP port 521 (``proto_reg_handoff_ripng``,
:file:`dissectors/packet-ripng.c`); Scapy 2.8.0's ``RIPng`` is bound to UDP port
521 in :file:`scapy/contrib/ripng.py`, which ``scapy.all``, as the Scapy engine
imports it, does not load, so a datagram there stays ``Raw``; and DPKT has none, its
``UDP`` keeping its payload as octets (:file:`dpkt/udp.py`).

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - RIPng, a Version that is not 1, :meth:`RIPng.read
       <pcapkit.protocols.application.ripng.protocol.RIPng.read>`
     - unset
     - it is refused, and UDP keeps the datagram as ``Raw``, as
       :rfc:`2080#section-2.1` gives version 1 alone, and IANA lists version 0 as
       one to discard and versions 2 to 254 as unassigned
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_ripng``, which reads a message of any
       version as it reads version 1 (:file:`dissectors/packet-ripng.c`), which
       :mod:`pcapkit` does not follow, as no layout is given for such a version
       to read it by
   * -
     - ``dpkt``
     - as unset, since DPKT has no RIPng dissector
   * -
     - ``scapy``
     - as unset, since ``scapy.all`` does not load Scapy 2.8.0's ``RIPng``
   * - RIPng, octets on the wire that end inside the header or, for a Request or
       a Response, inside a route table entry, :meth:`RIPng.read
       <pcapkit.protocols.application.ripng.protocol.RIPng.read>`
     - unset
     - it is refused, and UDP keeps the datagram as ``Raw``, as the header is 4
       octets and each route table entry 20 (:rfc:`2080#section-2.1`); a capture
       cut, which leaves the datagram whole on the wire, is read as captured, as
       is a message parsed on its own, whose end of the data is a cut
   * -
     - ``wireshark``
     - as unset, as ``dissect_ripng`` marks such a message malformed, as the last
       row has it (:file:`dissectors/packet-ripng.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no RIPng dissector
   * -
     - ``scapy``
     - as unset, since ``scapy.all`` does not load Scapy 2.8.0's ``RIPng``
   * - RIPng, the body of a command other than Request and Response,
       :meth:`RIPng.read
       <pcapkit.protocols.application.ripng.protocol.RIPng.read>`
     - unset
     - it is kept as the payload, as :rfc:`2080#section-2.1` gives such a command
       no format, and IANA lists commands 3 to 255 as unassigned
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_ripng``, which reads it as route table
       entries (:file:`dissectors/packet-ripng.c`), which :mod:`pcapkit` does not
       follow, as no RFC lays it out so; the mimic warns where Wireshark marks
       the message malformed, as the last row has it
   * -
     - ``dpkt``
     - as unset, since DPKT has no RIPng dissector
   * -
     - ``scapy``
     - as unset, since ``scapy.all`` does not load Scapy 2.8.0's ``RIPng``
   * - RIPng, a must-be-zero field of the header that is not zero, a route table
       entry's Prefix Length over 128, a Response's entry whose metric is
       neither in ``1..16`` nor ``0xFF``, or a next hop entry whose Route Tag or
       Prefix Length is not zero, :meth:`RIPng._read_entry
       <pcapkit.protocols.application.ripng.protocol.RIPng._read_entry>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`2080#section-2.1`, :rfc:`2080#section-2.1.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_ripng`` reads every field
       unchecked (:file:`dissectors/packet-ripng.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no RIPng dissector
   * -
     - ``scapy``
     - as unset, since ``scapy.all`` does not load Scapy 2.8.0's ``RIPng``
   * - RIPng, a message Wireshark marks malformed, :func:`_wireshark_flags
       <pcapkit.protocols.application.ripng.mimic._wireshark_flags>`
     - unset
     - it is read as the rows above have it, and nothing more is warned of
   * -
     - ``wireshark``
     - as unset, and warned of on a parse, a rebuild and a construction. As
       measured on tshark 5.0.1, where it builds a protocol tree, as tshark does
       for ``-V`` or a field, ``dissect_ripng`` reads the header and then a
       20-octet route table entry every 20 octets from octet 4, whatever the
       command, while octets are left, and marks the message malformed where a
       read runs past it; one past the octets captured alone is a capture cut,
       unflagged, and the data of a message parsed on its own is the message
       (:file:`dissectors/packet-ripng.c`, :issue:`3354`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no RIPng dissector
   * -
     - ``scapy``
     - as unset, since ``scapy.all`` does not load Scapy 2.8.0's ``RIPng``

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ripng.schema

.. autoclass:: pcapkit.protocols.application.ripng.schema.RIPng
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripng.schema.RTE
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.ripng.schema.ripng_entries_length

Data Models
-----------

.. module:: pcapkit.protocols.application.ripng.data

.. autoclass:: pcapkit.protocols.application.ripng.data.RIPng
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripng.data.RTE
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.ripng.const

.. autodata:: pcapkit.protocols.application.ripng.const.RIPNG_VERSION

.. autodata:: pcapkit.protocols.application.ripng.const.RIPNG_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.ripng.const.RIPNG_RESPONSE

.. autodata:: pcapkit.protocols.application.ripng.const.RIPNG_NEXT_HOP

.. autodata:: pcapkit.protocols.application.ripng.const.RIPNG_PREFIX_LENGTH

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.ripng.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ripng.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.application.ripng.mimic._wireshark_flags

