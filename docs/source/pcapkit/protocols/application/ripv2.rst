RIPv2 - Routing Information Protocol version 2
==============================================

.. module:: pcapkit.protocols.application.ripv2
.. module:: pcapkit.protocols.application.ripv2.protocol

:mod:`pcapkit.protocols.application.ripv2.protocol` holds
:class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`, the extractor for
the Routing Information Protocol version 2 of :rfc:`2453`, a member of the
:class:`~pcapkit.protocols.application.rip.protocol.RIP` family. Its message
(:rfc:`2453#section-4`) opens with the header of RIPv1, and the headers of
:rfc:`1582` and :rfc:`2091` follow it as they do RIPv1's. Its entries are laid out
as below; one of a family other than IP (``2``) and Unspecified (``0``) is kept as
its Address Family Identifier and the 18 octets after it, as
:class:`~pcapkit.protocols.application.ripv2.data.OtherEntry`.

.. table::

   ====== ===== ================================ =======================================
   Octets Bits  Name                             Description
   ====== ===== ================================ =======================================
   0          0 ``rip.entries[i].afi``           Address Family Identifier
   ------ ----- -------------------------------- ---------------------------------------
   2         16 ``rip.entries[i].route_tag``     Route Tag
   ------ ----- -------------------------------- ---------------------------------------
   4         32 ``rip.entries[i].address``       IPv4 address
   ------ ----- -------------------------------- ---------------------------------------
   8         64 ``rip.entries[i].mask``          Subnet Mask
   ------ ----- -------------------------------- ---------------------------------------
   12        96 ``rip.entries[i].next_hop``      Next Hop
   ------ ----- -------------------------------- ---------------------------------------
   16       128 ``rip.entries[i].metric``        Metric
   ====== ===== ================================ =======================================

A first entry of the family ``0xFFFF`` authenticates the message
(:rfc:`2453#section-4.1`), and is read as ``rip.auth``: a password, of type ``2``,
or cryptographic authentication, of type ``3`` (:rfc:`4822#section-2.1`), whose
RIPv2 Packet Length ends the entries and whose trailer, ``rip.auth_trailer``,
follows them. Another type's 16 octets are kept as captured.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.ripv2.protocol.RIPv2
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: command

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _check_crypto
   .. automethod:: _read_entry
   .. automethod:: _make_entry
   .. automethod:: _read_auth
   .. automethod:: _make_auth
   .. automethod:: _read_trailer
   .. automethod:: _make_trailer

.. _mimic-mode-ripv2:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Those RIPv2 shares with RIPv1,
and the engines' bindings, are in :ref:`the family's table <mimic-mode-rip>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - RIPv2, a response's entry of the IP family whose metric is outside
       ``1..16``, :meth:`RIPv2._read_entry
       <pcapkit.protocols.application.ripv2.protocol.RIPv2._read_entry>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`2453#section-3.6`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_ip_rip_vektor`` reads the
       metric unchecked (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as ``RIPEntry`` reads the metric
       unchecked (:file:`scapy/layers/rip.py`)
   * - RIPv2, an Update Response's entry of the IP family whose Next Hop is not
       zero, :meth:`RIPv2._read_entry
       <pcapkit.protocols.application.ripv2.protocol.RIPv2._read_entry>`
     - unset
     - it warns on a parse and is refused on a construction (:rfc:`2091`
       Section 5)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rip`` knows no Update
       Response and reads a Next Hop unchecked (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RIP`` knows no Update
       Response and ``RIPEntry`` reads ``nextHop`` unchecked
       (:file:`scapy/layers/rip.py`)
   * - RIPv2, cryptographic authentication whose reserved octets are not zero,
       :meth:`RIPv2._read_auth
       <pcapkit.protocols.application.ripv2.protocol.RIPv2._read_auth>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`4822#section-2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rip_authentication`` reads
       them unchecked (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as ``RIPAuth`` reads them, its
       ``zeropad``, unchecked (:file:`scapy/layers/rip.py`)
   * - RIPv2, an authentication trailer that does not open with ``0xFFFF`` and
       ``0x0001``, :meth:`RIPv2._read_trailer
       <pcapkit.protocols.application.ripv2.protocol.RIPv2._read_trailer>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`4822#section-2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rip`` reads the trailer as an
       entry alone, where more octets than its Auth Data Len are left, with the
       flags :ref:`the family's table <mimic-mode-rip>` lists
       (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RIP`` reads the trailer
       as the next entry, a ``RIPAuth`` where it opens with ``0xFFFF``, unchecked
       (:file:`scapy/layers/rip.py`)
   * - RIPv2, cryptographic authentication whose Auth Data Len is not the octets
       of the trailer's Authentication Data, :meth:`RIPv2._read_trailer
       <pcapkit.protocols.application.ripv2.protocol.RIPv2._read_trailer>`
     - unset
     - it warns on a parse and is refused on a construction, the Authentication
       Data read as the octets past the trailer's header, on the wire inside a
       frame; on its own, fewer than the Auth Data Len may be a capture cut, and
       are read silently (:rfc:`4822#section-2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rip_authentication`` reads
       16 octets of Authentication Data whatever the Auth Data Len, which
       ``dissect_rip`` takes for the trailer's octets, with the flags
       :ref:`the family's table <mimic-mode-rip>` lists
       (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as ``RIPAuth`` reads ``authdatalen``
       unchecked, and a trailer's ``authdata`` as the octets left
       (:file:`scapy/layers/rip.py`)
   * - RIPv2, octets past a Triggered Request, a Triggered Acknowledgement, an
       Update Request or an Update Acknowledge, :meth:`RIPv2.read
       <pcapkit.protocols.application.ripv2.protocol.RIPv2.read>`
     - unset
     - they warn on a parse, kept as the payload, and are refused on a
       construction, as those messages end with their headers and any
       authentication entry (:rfc:`1582` Section 4, :rfc:`2091` Section 5)
   * -
     - ``wireshark``
     - they are read and built silently, as ``dissect_rip`` reads them as
       entries, with the flags :ref:`the family's table <mimic-mode-rip>` lists
       (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - they are read and built silently, as Scapy 2.8.0's ``RIP`` reads them as
       entries or as a ``Raw`` payload (:file:`scapy/layers/rip.py`)
   * - RIPv2, cryptographic authentication whose RIPv2 Packet Length does not
       fit the message, :meth:`RIPv2._check_crypto
       <pcapkit.protocols.application.ripv2.protocol.RIPv2._check_crypto>`
     - unset
     - it is refused, and UDP keeps the datagram as ``Raw``, as the Packet Length
       gives where the entries end and the trailer begins
       (:rfc:`4822#section-2.1`): where it ends no whole number of entries after
       the headers, any for a command carrying none, or, inside a frame, ends
       past the octets on the wire or fewer than the trailer's 4 before their end
   * -
     - ``wireshark``
     - as unset where ``dissect_rip_authentication`` marks the message
       malformed, as it does where the 16 octets it reads as Authentication
       Data, 4 past the Packet Length, run past the message; it reads one
       elsewhere silently, a Packet Length of 0 among them
       (:file:`dissectors/packet-rip.c`), which :mod:`pcapkit` does not follow,
       for the reason unset has
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, departing from ``RIPAuth``, which reads the Packet Length, its
       ``digestoffset``, unchecked, and the trailer as an entry wherever it is
       (:file:`scapy/layers/rip.py`), for the same reason

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ripv2.schema

.. autoclass:: pcapkit.protocols.application.ripv2.schema.RIPv2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.schema.Entry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.schema.Authentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.schema.AuthenticationTrailer
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.ripv2.schema.ripv2_extension

.. autofunction:: pcapkit.protocols.application.ripv2.schema.ripv2_trigger

.. autofunction:: pcapkit.protocols.application.ripv2.schema.ripv2_auth

.. autofunction:: pcapkit.protocols.application.ripv2.schema.ripv2_crypto

.. autofunction:: pcapkit.protocols.application.ripv2.schema.ripv2_entries_length

.. autofunction:: pcapkit.protocols.application.ripv2.schema.ripv2_trailer_length

.. autofunction:: pcapkit.protocols.application.ripv2.schema.ripv2_trailer

Data Models
-----------

.. module:: pcapkit.protocols.application.ripv2.data

.. autoclass:: pcapkit.protocols.application.ripv2.data.RIPv2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.data.Entry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.data.OtherEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.data.PasswordAuthentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.data.CryptographicAuthentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.data.OtherAuthentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv2.data.AuthenticationTrailer
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.ripv2.const

.. autodata:: pcapkit.protocols.application.ripv2.const.RIPV2_TRAILER

.. autodata:: pcapkit.protocols.application.ripv2.const.RIPV2_PASSWORD

.. autodata:: pcapkit.protocols.application.ripv2.const.RIPV2_CRYPTOGRAPHIC

.. autodata:: pcapkit.protocols.application.ripv2.const.RIPV2_AUTHENTICATION_LENGTH

.. autodata:: pcapkit.protocols.application.ripv2.const.RIPV2_TRAILER_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.ripv2.const.RIPV2_AUTH_DATA_LENGTH

.. autodata:: pcapkit.protocols.application.ripv2.const.RIPV2_PROBE_LENGTH
