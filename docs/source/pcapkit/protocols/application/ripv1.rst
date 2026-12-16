RIPv1 - Routing Information Protocol
====================================

.. module:: pcapkit.protocols.application.ripv1
.. module:: pcapkit.protocols.application.ripv1.protocol

:mod:`pcapkit.protocols.application.ripv1.protocol` holds
:class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`, the extractor for
the Routing Information Protocol of :rfc:`1058`, RIPv1 as :rfc:`1923` names it, a
member of the :class:`~pcapkit.protocols.application.rip.protocol.RIP` family. Its
message (:rfc:`1058#section-3.1`) is laid out as below:

.. table::

   ====== ====== ======================== =========================================
   Octets Bits   Name                     Description
   ====== ====== ======================== =========================================
   0           0 ``rip.command``          Command
   ------ ------ ------------------------ -----------------------------------------
   1           8 ``rip.version``          Version, ``1``, or one over ``2``
                                          (:rfc:`1058#section-3.4`)
   ------ ------ ------------------------ -----------------------------------------
   2          16 ``rip.reserved``         Must be zero
   ------ ------ ------------------------ -----------------------------------------
   4          32 ``rip.trigger``          Triggered Response and Acknowledgement
                                          header (:rfc:`1582` Section 3)
   ------ ------ ------------------------ -----------------------------------------
   4          32 ``rip.update_request``   Update Request header (:rfc:`2091`)
   ------ ------ ------------------------ -----------------------------------------
   4          32 ``rip.update``           Update Response and Acknowledge header
                                          (:rfc:`2091`)
   ------ ------ ------------------------ -----------------------------------------
   4, 8   32, 64 ``rip.entries``          Entries, 20 octets each
   ====== ====== ======================== =========================================

At most one of the three headers is present, as the Command gives. A version over 2
is read as version 1, the must-be-zero fields of :rfc:`1058` ignored and kept as
captured, as :rfc:`1058#section-3.4` has it read; those of an :rfc:`2091` header are
checked as in version 1. Each entry (:rfc:`1058#section-3.1`) is laid out as below;
one of a family other than IP (``2``) and Unspecified (``0``) is kept as its Address
Family Identifier and the 18 octets after it, as
:class:`~pcapkit.protocols.application.ripv1.data.OtherEntry`.

.. table::

   ====== ===== ================================ =======================================
   Octets Bits  Name                             Description
   ====== ===== ================================ =======================================
   0          0 ``rip.entries[i].afi``           Address Family Identifier
   ------ ----- -------------------------------- ---------------------------------------
   2         16 ``rip.entries[i].reserved_1``    Must be zero
   ------ ----- -------------------------------- ---------------------------------------
   4         32 ``rip.entries[i].address``       IPv4 address
   ------ ----- -------------------------------- ---------------------------------------
   8         64 ``rip.entries[i].reserved_2``    Must be zero
   ------ ----- -------------------------------- ---------------------------------------
   12        96 ``rip.entries[i].reserved_3``    Must be zero
   ------ ----- -------------------------------- ---------------------------------------
   16       128 ``rip.entries[i].metric``        Metric
   ====== ===== ================================ =======================================

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.ripv1.protocol.RIPv1
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: command

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_entry
   .. automethod:: _make_entry

.. _mimic-mode-ripv1:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Those RIPv1 shares with RIPv2,
and the engines' bindings, are in :ref:`the family's table <mimic-mode-rip>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - RIPv1, a must-be-zero field of the header, or of an entry of the IP or the
       Unspecified family, that is not zero, :meth:`RIPv1.read
       <pcapkit.protocols.application.ripv1.protocol.RIPv1.read>`
     - unset
     - it warns on a parse and is refused on a construction, as
       :rfc:`1058#section-3.4` has the message ignored; in a message of a version
       over 2, it is read and built silently, as that section has the field
       ignored there
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rip`` reads nothing of the
       header past its Version, and of a RIPv1 entry its family, its address and
       its metric alone (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 reads them, unchecked, as
       ``RIP``'s ``null`` and, laid out as RIPv2's, a ``RIPEntry``'s Route Tag,
       Subnet Mask and Next Hop (:file:`scapy/layers/rip.py`)
   * - RIPv1, a response's entry of the IP family whose metric is outside
       ``1..16``, :meth:`RIPv1._read_entry
       <pcapkit.protocols.application.ripv1.protocol.RIPv1._read_entry>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`1058#section-3.1`)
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
   * - RIPv1, octets past a Triggered Request, a Triggered Acknowledgement, an
       Update Request or an Update Acknowledge, :meth:`RIPv1.read
       <pcapkit.protocols.application.ripv1.protocol.RIPv1.read>`
     - unset
     - they warn on a parse, kept as the payload, and are refused on a
       construction, as those messages end with their headers (:rfc:`1582`
       Section 3, :rfc:`2091` Section 5)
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

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ripv1.schema

.. autoclass:: pcapkit.protocols.application.ripv1.schema.RIPv1
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv1.schema.Entry
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.ripv1.data

.. autoclass:: pcapkit.protocols.application.ripv1.data.RIPv1
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv1.data.Entry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ripv1.data.OtherEntry
   :members:
   :show-inheritance:
