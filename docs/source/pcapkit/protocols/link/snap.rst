SNAP - Subnetwork Access Protocol
=================================

.. module:: pcapkit.protocols.link.snap
.. module:: pcapkit.protocols.link.snap.protocol

:mod:`pcapkit.protocols.link.snap.protocol` contains
:class:`~pcapkit.protocols.link.snap.protocol.SNAP`,
which implements the extractor for the IEEE 802 Subnetwork Access
Protocol (SNAP) [*]_ header, the information field of an
:class:`~pcapkit.protocols.link.llc.protocol.LLC` PDU addressed to the SNAP
LSAP, whose structure is:

.. table::

   ====== ===== ================ =========================================
   Octets Bits  Name             Description
   ====== ===== ================ =========================================
   0          0 ``snap.oui``     Organizationally Unique Identifier
   ------ ----- ---------------- -----------------------------------------
   3         24 ``snap.pid``     Protocol identifier
   ====== ===== ================ =========================================

Under the OUI ``00-00-00`` the protocol identifier is an EtherType
(:rfc:`9542#section-3`), and the payload is dispatched as Ethernet dispatches
it; under any other it is dispatched through
:attr:`SNAP.__pid__ <pcapkit.protocols.link.snap.protocol.SNAP.__pid__>` by the OUI
and the PID, which
:func:`~pcapkit.foundation.registry.protocols.link.register_snap_pid` writes, and
kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw` where it holds no entry.
CDP rides it under Cisco's OUI ``00-00-0C`` as PID ``0x2000``, read as
:class:`~pcapkit.protocols.application.cdp.protocol.CDP`, as Wireshark's
``packet-cdp.c`` and Scapy's :file:`scapy/contrib/cdp.py` bind it.

.. versionadded:: 1.9.0

.. autoclass:: pcapkit.protocols.link.snap.protocol.SNAP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __pid__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_pid
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _import_next_layer

Header Schemas
--------------

.. module:: pcapkit.protocols.link.snap.schema

.. autoclass:: pcapkit.protocols.link.snap.schema.SNAP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.link.snap.data

.. autoclass:: pcapkit.protocols.link.snap.data.SNAP
   :members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Subnetwork_Access_Protocol
