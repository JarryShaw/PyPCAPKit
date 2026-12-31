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

   .. automethod:: _import_next_layer
   .. automethod:: _make_data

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

Constants
---------

.. module:: pcapkit.protocols.link.snap.const

.. versionadded:: 1.13.0

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.snap.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.snap.mimic.MIMIC_RULES
   :no-value:

.. _mimic-mode-snap:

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
   * - SNAP, a PID under an OUI other than ``00-00-00``,
       :meth:`SNAP._import_next_layer
       <pcapkit.protocols.link.snap.protocol.SNAP._import_next_layer>`
     - unset
     - it is read through :attr:`SNAP.__pid__
       <pcapkit.protocols.link.snap.protocol.SNAP.__pid__>` by the OUI and the
       PID, and kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw` where
       it holds no entry, as such a PID is a protocol number the OUI's owner
       assigns (:rfc:`9542#section-3`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_snap`` reads a PID through the table a dissector
       registers for its OUI with ``llc_add_oui`` (``llc.cisco_pid`` holds CDP),
       but under Cisco's ``00-00-F8`` as an EtherType, as under ``00-00-00``, in
       an I or a UI PDU, the only ones
       :class:`~pcapkit.protocols.link.llc.protocol.LLC` hands SNAP. Under these
       OUIs it decodes by the owner's rules instead, whatever the PDU but under
       Marvell's, read in an I or a UI PDU alone
       (:file:`dissectors/packet-llc.c`):

       * HP ``00-80-5F``: teaming frames, by the PID;
       * IEEE 802.1 ``00-80-C2``: a MAC frame bridged over ATM or Frame Relay,
         past the padding each sets;
       * KarlNet ``00-20-F6``: Turbocell, from the PID on;
       * Marvell ``00-50-43``: an EtherType's payload past an OLPC mesh header;
       * DOCSIS ``00-E0-2F``: a spanning-tree BPDU, whatever the PID.

       :mod:`pcapkit` does not follow them, as each needs more than
       :attr:`SNAP.__pid__ <pcapkit.protocols.link.snap.protocol.SNAP.__pid__>`
       does, a dispatch of the payload after the PID by the OUI and the PID in
       an I or a UI PDU, and it holds no entry under them
   * -
     - ``dpkt``
     - as unset, though DPKT's ``LLC`` reads the PID as an EtherType whatever
       the OUI, so ``0x2000`` under any OUI as ``CDP`` (:file:`dpkt/llc.py`,
       :file:`dpkt/ethernet.py`), which :mod:`pcapkit` does not follow, as it
       would read one organization's PID as the EtherType of that number
   * -
     - ``scapy``
     - as unset, though Scapy 2.8.0 binds most of its layers to SNAP by the code
       alone, under any OUI, as ``bind_layers(SNAP, IP, code=2048)`` does
       (:file:`scapy/layers/inet.py`), which :mod:`pcapkit` does not follow, for
       the same reason; ``CDPv2_HDR`` it binds under ``00-00-0C`` alone
       (:file:`scapy/contrib/cdp.py`)

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Subnetwork_Access_Protocol
