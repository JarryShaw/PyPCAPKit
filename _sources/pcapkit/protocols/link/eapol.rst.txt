EAPOL - EAP over LANs
=====================

.. module:: pcapkit.protocols.link.eapol
.. module:: pcapkit.protocols.link.eapol.protocol

:mod:`pcapkit.protocols.link.eapol.protocol` contains
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL`,
which implements the extractor for EAP over LANs
(EAPOL) [*]_ of :ieee:`802.1X-2020` clause 11, whose structure is:

.. table::

   ====== ===== ===================== =========================================
   Octets Bits  Name                  Description
   ====== ===== ===================== =========================================
   0          0 ``eapol.version``     Protocol Version
   ------ ----- --------------------- -----------------------------------------
   1          8 ``eapol.type``        Packet Type
   ------ ----- --------------------- -----------------------------------------
   2         16 ``eapol.length``      Packet Body Length
   ====== ===== ===================== =========================================

EtherType ``0x888E`` carries it. The Packet Body of an EAPOL-EAP PDU is an
:class:`~pcapkit.protocols.link.eap.protocol.EAP` packet, and that of any other
Packet Type is kept as octets. The octets past the Packet Body are the trailer.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.link.eapol.protocol.EAPOL
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __proto__
      :no-value:
   .. autoattribute:: __proto_key__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: protocol

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.link.eapol.schema

.. autoclass:: pcapkit.protocols.link.eapol.schema.EAPOL
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.link.eapol.data

.. autoclass:: pcapkit.protocols.link.eapol.data.EAPOL
   :members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IEEE_802.1X
