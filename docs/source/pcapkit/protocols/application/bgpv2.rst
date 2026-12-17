BGPv2 - Border Gateway Protocol, BGP-2
======================================

.. module:: pcapkit.protocols.application.bgpv2
.. module:: pcapkit.protocols.application.bgpv2.protocol

:mod:`pcapkit.protocols.application.bgpv2.protocol` holds
:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`, the extractor for the
Border Gateway Protocol message of :rfc:`1163`, BGP-2 as Appendix 3 of
:rfc:`1267` names it, a member of the :class:`~pcapkit.protocols.application.bgp.protocol.BGP`
family, whose base reads and builds the messages but the OPEN. The message header
is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``bgp.marker``             Marker
   ------ ----- -------------------------- ------------------------------------
   16       128 ``bgp.length``             Length of the message
   ------ ----- -------------------------- ------------------------------------
   18       144 ``bgp.type``               Type
   ------ ----- -------------------------- ------------------------------------
   19       152 ``bgp.message``            Message, by Type
   ====== ===== ========================== ====================================

Under :envvar:`PCAPKIT_MIMIC`, a message is read as unset, as
:ref:`mimic-mode-bgp` has it.

.. versionadded:: 1.13.0

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.bgpv2.protocol.BGPv2
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: type

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_open
   .. automethod:: _make_open

Header Schemas
--------------

.. module:: pcapkit.protocols.application.bgpv2.schema

.. autoclass:: pcapkit.protocols.application.bgpv2.schema.BGPv2
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.bgpv2.data

.. autoclass:: pcapkit.protocols.application.bgpv2.data.BGPv2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv2.data.Open
   :members:
   :show-inheritance:
