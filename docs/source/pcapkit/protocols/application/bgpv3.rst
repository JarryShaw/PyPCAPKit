BGPv3 - Border Gateway Protocol 3
=================================

.. module:: pcapkit.protocols.application.bgpv3
.. module:: pcapkit.protocols.application.bgpv3.protocol

:mod:`pcapkit.protocols.application.bgpv3.protocol` holds
:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`, the extractor for the
Border Gateway Protocol 3 (BGP-3) message of :rfc:`1267`, a member of the
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` family, whose base reads
and builds the messages but the OPEN. The message header is:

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

.. autoclass:: pcapkit.protocols.application.bgpv3.protocol.BGPv3
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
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

.. module:: pcapkit.protocols.application.bgpv3.schema

.. autoclass:: pcapkit.protocols.application.bgpv3.schema.BGPv3
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.bgpv3.data

.. autoclass:: pcapkit.protocols.application.bgpv3.data.BGPv3
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv3.data.Open
   :members:
   :show-inheritance:
