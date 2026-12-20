BGPv1 - Border Gateway Protocol, BGP-1
======================================

.. module:: pcapkit.protocols.application.bgpv1
.. module:: pcapkit.protocols.application.bgpv1.protocol

:mod:`pcapkit.protocols.application.bgpv1.protocol` holds
:class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`, the extractor for the
Border Gateway Protocol message of :rfc:`1105`, BGP-1, a member of the
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` family, whose header carries
its Version and a Hold Time. The message header is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``bgp.marker``             Marker
   ------ ----- -------------------------- ------------------------------------
   2         16 ``bgp.length``             Length of the message
   ------ ----- -------------------------- ------------------------------------
   4         32 ``bgp.version``            Version
   ------ ----- -------------------------- ------------------------------------
   5         40 ``bgp.type``               Type
   ------ ----- -------------------------- ------------------------------------
   6         48 ``bgp.hold_time``          Hold Time
   ------ ----- -------------------------- ------------------------------------
   8         64 ``bgp.message``            Message, by Type
   ====== ===== ========================== ====================================

Its codes are in :mod:`pcapkit.const.bgpv1`. Under :envvar:`PCAPKIT_MIMIC`, a
message is read as :ref:`mimic-mode-bgp` has it.

.. versionadded:: 1.13.0

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.bgpv1.protocol.BGPv1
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
   .. automethod:: _read_update
   .. automethod:: _make_update
   .. automethod:: _read_notification
   .. automethod:: _make_notification
   .. automethod:: _import_next_layer
   .. automethod:: _make_ipv4
   .. automethod:: _make_count

Header Schemas
--------------

.. module:: pcapkit.protocols.application.bgpv1.schema

.. autoclass:: pcapkit.protocols.application.bgpv1.schema.BGPv1
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.bgpv1.data

.. autoclass:: pcapkit.protocols.application.bgpv1.data.BGPv1
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv1.data.Open
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv1.data.Update
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv1.data.Hop
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv1.data.Route
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv1.data.Notification
   :members:
   :show-inheritance:
