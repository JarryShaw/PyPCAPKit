BSD Loopback Encapsulation
==========================

.. module:: pcapkit.protocols.link.loopback
.. module:: pcapkit.protocols.link.loopback.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.link.loopback.family_byteorder``, with no alias:
   :mod:`pcapkit.protocols.link.loopback` exports the protocol class alone
   (:issue:`2534`).

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.link.loopback.protocol.family_byteorder``, now
   :func:`pcapkit.corekit.schema.byteorder.family_byteorder` (:issue:`2897`).

:mod:`pcapkit.protocols.link.loopback.protocol` contains
:class:`~pcapkit.protocols.link.loopback.protocol.Loopback`,
which implements the extractor for the BSD loopback
encapsulation [*]_ of ``LINKTYPE_NULL`` and ``LINKTYPE_LOOP``,
whose structure is:

.. table::

   ====== ===== =================== ===================================
   Octets Bits  Name                Description
   ====== ===== =================== ===================================
   0          0 ``loopback.family`` Address Family (Internet Layer)
   ====== ===== =================== ===================================

The address family is in the byte order of the capturing host for
``LINKTYPE_NULL``, which no capture format records, so it is inferred from the
octets; for ``LINKTYPE_LOOP`` it is always in network byte order. Either way it
is kept as ``loopback.byteorder``.

.. autoclass:: pcapkit.protocols.link.loopback.protocol.Loopback
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __proto__
      :no-value:

   .. autoattribute:: __proto_bits__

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

   .. automethod:: __init__

   .. rubric:: Utilities

   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.link.loopback.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.link.loopback``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.link.loopback.schema.Loopback
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.link.loopback.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.link.loopback``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.link.loopback.data.Loopback
   :members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.tcpdump.org/linktypes/LINKTYPE_NULL.html
