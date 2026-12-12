=========
Checksums
=========

.. module:: pcapkit.protocols.misc.checksum

:mod:`pcapkit.protocols.misc.checksum` contains the pseudo-header that
upper-layer checksums cover,
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`. What the
one's-complement checksums share, such as
:class:`~pcapkit.corekit.checksum.internet.ChecksumStatus`, is in
:mod:`pcapkit.corekit.checksum.internet`.

.. versionadded:: 1.6.0

IP Pseudo-Header
================

.. module:: pcapkit.protocols.misc.checksum.ip_pseudo
.. module:: pcapkit.protocols.misc.checksum.ip_pseudo.protocol

:mod:`pcapkit.protocols.misc.checksum.ip_pseudo.protocol` contains
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`,
which implements the pseudo-header of the IP protocol family
that the upper-layer checksums cover, and :func:`pseudo_header`,
:func:`compute_upper` and :func:`verify_upper`, through which the IP layers use
it. The pseudo-header's structure is:

IPv4 (:rfc:`793#section-3.1`, :rfc:`768`):

======= ========= ========================= ===============================
Octets      Bits        Name                    Description
======= ========= ========================= ===============================
  0           0   ``ip_pseudo.src``           Source Address
  4          32   ``ip_pseudo.dst``           Destination Address
  8          64   ``ip_pseudo.zero``          Reserved
  9          72   ``ip_pseudo.protocol``      Protocol
  10         80   ``ip_pseudo.len``           Upper-Layer Packet Length
======= ========= ========================= ===============================

IPv6 (:rfc:`8200#section-8.1`):

======= ========= ========================= ===============================
Octets      Bits        Name                    Description
======= ========= ========================= ===============================
  0           0   ``ip_pseudo.src``           Source Address
  16        128   ``ip_pseudo.dst``           Destination Address
  32        256   ``ip_pseudo.len``           Upper-Layer Packet Length
  36        288   ``ip_pseudo.zero``          Reserved
  39        312   ``ip_pseudo.protocol``      Next Header
======= ========= ========================= ===============================

A checksum over the IP pseudo-header is verified and computed by the enclosing
:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` or
:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6` layer, which builds the
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`, rather than by
the upper layer reaching back to its parent. So an upper layer constructed
alone, or behind a header the IP layer does not look through, such as ESP, has
its checksum computed only if given the ``pseudo`` to compute it over, and one
parsed alone records no outcome. IPv4 computes one behind an Authentication
Header too, and IPv6 behind its extension headers, see :func:`compute_upper`.
The sum itself is in :mod:`pcapkit.corekit.checksum.internet`.

.. autoclass:: pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: protocol
   .. autoproperty:: version
   .. autoproperty:: src
   .. autoproperty:: dst

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _source
   .. automethod:: _destination
   .. automethod:: _upper_protocol
   .. automethod:: _upper_length

.. autofunction:: pcapkit.protocols.misc.checksum.ip_pseudo.protocol.pseudo_header
.. autofunction:: pcapkit.protocols.misc.checksum.ip_pseudo.protocol.compute_upper
.. autofunction:: pcapkit.protocols.misc.checksum.ip_pseudo.protocol.verify_upper

Header Schemas
--------------

.. module:: pcapkit.protocols.misc.checksum.ip_pseudo.schema

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.misc.checksum.ip_pseudo.schema.IPV4_PSEUDO_LEN``, now
   :data:`pcapkit.protocols.misc.checksum.ip_pseudo.const.IPV4_PSEUDO_LEN`
   (:issue:`2896`).

.. autoclass:: pcapkit.protocols.misc.checksum.ip_pseudo.schema.IP_Pseudo
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.misc.checksum.ip_pseudo.schema.is_ipv6
.. autofunction:: pcapkit.protocols.misc.checksum.ip_pseudo.schema.ip_pseudo_address_selector
.. autofunction:: pcapkit.protocols.misc.checksum.ip_pseudo.schema.ip_pseudo_zero_selector

Data Models
-----------

.. module:: pcapkit.protocols.misc.checksum.ip_pseudo.data

.. autoclass:: pcapkit.protocols.misc.checksum.ip_pseudo.data.IP_Pseudo
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.misc.checksum.ip_pseudo.const

.. versionadded:: 1.7.0

.. autodata:: pcapkit.protocols.misc.checksum.ip_pseudo.const.IPV4_PSEUDO_LEN

.. autodata:: pcapkit.protocols.misc.checksum.ip_pseudo.const.IPV6_PSEUDO_LEN
