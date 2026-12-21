L2F - Layer Two Forwarding Protocol
===================================

.. module:: pcapkit.protocols.link.l2f
.. module:: pcapkit.protocols.link.l2f.protocol

:mod:`pcapkit.protocols.link.l2f.protocol` contains
:class:`~pcapkit.protocols.link.l2f.protocol.L2F` only, which implements the extractor
for the Layer Two Forwarding Protocol (L2F) [*]_ as specified by :rfc:`2341`. It is
dispatched from :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
at port 1701 (:rfc:`2341#section-5.5`) through
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`, for a version nibble of ``1`` or
``9``. Its structure is:

.. table::

   ======= ===== ========================== ========================================
    Octets Bits  Name                       Description
   ======= ===== ========================== ========================================
    0          0 ``l2tp.flags.offset``      Offset bit (``F``)
   ------- ----- -------------------------- ----------------------------------------
    0          1 ``l2tp.flags.key``         Key bit (``K``)
   ------- ----- -------------------------- ----------------------------------------
    0          2 ``l2tp.flags.prio``        Priority bit (``P``)
   ------- ----- -------------------------- ----------------------------------------
    0          3 ``l2tp.flags.seq``         Sequence bit (``S``)
   ------- ----- -------------------------- ----------------------------------------
    0          4 ``l2tp.flags.reserved``    Reserved, zero
                                            (:rfc:`2341#section-4.2.3`)
   ------- ----- -------------------------- ----------------------------------------
    1         12 ``l2tp.flags.checksum``    Checksum bit (``C``)
   ------- ----- -------------------------- ----------------------------------------
    1         13 ``l2tp.version``           Version (``1``)
   ------- ----- -------------------------- ----------------------------------------
    2         16 ``l2tp.protocol``          Protocol
   ------- ----- -------------------------- ----------------------------------------
    3         24 ``l2tp.sequence``          Sequence number, with ``S`` set
   ------- ----- -------------------------- ----------------------------------------
    4         32 ``l2tp.mid``               Multiplex ID
   ------- ----- -------------------------- ----------------------------------------
    6         48 ``l2tp.clid``              Client ID
   ------- ----- -------------------------- ----------------------------------------
    8         64 ``l2tp.length``            Length, of the packet without its
                                            checksum
   ------- ----- -------------------------- ----------------------------------------
    10        80 ``l2tp.offset``            Payload offset, with ``F`` set
   ------- ----- -------------------------- ----------------------------------------
    12        96 ``l2tp.key``               Packet key, with ``K`` set
   ------- ----- -------------------------- ----------------------------------------
    16       128 ``l2tp.padding``           Octets the offset skips
   ------- ----- -------------------------- ----------------------------------------
                 ``l2tp.message``           Management message, of an
                                            ``L2F_PROTO`` packet
   ------- ----- -------------------------- ----------------------------------------
                 ``l2tp.checksum``          Checksum, with ``C`` set, after the
                                            payload
   ======= ===== ========================== ========================================

The offsets above are those of a packet with ``S``, ``F`` and ``K`` set: a clear one
leaves its field out, and the fields after it move up (:rfc:`2341#section-4.2.2`).

An ``L2F_PROTO`` packet carries one management message, read with its sub-options
by the layout its message type gives each (:rfc:`2341#section-4.4`); an ``L2F_PPP``
packet's payload is :class:`~pcapkit.protocols.link.ppp.protocol.PPP`, and an
``L2F_SLIP`` packet's is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.
The checksum, the FCS-16 of :rfc:`1662` Appendix C over the packet
(:rfc:`2341#section-4.2.9`), is verified under
:data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` and computed under
:data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`, by
:func:`~pcapkit.corekit.checksum.crc.crc16`.

.. note::

   The parsed packet appears under ``l2tp``, as an L2TPv2 or L2TPv3 one does: see
   :attr:`~pcapkit.protocols.link.l2tp.protocol.L2TP.info_name`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.link.l2f.protocol.L2F
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: version
   .. autoproperty:: length
   .. autoproperty:: protocol

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: id

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_message
   .. automethod:: _make_message
   .. automethod:: _check_message

Header Schemas
--------------

.. module:: pcapkit.protocols.link.l2f.schema

.. autoclass:: pcapkit.protocols.link.l2f.schema.L2F
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.link.l2f.schema.FlagsType
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.l2f.schema.l2f_header_length
.. autofunction:: pcapkit.protocols.link.l2f.schema.l2f_body_length
.. autofunction:: pcapkit.protocols.link.l2f.schema.l2f_management

Data Models
-----------

.. module:: pcapkit.protocols.link.l2f.data

.. autoclass:: pcapkit.protocols.link.l2f.data.L2F
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.l2f.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.l2f.data.Message
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.l2f.data.Suboption
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.link.l2f.const

.. autodata:: pcapkit.protocols.link.l2f.const.L2F_VERSION
   :no-value:
.. autodata:: pcapkit.protocols.link.l2f.const.L2F_RESERVED
   :no-value:
.. autodata:: pcapkit.protocols.link.l2f.const.L2F_PROTOCOLS
   :no-value:
.. autodata:: pcapkit.protocols.link.l2f.const.L2F_ECHO_LIMIT
   :no-value:
.. autodata:: pcapkit.protocols.link.l2f.const.L2F_DIGEST_LENGTH
   :no-value:
.. autodata:: pcapkit.protocols.link.l2f.const.L2F_ECHOES
   :no-value:
.. autodata:: pcapkit.protocols.link.l2f.const.L2F_SUBOPTION_TYPES
   :no-value:
.. autodata:: pcapkit.protocols.link.l2f.const.L2F_SUBOPTIONS
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Layer_2_Forwarding_Protocol
