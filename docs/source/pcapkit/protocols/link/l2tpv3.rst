L2TPv3 - Layer Two Tunnelling Protocol Version 3
================================================

.. module:: pcapkit.protocols.link.l2tpv3
.. module:: pcapkit.protocols.link.l2tpv3.protocol

:mod:`pcapkit.protocols.link.l2tpv3.protocol` contains
:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`, which implements the extractor
for the Layer Two Tunnelling Protocol version 3 (L2TPv3) [*]_ as specified by
:rfc:`3931`, and :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3Context`. It is
dispatched from :attr:`Internet.__proto__
<pcapkit.protocols.internet.internet.Internet.__proto__>` at IP protocol 115, and from
:attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>` at port
1701 through :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`, for a version nibble
of ``3``. Its structure is:

.. table::

   ======= ===== ======================== ==========================================
    Octets Bits  Name                     Description
   ======= ===== ======================== ==========================================
    0          0 ``l2tp.session_id``      Session ID, over IP; zero for a control
                                          message (:rfc:`3931#section-4.1.1`)
   ------- ----- ------------------------ ------------------------------------------
    0          0 ``l2tp.type``            Type, as ``T`` says over UDP; over IP,
                                          control where the Session ID is zero
   ------- ----- ------------------------ ------------------------------------------
    0          0 ``l2tp.flags``           ``T``, ``L`` and ``S`` of a control
                                          message
   ------- ----- ------------------------ ------------------------------------------
    0          1 ``l2tp.reserved_bits``   Reserved bits of the first word
   ------- ----- ------------------------ ------------------------------------------
    1         12 ``l2tp.version``         Version (``3``)
   ------- ----- ------------------------ ------------------------------------------
    2         16 ``l2tp.length``          Length, of a control message with ``L``
                                          set
   ------- ----- ------------------------ ------------------------------------------
    4         32 ``l2tp.ccid``            Control Connection ID, of a control
                                          message
   ------- ----- ------------------------ ------------------------------------------
    8         64 ``l2tp.ns``              Sequence Number, of a control message
                                          with ``S`` set
   ------- ----- ------------------------ ------------------------------------------
    10        80 ``l2tp.nr``              Next Sequence Number, of a control message
                                          with ``S`` set
   ------- ----- ------------------------ ------------------------------------------
    2         16 ``l2tp.reserved``        Reserved, of a data message over UDP
   ------- ----- ------------------------ ------------------------------------------
    4         32 ``l2tp.session_id``      Session ID, of a data message over UDP
   ------- ----- ------------------------ ------------------------------------------
    8         64 ``l2tp.cookie``          Cookie, of a data message: 0, 4 or 8
                                          octets
   ------- ----- ------------------------ ------------------------------------------
                 ``l2tp.sublayer``        Default L2-Specific Sublayer, of a data
                                          message (:rfc:`3931#section-4.6`)
   ======= ===== ======================== ==========================================

Over IP, a control message's header follows its zero Session ID, and a data message
has no first word: its Session ID opens it. The offsets above are those over UDP, of
a control message with ``L`` and ``S`` set: without ``L`` it has no Length, and
without ``S`` no Ns or Nr, so the fields after them move up.

A data message's Cookie length and L2-Specific Sublayer are its session's, which
its Session ID alone gives (:rfc:`3931#section-4.1`) and its control messages
negotiated (:rfc:`3931#section-5.4.4`). Those AVPs are kept raw, so
:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3Context` tells them, per session
or for every session, through :mod:`pcapkit.corekit.context`:

.. code-block:: python

   from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3Context

   context = L2TPv3Context()
   context.register(0x5678ff03, cookie_length=4, sublayer=1)
   extraction = pcapkit.extract('l2tpv3.pcap', context=context)

Without one, a data message has neither. Its tunnelled frame, like a control
message's AVPs, is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

.. note::

   The parsed message appears under ``l2tp``, as an L2TPv2 one does: see
   :attr:`~pcapkit.protocols.link.l2tp.protocol.L2TP.info_name`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.link.l2tpv3.protocol.L2TPv3
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: version
   .. autoproperty:: length
   .. autoproperty:: type

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: id
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__
   .. automethod:: __init__
   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_sublayer
   .. automethod:: _session_layout
   .. automethod:: _make_data

.. autoclass:: pcapkit.protocols.link.l2tpv3.protocol.L2TPv3Context
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: cookie_length
   .. autoproperty:: sublayer
   .. autoproperty:: sessions

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: register
   .. automethod:: match

.. _mimic-mode-l2tpv3:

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
   * - L2TPv3, a data message's Session ID over UDP,
       :meth:`L2TPv3.read <pcapkit.protocols.link.l2tpv3.protocol.L2TPv3.read>`
     - unset
     - zero is warned of on a parse and read on, rebuilt byte-exactly, and
       refused on a fresh construction, as it is reserved for control messages
       (:rfc:`3931#section-4.1.1.1`) and a data message's is non-zero
       (:rfc:`3931#section-4.1`)
   * -
     - ``wireshark``
     - read and built silently, as ``process_l2tpv3_data_udp`` reads the Session
       ID unchecked (:file:`dissectors/packet-l2tp.c`)
   * -
     - ``dpkt``
     - as unset: dpkt has no L2TP dissector, only ``IP_PROTO_L2TP``
       (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0's ``L2TP`` reads every version as the :rfc:`2661`
       header (:file:`scapy/layers/l2tp.py`)
   * - L2TPv3, a control message's ``L`` and ``S`` bits,
       :meth:`L2TPv3.read <pcapkit.protocols.link.l2tpv3.protocol.L2TPv3.read>`
     - unset
     - a clear one is warned of on a parse, once per bit, and the message read by
       the bits: without ``L`` it has no Length and its payload runs to the end of
       the data, and without ``S`` it has no Ns or Nr. It is rebuilt
       byte-exactly, and refused on a fresh construction, as
       :rfc:`3931#section-3.2.1` has both set. Octets short of the fields the bits
       give it are refused
   * -
     - ``wireshark``
     - read and built silently, as ``process_l2tpv3_control`` reads the Length
       only where ``L`` is set and Ns and Nr only where ``S`` is, and dissects no
       AVPs without ``L``. Its peek at the first AVP, which throws where fewer
       octets than an AVP header follow, is not followed, as for a message with
       both set: the AVPs are kept raw (:file:`dissectors/packet-l2tp.c`)
   * -
     - ``dpkt``
     - as unset: dpkt has no L2TP dissector, only ``IP_PROTO_L2TP``
       (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0's ``L2TP`` reads every version as the :rfc:`2661`
       header (:file:`scapy/layers/l2tp.py`)
   * - L2TPv3, a control message's ``T`` bit over IP,
       :meth:`L2TPv3.read <pcapkit.protocols.link.l2tpv3.protocol.L2TPv3.read>`
     - unset
     - clear, it is warned of on a parse and the message read as a control
       message, as its zero Session ID marks it (:rfc:`3931#section-4.1.1.2`). It
       is rebuilt byte-exactly, and refused on a fresh construction, as
       :rfc:`3931#section-3.2.1` has it set
   * -
     - ``wireshark``
     - read and built silently, as ``dissect_l2tp_ip`` reads a message with a zero
       Session ID as a control message whatever ``T`` says
       (:file:`dissectors/packet-l2tp.c`)
   * -
     - ``dpkt``
     - as unset: dpkt has no L2TP dissector, only ``IP_PROTO_L2TP``
       (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 binds ``L2TP`` to UDP port 1701 alone, so reads
       nothing over IP protocol 115 (:file:`scapy/layers/l2tp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.link.l2tpv3.schema

.. autoclass:: pcapkit.protocols.link.l2tpv3.schema.L2TPv3
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.link.l2tpv3.schema.FlagsType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.l2tpv3.schema.SublayerType
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.l2tpv3.schema.l2tpv3_has_word
.. autofunction:: pcapkit.protocols.link.l2tpv3.schema.l2tpv3_control
.. autofunction:: pcapkit.protocols.link.l2tpv3.schema.l2tpv3_has_length
.. autofunction:: pcapkit.protocols.link.l2tpv3.schema.l2tpv3_has_sequence
.. autofunction:: pcapkit.protocols.link.l2tpv3.schema.l2tpv3_udp_data
.. autofunction:: pcapkit.protocols.link.l2tpv3.schema.l2tpv3_payload_length

Data Models
-----------

.. module:: pcapkit.protocols.link.l2tpv3.data

.. autoclass:: pcapkit.protocols.link.l2tpv3.data.L2TPv3
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.l2tpv3.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.l2tpv3.data.Sublayer
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.link.l2tpv3.const

.. autodata:: pcapkit.protocols.link.l2tpv3.const.CONTROL_HEADER_LENGTH
   :no-value:
.. autodata:: pcapkit.protocols.link.l2tpv3.const.LENGTH_BIT
   :no-value:
.. autodata:: pcapkit.protocols.link.l2tpv3.const.SEQUENCE_BIT
   :no-value:
.. autodata:: pcapkit.protocols.link.l2tpv3.const.CONTROL_RESERVED
   :no-value:
.. autodata:: pcapkit.protocols.link.l2tpv3.const.DATA_RESERVED
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.l2tpv3.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.l2tpv3.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Layer_2_Tunneling_Protocol
