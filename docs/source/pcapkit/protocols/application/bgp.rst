BGP - Border Gateway Protocol
=============================

.. module:: pcapkit.protocols.application.bgp
.. module:: pcapkit.protocols.application.bgp.protocol

:mod:`pcapkit.protocols.application.bgp.protocol` contains
:class:`~pcapkit.protocols.application.bgp.protocol.BGP`, an abstract base class for
the Border Gateway Protocol family [*]_, and
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`, the session state
its members read messages under. The concrete versions live in modules of their
own:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
     - TCP port
   * - 4
     - :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`
     - :rfc:`4271`
     - 179

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.bgp.protocol.BGP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: alias
   .. autoproperty:: info_name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: from_data
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __init__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _member_of_version
   .. automethod:: _construction_member

Version Dispatch
----------------

Parsing octets through the base, or building it from fields, gives the member its
``version`` keyword names; without it, octets give
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`, the one member, and
fields are refused, since no field picks a member (:issue:`2574`). Parsing a member,
``version`` must be its own (:issue:`2840`). A BGP-4 message carries a Version in
an OPEN alone, which BGPv4 refuses but for 4 (:rfc:`4271#section-6.2`).
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP._member_of_version` maps
``4`` to BGPv4 and refuses any other version.
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP.from_data` picks the member
by the class of the data model it is handed, and refuses a :obj:`dict`, as no key of
one names a version. TCP port 179 (:rfc:`4271#section-8.2.1`) binds the base, which
makes the switch.

Session State
-------------

The capabilities both speakers advertise in their OPEN messages settle what the
octets of a later message do not say (:rfc:`5492#section-3`): the octets of an AS
number (:rfc:`6793#section-4`), whether a message other than an OPEN or a KEEPALIVE
may be longer than 4096 octets (:rfc:`8654#section-4`), and the address families
whose prefixes carry a Path Identifier (:rfc:`7911#section-3`). A
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives them:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.bgp.protocol import BGPContext

   extraction = pcapkit.extract('bgp.pcap', context=BGPContext(four_octet_as=True))

Without one, as :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` reads
a message, the octets of an AS number are those that alone lay out an UPDATE's
first AS_PATH, an AGGREGATOR of six or eight octets picking where both do; where
nothing picks, an AS_PATH is kept as raw octets, and an empty one is read at
two. Under :envvar:`PCAPKIT_MIMIC` ``wireshark`` and ``scapy``, they are those
its engine takes, as :ref:`mimic-mode-bgpv4` has it. A Length up to 65535 is
taken, and no prefix carries a Path Identifier.

.. autoclass:: pcapkit.protocols.application.bgp.protocol.BGPContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: four_octet_as
   .. autoproperty:: extended_message
   .. autoproperty:: add_path

   .. rubric:: Methods

   .. automethod:: protocol

   .. rubric:: Data Models

   .. automethod:: __repr__

.. _bgp-constants:

Constants
---------

.. module:: pcapkit.protocols.application.bgp.const

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_MARKER

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_MAX_LENGTH

Auxiliary Data
--------------

.. autodata:: pcapkit.protocols.application.bgp.protocol._MEMBERS
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.protocol._MODELS
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol
