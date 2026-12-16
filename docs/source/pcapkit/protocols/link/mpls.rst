MPLS - Multiprotocol Label Switching
====================================

.. module:: pcapkit.protocols.link.mpls
.. module:: pcapkit.protocols.link.mpls.protocol

:mod:`pcapkit.protocols.link.mpls.protocol` contains
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS`, which implements the
extractor for the Multiprotocol Label Switching (MPLS) label stack [*]_ of
:rfc:`3032`, a run of label stack entries whose structure is:

.. table::

   ====== ===== ======================= ===================================
   Octets Bits  Name                    Description
   ====== ===== ======================= ===================================
   0          0 ``mpls.stack``          Label Stack Entries
   0          0 ``mpls.stack.label``    Label
   2         20 ``mpls.stack.tc``       Traffic Class
   2         23 ``mpls.stack.s``        Bottom of Stack
   3         24 ``mpls.stack.ttl``      Time to Live
   ====== ===== ======================= ===================================

Ethernet, and each layer dispatching on an EtherType as it does, hands it the
payload of EtherType ``0x8847`` and ``0x8848`` (:rfc:`3032#section-5`,
:rfc:`5332#section-4`), and PPP that of protocol ``0x0281`` and ``0x0283``
(:rfc:`3032#section-4.3`), though :rfc:`5332#section-5` now sends every labelled
packet on ``0x0281``. The stack runs through the first entry with its S bit set,
and the label at its bottom decides what follows:

.. mermaid::

   flowchart TD
       S["mpls.stack, through<br/>the entry with S set"] --> X{"the bottom entry right<br/>after an Extension Label?"}
       X -->|"yes, an extended<br/>special-purpose label"| RAW["Raw"]
       X -->|no| L{"MPLS.__proto__, by<br/>the label at the bottom"}
       L -->|"0, IPv4 Explicit NULL"| V4["IPv4"]
       L -->|"2, IPv6 Explicit NULL"| V6["IPv6"]
       L -->|"any other, unless<br/>registered"| RAW

A label right after an Extension Label is read as an
:class:`~pcapkit.const.mpls.extended_label.ExtendedLabel` member, any other below
16 as a :class:`~pcapkit.const.mpls.label.Label` member, and one from 16 on as an
:class:`int`, as no registry names it.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.link.mpls.protocol.MPLS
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
   .. automethod:: _read_label
   .. automethod:: _read_bottom

.. _mimic-mode-mpls:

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
   * - MPLS, a Router Alert or Extension Label at the bottom of the stack, a
       label 0 to 15 right after an Extension Label, and an Implicit NULL Label
       anywhere in it, :meth:`MPLS.read
       <pcapkit.protocols.link.mpls.protocol.MPLS.read>`
     - unset
     - each warns on a parse and reads on, rebuilds byte-exactly, and is
       refused on a fresh construction, as :rfc:`3032#section-2.1`,
       :rfc:`7274#section-3.1` and :rfc:`9017#section-4` rule out all but the
       Implicit NULL Label, which never appears in the encapsulation, as an LSR
       pops the stack rather than swap one in (:rfc:`3032#section-2.1`)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_mpls`` reads every entry,
       flagging only a Generic Associated Channel Label off the bottom of the
       stack, and reads the label after an Extension Label as any other
       (:file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - each is read and built silently, as ``Ethernet._unpack_data``, DPKT's
       only reader of a stack, takes each entry as an ``MPLSlabel`` and checks
       none (:file:`dpkt/ethernet.py`)
   * -
     - ``scapy``
     - each is read and built silently, as Scapy 2.8.0's ``MPLS`` reads each
       entry as a layer of its own and checks none
       (:file:`scapy/contrib/mpls.py`)
   * - MPLS, the payload under a label at the bottom of the stack other than an
       IPv4 or IPv6 Explicit NULL Label, :meth:`MPLS.read
       <pcapkit.protocols.link.mpls.protocol.MPLS.read>`
     - unset
     - kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, unless
       :func:`~pcapkit.foundation.registry.protocols.link.register_mpls` binds
       the label, as only the label's binding names the payload's protocol
       (:rfc:`3032#section-2.2`)
   * -
     - ``wireshark``
     - as unset, though ``dissect_mpls`` reads the payload under a label bound
       to no dissector, as 0 and 2 are not, by its heuristic dissectors and then
       by its first nibble, which :mod:`pcapkit` does not follow, as no octet of
       the payload names its protocol (:issue:`3013`,
       :file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - as unset, though ``Ethernet._unpack_data`` reads IPv4 off a first octet
       ``0x45``, IPv6 off a first nibble 6, Ethernet, past a control word
       opening ``00 00``, off any other where 14 octets or more follow the
       stack, and further entries off any other where fewer do, as
       ``Ethernet.__init__`` runs it again, or raises, whatever the label, and
       reads 24 entries at most, which :mod:`pcapkit` does not follow, as no
       octet of the payload names its protocol and only the S bit ends the
       stack (:issue:`3013`, :file:`dpkt/ethernet.py`)
   * -
     - ``scapy``
     - as unset, though Scapy 2.8.0's ``MPLS.guess_payload_class`` reads IPv4,
       BIER and IPv6 off a first nibble 4, 5 and 6, a control word off
       ``00 00``, and Ethernet off any other, which :mod:`pcapkit` does not
       follow, as no octet of the payload names its protocol (:issue:`3013`,
       :file:`scapy/contrib/mpls.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.link.mpls.schema

.. autoclass:: pcapkit.protocols.link.mpls.schema.MPLS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.mpls.schema.LabelEntry
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.link.mpls.schema.EntryType
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.mpls.schema.label_stack_extent

Data Models
-----------

.. module:: pcapkit.protocols.link.mpls.data

.. autoclass:: pcapkit.protocols.link.mpls.data.MPLS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.mpls.data.LabelEntry
   :members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Multiprotocol_Label_Switching
