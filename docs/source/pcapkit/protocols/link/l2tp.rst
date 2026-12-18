L2TP - Layer Two Tunnelling Protocol
====================================

.. module:: pcapkit.protocols.link.l2tp
.. module:: pcapkit.protocols.link.l2tp.protocol

:mod:`pcapkit.protocols.link.l2tp.protocol` contains
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` only, an abstract base class for the
Layer Two Tunnelling Protocol family [*]_. The concrete versions live in modules
of their own:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
   * - L2F
     - :class:`~pcapkit.protocols.link.l2f.protocol.L2F`
     - :rfc:`2341`
   * - L2TPv2
     - :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`
     - :rfc:`2661`
   * - L2TPv3
     - :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`
     - :rfc:`3931`

The base parses no header, as :class:`~pcapkit.protocols.internet.ip.protocol.IP`
does for its family: only the first 16-bit word, with the version nibble at bits
12-15, is common to every version, so parsing further would impose one version's
layout on all.

.. autoclass:: pcapkit.protocols.link.l2tp.protocol.L2TP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: info_name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
   .. automethod:: from_data

   .. rubric:: Data Models

   .. automethod:: __init__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _version_of
   .. automethod:: _member_of_version
   .. automethod:: _construction_member
   .. automethod:: _check_version

L2F
---

**L2F** [:rfc:`2341`] is reached when the version nibble reads ``1`` or ``9``. It is
*not* an earlier version of L2TP: :rfc:`2661` §3.1 requires ``Ver`` to be 2 and reserves
the value 1 "to permit detection of L2F packets should they arrive intermixed with
L2TP packets". L2F is a separate protocol with its own header, so it is
:class:`~pcapkit.protocols.link.l2f.protocol.L2F`, the canonical name, with ``L2TPv1``
only as an alias in its :meth:`~pcapkit.protocols.link.l2f.protocol.L2F.id`: canonical
name first, alias second, since callers take element zero as canonical. Its ``Ver`` is
the low three bits of the nibble, under its ``C`` flag (:rfc:`2341` §4.2.2), so ``9`` is
a checksummed L2F packet's.

Version Dispatch
----------------

Parsing octets through the base, or building it from fields, gives the
member its ``version`` keyword names; without it, octets give the one their version
nibble names, and fields are refused, since no field picks a member (:issue:`2574`).
Parsing a member, ``version`` must be its own (:issue:`2840`).
:meth:`~pcapkit.protocols.link.l2tp.protocol.L2TP._member_of_version` maps ``1`` to
:class:`~pcapkit.protocols.link.l2f.protocol.L2F`, ``2`` to
:class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` and ``3`` to
:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`, and refuses any other version,
for that field, for the nibble and for the data
:meth:`~pcapkit.protocols.link.l2tp.protocol.L2TP.from_data` is handed; the nibble ``9``
is read as ``1``. UDP port 1701, which L2F, v2 and v3 share, binds the base, which makes
the switch. IP protocol 115 binds L2TPv3 itself: over IP a v3 data message opens with its
Session ID and carries no version nibble (:rfc:`3931#section-4.1.1.1`). Unlike
:class:`~pcapkit.protocols.application.http.protocol.HTTP`, whose
:meth:`~pcapkit.protocols.application.http.protocol.HTTP._guess_version` has to *infer*
the version, L2TP states it in the version nibble.

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Layer_2_Tunneling_Protocol
