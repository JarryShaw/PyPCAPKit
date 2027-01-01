IMAP - Internet Message Access Protocol
=======================================

.. module:: pcapkit.protocols.application.imap
.. module:: pcapkit.protocols.application.imap.protocol

:mod:`pcapkit.protocols.application.imap.protocol` contains
:class:`~pcapkit.protocols.application.imap.protocol.IMAP`, which implements an
extractor for the Internet Message Access Protocol (IMAP), version 4rev2
[:rfc:`9051`] and version 4rev1 [:rfc:`3501`], at TCP port 143, with its
non-synchronizing literals [:rfc:`7888`]. Each layer is one command or
response with the literals it frames, whose octets, a message's body among
them, are kept undecoded.

.. versionadded:: 1.11.0

.. autoclass:: pcapkit.protocols.application.imap.protocol.IMAP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-imap:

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
   * - IMAP, :class:`~pcapkit.protocols.application.imap.protocol.IMAP`
     - unset
     - a NUL outside a ``literal8``, text that is not UTF-8, no SP after a
       status or the ``+`` of a continuation request, a literal of more than
       ``2 ** 63 - 1`` octets or a message number or count of ``2 ** 32`` or
       more, and a number before ``EXPUNGE`` or ``FETCH`` that is zero or has
       leading zeros, so no ``nz-number`` (:rfc:`9051#section-9`), and a
       non-synchronizing literal in server data (:rfc:`9051#section-4.3`),
       warn on a parse and are refused on a construction; a non-synchronizing
       literal of more than 4096 octets is read and built silently, as
       ``LITERAL+`` lifts that limit (:rfc:`7888#section-3`)
   * -
     - ``wireshark``
     - each rule is read and built silently, as ``dissect_imap`` checks none
       of them (:file:`dissectors/packet-imap.c`). It ends a line at a CR or
       LF alone, which :mod:`pcapkit` does not follow, as every line ends with
       CRLF (:rfc:`9051#section-2.2`) and a literal's octets may hold either.
       It frames a literal only in an untagged ``FETCH`` and hands its octets
       to IMF, which :mod:`pcapkit` does not follow, as a command's or server
       data's every line may announce one (:rfc:`9051#section-4.3`) and a
       message's body is no part of IMAP's grammar. It tells a request by the
       port, asks for the next segment where a line or literal is cut, and
       hands to TLS the segments after ``STARTTLS``, and those from one of a
       conversation's first two segments (``ssl_heur_tries_left``) whose
       first ``IMAP_HEUR_LEN``, 5, octets are not all printable
       (``check_imap_heur``), none of which :mod:`pcapkit` follows, as it
       reads each layer from one segment's octets by their grammar, with no
       session state, and keeps a segment it cannot read as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
   * -
     - ``dpkt``
     - as unset, since DPKT has no IMAP dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no IMAP layer: ``Packet.guess_payload_class``
       finds no binding for its port and reads the payload as ``Raw``
       (:file:`scapy/packet.py`)

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.imap.protocol.Type
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.protocol.Status
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.protocol.LiteralType
   :members:
   :show-inheritance:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.imap.schema

.. autoclass:: pcapkit.protocols.application.imap.schema.IMAP
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.imap.schema.imap_kind
.. autofunction:: pcapkit.protocols.application.imap.schema.imap_split
.. autofunction:: pcapkit.protocols.application.imap.schema.imap_layer_length

Data Models
-----------

.. module:: pcapkit.protocols.application.imap.data

.. autoclass:: pcapkit.protocols.application.imap.data.IMAP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.data.StringLiteral
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.data.Command
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.data.Status
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.data.ServerData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.data.ContinueReq
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.imap.data.Continuation
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.imap.const

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_TAG
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_CONTINUE_REQ
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_STATUS
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_DATA
   :no-value:
.. autodata:: pcapkit.protocols.application.imap.const.IMAP_NZ_NUMBER_NAMES
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_COMMAND
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_CONTINUATION
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_LITERAL
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_RESP_CODE
   :no-value:

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_NUMBER_MAX

.. autodata:: pcapkit.protocols.application.imap.const.IMAP_NUMBER64_MAX

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.imap.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.imap.mimic.MIMIC_RULES
   :no-value:

