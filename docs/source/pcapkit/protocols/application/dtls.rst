DTLS - Datagram Transport Layer Security
==============================================

.. module:: pcapkit.protocols.application.dtls
.. module:: pcapkit.protocols.application.dtls.protocol

:mod:`pcapkit.protocols.application.dtls.protocol` contains
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`, which implements an
extractor for Datagram Transport Layer Security (DTLS) [*]_ -- DTLS 1.0
(:rfc:`4347`), DTLS 1.2 (:rfc:`6347`) and its connection-ID records
(:rfc:`9146`), and DTLS 1.3's legacy-format and
unified-header records (:rfc:`9147`) -- at the record layer, plus the epoch/sequence-number fields and
the handshake-message fragment header that set DTLS apart from
:class:`~pcapkit.protocols.application.tls.protocol.TLS`, whose reliable, ordered
transport needs neither. It also contains
:class:`~pcapkit.protocols.application.dtls.protocol.DTLSContext`, which holds the
connection IDs those records carry.

Version Identification
----------------------

As with :class:`~pcapkit.protocols.application.tls.protocol.TLS`, one class parses
every version and :meth:`~pcapkit.protocols.application.dtls.protocol.DTLS.read` sets
:attr:`~pcapkit.protocols.application.dtls.protocol.DTLS.alias` from the record;
:meth:`~pcapkit.protocols.application.dtls.protocol.DTLS.id` stays ``('DTLS',)``.

.. list-table::
   :header-rows: 1

   * - Legacy record version
     - :attr:`~pcapkit.protocols.application.dtls.protocol.DTLS.alias`
   * - ``0xFEFF``
     - ``DTLS 1.0``
   * - ``0xFEFD``
     - ``DTLS 1.2``
   * - ``0xFEFD``, or ``0xFEFF`` on an initial ``ClientHello``, whose
       ``supported_versions`` extension lists ``0xFEFC``
     - ``DTLS 1.3``
   * - any other ``0xFExx``
     - ``DTLS``
   * - unified header (first octet ``001CSLEE``, :rfc:`9147#section-4.1`)
     - ``DTLS 1.3``

DTLS 1.3 never puts its own ``0xFEFC`` on the record layer
(:rfc:`9147#section-4`), so a legacy-format record is told apart only by the
``supported_versions`` peek. A version the table does not name keeps the
generic ``DTLS`` alias rather than claiming a specific one.

A unified-header record has no legacy version to read. Its first octet's top
three bits are ``001``, which no legacy content type (20 through 27) sets, so
the two formats are told apart by that octet alone.

A ``tls12_cid`` record is ``DTLS 1.2``: :rfc:`9146#section-10.3` limits the
content type to that version, so one with another legacy version is refused.

Connection IDs
--------------

A ``tls12_cid`` record carries a connection ID between its sequence number
and its length (:rfc:`9146#section-4`), and a DTLS 1.3 unified header with
its ``C`` bit set carries one between its first octet and its sequence number
(:rfc:`9147#section-4`). Either way the ID's length is negotiated rather than
carried. :class:`~pcapkit.protocols.application.dtls.protocol.DTLSContext` resolves
it for both, in this order:

* a connection ID that a ``ClientHello`` or ``ServerHello``
  ``connection_id`` extension negotiated earlier in the capture, each peer
  naming the one it receives (:rfc:`9146#section-3`,
  :rfc:`9147#section-9.1`), and that the record's ID begins with;
* the ``cid_length`` the caller gives
  :class:`~pcapkit.protocols.application.dtls.protocol.DTLSContext`.

Without either the record stays :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.
A dissected one reports its connection ID alongside its other header fields,
and keeps its encrypted content as octets. The context reaches DTLS through
:mod:`pcapkit.corekit.context`:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.dtls.protocol import DTLSContext

   extraction = pcapkit.extract('dtls.pcap', context=DTLSContext(cid_length=8))

The connection IDs a
:class:`~pcapkit.protocols.application.dtls.protocol.DTLSContext` learns belong to that
instance: a new one starts with none, and a reused one keeps what it learned.
An extraction given none keeps its own in its own registry, so what its
handshakes negotiate lasts for its capture only. A registry passed as
``context`` to several parses carries its instance across them.

Matching by value relies on IDs being self-delineating
(:rfc:`9146#section-4`): with ``c1c2c3c4`` registered, a record whose ID is
``c1c2c3c400010203`` reads as carrying ``c1c2c3c4``.

A rebuild parses each layer's octets again, so ``from_data`` takes the same
``context``. Without it the octets still rebuild exactly, and
``DTLS.from_data`` keeps its chain, but a record with a connection ID under a
rebuilt UDP layer reads as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

Records in One Datagram
-----------------------

A whole record after the first in a UDP datagram is dissected as a further
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` layer, the previous record's
payload (:rfc:`6347#section-4.1.1`, :rfc:`9147#section-4.3`, :issue:`2535`): a
``ChangeCipherSpec`` followed by an ``Alert`` reads ``UDP:DTLS 1.2:DTLS 1.2``.
A unified-header record is delimited by its length; one without a length runs
to the end of the datagram, so it is the last (:rfc:`9147#section-4`). The
exceptions:

* A whole record that fails to decode becomes
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw` together with everything after it.
* Octets that open no whole record stay raw, with no error: an unsupported
  content type, a legacy version outside ``0xFExx``, a header cut short, a
  length past the end of the datagram or past the RFCs' bound (``2 ** 14 +
  2048``, or 16 to ``2 ** 14 + 256`` for a unified header), or a connection ID
  whose length is not known, which leaves the record's end unknown.
* A parse told to stop at DTLS (``protocol='DTLS'`` or ``layer='Application'``)
  keeps the rest of the datagram raw.
* Each record is a layer, so :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
  bounds how many are dissected.

An SCTP user message carries exactly one record (:rfc:`6083#section-4.1`), so
octets after the record opening one, a further record or not, warn once and are
read on as in a datagram (:issue:`3581`); a construction of
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` knows no carrier, so
builds them. A record knows its carrier by the code it was dispatched on, a
:class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`
member from :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` and a port
from :class:`~pcapkit.protocols.transport.udp.protocol.UDP`.

A record read as DTLS that breaks a format or value rule warns and is read on,
and a construction refuses it, as for
:class:`~pcapkit.protocols.application.tls.protocol.TLS` (:issue:`3234`): those
rules, with ``2 ** 14 + 256`` in a DTLS 1.3 record, and a unified header's
ciphertext of under 16 or over ``2 ** 14 + 256`` octets (:rfc:`9147#section-4`,
:rfc:`9147#section-4.2.3`). :ref:`mimic-mode-dtls`, and :ref:`SSL's Mimic Mode
<mimic-mode-ssl>` for the rules TLS shares, have what each
:envvar:`PCAPKIT_MIMIC` value does instead.

Known Limitations
-----------------

**A handshake message split across DTLS records is not decoded here**
(:rfc:`6347#section-4.2.3`, :issue:`2440`). Each fragment is flagged
:attr:`~pcapkit.protocols.application.dtls.data.DTLSHandshake.is_fragmented`
and its :attr:`~pcapkit.protocols.application.dtls.data.DTLSHandshake.body`
kept as raw octets. ``Extractor(fin, reassembly=['dtls'])`` reassembles the
message, and :func:`~pcapkit.foundation.analysis.dtls.dtls_handshake` decodes it
with :meth:`~pcapkit.protocols.application.dtls.protocol.DTLS.analyze_handshake`, which
reads it with :meth:`~pcapkit.protocols.application.dtls.protocol.DTLS.read_handshake`.

**A connection ID or cipher suite negotiated in a fragmented hello is not
learned**: the message is not decoded here, so neither its ``connection_id``
extension nor its ``cipher_suite`` is read, and a reassembled message is read
with no :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`.

**A connection ID a DTLS 1.3** ``NewConnectionId`` **issues is not learned**
(:rfc:`9147#section-9`, :issue:`2625`): the message is encrypted, so only the
caller can give it to
:class:`~pcapkit.protocols.application.dtls.protocol.DTLSContext`.

**A unified-header record carries only the low two bits of the epoch**, and
its sequence number is header-protected, so the values it reports are the
ones on the wire.

.. versionadded:: 1.6.0

.. versionchanged:: 1.10.0

   A record read as DTLS that breaks a format or value rule warns and is read
   on, and a construction refuses it; one past its length bound, or a unified
   header's ciphertext under 16 octets, was refused, and the others were read
   silently (:issue:`3272`).

.. versionchanged:: 1.11.0

   The handshake messages after the hellos and ``EncryptedExtensions``, a
   ``heartbeat`` record and an ``ack`` record decode; they were kept as
   octets (:issue:`2969`).

   Octets after the record opening an SCTP user message warn; they were
   read silently (:issue:`3581`).

.. versionchanged:: 1.12.0

   A ``ServerKeyExchange`` and a ``ClientKeyExchange`` decode by the cipher
   suite a ``ServerHello`` before them in their record selects (:issue:`3653`),
   or else a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`
   holds (:issue:`3679`); they were kept as octets.

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.dtls.protocol.DTLS
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id

   .. automethod:: read
   .. automethod:: make
   .. automethod:: unpack
   .. automethod:: read_handshake
   .. automethod:: analyze_handshake
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

.. autoclass:: pcapkit.protocols.application.dtls.protocol.DTLSContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: connection_ids
   .. autoproperty:: cid_length

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: register
   .. automethod:: match

.. _mimic-mode-dtls:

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
   * - DTLS unified-header and ``tls12_cid`` records, :meth:`DTLS.read
       <pcapkit.protocols.application.dtls.protocol.DTLS.read>`
     - unset
     - a unified header's ciphertext under 16 octets
       (:rfc:`9147#section-4.2.3`) or over ``2 ** 14 + 256``
       (:rfc:`9147#section-4`), or a ``tls12_cid`` record past
       ``2 ** 14 + 2048`` (:rfc:`9146#section-4`), warns on a parse and is
       refused on a construction; a header after another record opens none
       past them
   * -
     - ``wireshark``
     - a unified header's is read and built silently, as
       ``dissect_dtls13_record`` reads its ciphertext of any length,
       ``dtls13_setup_keys`` declining to decrypt a short one; a ``tls12_cid``
       record's is as unset, as ``dissect_dtls_record`` flags it through
       ``ssl_check_record_length`` (:file:`dissectors/packet-dtls.c`,
       :issue:`3316`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DTLS dissector: ``UDP`` keeps a datagram's
       payload as octets (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DTLS layer: ``Packet.guess_payload_class``
       finds no binding for its port and reads the payload as ``Raw``
       (:file:`scapy/packet.py`)
   * - Octets after the record opening an SCTP user message, :meth:`DTLS.read
       <pcapkit.protocols.application.dtls.protocol.DTLS.read>`
     - unset
     - a further record or not, they break :rfc:`6083#section-4.1`'s one
       record per message, so warn once on a parse and a rebuild, and are read
       on as in a datagram
   * -
     - ``wireshark``
     - read silently, as ``dissect_dtls`` reads every record of a user message
       as it reads a datagram's (:file:`dissectors/packet-dtls.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DTLS dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DTLS layer: ``_SCTPChunkDataField.m2i``
       finds no binding for the PPID and reads the user data as ``Raw``
       (:file:`scapy/layers/sctp.py`)

Header Schema
-------------

.. module:: pcapkit.protocols.application.dtls.schema

.. autoclass:: pcapkit.protocols.application.dtls.schema.DTLS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dtls.schema.DTLSCiphertext
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dtls.schema.DTLSCIDCiphertext
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.dtls.data

.. autoclass:: pcapkit.protocols.application.dtls.data.DTLS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dtls.data.DTLSCiphertext
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dtls.data.DTLSCIDCiphertext
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dtls.data.DTLSHandshake
   :members:
   :show-inheritance:

See :doc:`ssl` for ``ClientHello``, ``ServerHello``, ``EncryptedExtensions``,
``Extension`` and its decoded bodies, ``Alert`` and ``ChangeCipherSpec``,
shared verbatim with :class:`~pcapkit.protocols.application.tls.protocol.TLS`.

Constants
---------

.. module:: pcapkit.protocols.application.dtls.const

.. versionadded:: 1.7.0

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Datagram_Transport_Layer_Security
