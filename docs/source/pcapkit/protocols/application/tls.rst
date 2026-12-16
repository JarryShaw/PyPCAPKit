TLS/SSL - Transport Layer Security
========================================

.. module:: pcapkit.protocols.application.tls
.. module:: pcapkit.protocols.application.tls.protocol

:mod:`pcapkit.protocols.application.tls.protocol` contains
:class:`~pcapkit.protocols.application.tls.protocol.TLS` only, which implements an
extractor for the TLS/SSLv3+ record-layer family [*]_ -- SSLv3 (:rfc:`6101`),
TLS 1.0 (:rfc:`2246`), TLS 1.1 (:rfc:`4346`), TLS 1.2 (:rfc:`5246`) and TLS
1.3 (:rfc:`9846`, which obsoletes :rfc:`5077`, :rfc:`5246`, :rfc:`6961`,
:rfc:`7627`, :rfc:`8422` and :rfc:`8446`) -- at the record layer, plus
handshake message framing and the bodies `Decoded Fields`_ lists.

Version Identification
----------------------

The record layer is wire-identical across the family, so one
:class:`~pcapkit.protocols.application.tls.protocol.TLS` class parses all of it and
reports the version it identified through
:attr:`~pcapkit.protocols.application.tls.protocol.TLS.alias` and
:attr:`~pcapkit.protocols.application.tls.protocol.TLS.name`, set by
:meth:`~pcapkit.protocols.application.tls.protocol.TLS.read` -- the same shape
:class:`~pcapkit.protocols.link.arp.protocol.ARP` uses for RARP/DRARP/InARP.
:meth:`~pcapkit.protocols.application.tls.protocol.TLS.id` stays ``('TLS',)``
whatever the version.

.. list-table::
   :header-rows: 1

   * - Legacy record version
     - :attr:`~pcapkit.protocols.application.tls.protocol.TLS.alias`
     - :attr:`~pcapkit.protocols.application.tls.protocol.TLS.name`
   * - ``0x0300``
     - ``SSLv3``
     - ``Secure Sockets Layer version 3``
   * - ``0x0301``
     - ``TLS 1.0``
     - ``Transport Layer Security``
   * - ``0x0302``
     - ``TLS 1.1``
     - ``Transport Layer Security``
   * - ``0x0303``
     - ``TLS 1.2``
     - ``Transport Layer Security``
   * - ``0x0301`` or ``0x0303``, on a ``ClientHello`` or ``ServerHello``
       whose ``supported_versions`` extension lists ``0x0304``
     - ``TLS 1.3``
     - ``Transport Layer Security``
   * - any other ``0x03xx``
     - ``TLS``
     - ``Transport Layer Security``

TLS 1.3 never puts its own ``0x0304`` on the record layer
(:rfc:`9846#section-5.1`), so it is told apart only by the
``supported_versions`` peek. A version the table does not name keeps the
generic ``TLS`` alias rather than claiming a specific one.

Each record is branded by its own legacy version, not by the connection's
negotiated one. So in a TLS 1.3 connection, every record after the hellos
carries ``0x0303`` and reads ``TLS 1.2``; and a TLS 1.2 ``ClientHello`` sent
at record version ``0x0301`` reads ``TLS 1.0``.

:class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3` is for explicit
construction only, mirroring :class:`~pcapkit.protocols.link.inarp.protocol.InARP`: it
narrows :meth:`~pcapkit.protocols.application.sslv3.protocol.SSLv3.id` to ``('SSLv3',)``
and inherits :meth:`~pcapkit.protocols.application.tls.protocol.TLS.read` unchanged,
so the alias, ``SSLv3`` before a record is read, still follows the wire. Dispatch never
constructs one.

Decoded Fields
--------------

* The record header, always: it is never encrypted.
* A **cleartext** ``handshake``, ``alert``, ``change_cipher_spec`` or ``heartbeat``
  record
  (:meth:`SSL._tls_content_is_cleartext <pcapkit.protocols.application.ssl.protocol.SSL._tls_content_is_cleartext>`
  decides which are):

  * ``ClientHello``/``ServerHello`` down to their cipher suites, compression
    methods and extensions, and ``EncryptedExtensions`` down to its
    extensions; an extension's body decodes where
    :attr:`SSL.__extension__ <pcapkit.protocols.application.ssl.protocol.SSL.__extension__>`
    registers a decoder for its type, in the handshake messages its RFC defines
    it in.
  * Every other handshake message an RFC defines for the version it is read
    under, as
    :attr:`SSL.__handshake__ <pcapkit.protocols.application.ssl.protocol.SSL.__handshake__>`
    registers it, a ``ServerKeyExchange`` and a ``ClientKeyExchange`` by the
    key exchange of the cipher suite a ``ServerHello`` before them in their
    record selects, or else a
    :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext` holds,
    as no record carries a ``ClientKeyExchange`` with the ``ServerHello``;
    those with neither, and the types no parser is registered for, at type
    and length only.
  * ``Alert``, ``ChangeCipherSpec`` and ``HeartbeatMessage`` in full.

* Everything else -- the same types once encrypted, ``application_data``
  and every other content type -- as opaque :obj:`bytes`.

A record read as TLS that breaks a format or value rule warns and is read on,
and a construction refuses it, as :ref:`rfc-conformance` has it (:issue:`3234`):
a ``length`` past ``2 ** 14 + 2048`` (:rfc:`5246#section-6.2.3`), or past
``2 ** 14 + 256`` in a TLS 1.3 record (:rfc:`9846#section-5.2`), a
``handshake``, ``alert`` or ``change_cipher_spec`` record of no octets
(:rfc:`5246#section-6.2.1`), a ``change_cipher_spec`` other than 1, and a vector
of a handshake message or of its extensions past its bound. Where octets are
sniffed for a record, as by :meth:`~pcapkit.protocols.application.tls.protocol.TLS.record_header`
and for a further record below, a header past ``2 ** 14 + 2048`` opens none.
:ref:`SSL's Mimic Mode <mimic-mode-ssl>` has what each :envvar:`PCAPKIT_MIMIC`
value does instead.

Records in One Segment
----------------------

A whole record after the first in a TCP segment is dissected as a further
:class:`~pcapkit.protocols.application.tls.protocol.TLS` layer, the previous record's
payload (:issue:`2517`): a ``ServerHello`` followed by a ``ChangeCipherSpec``
reads ``TCP:TLS 1.3:TLS 1.2``. The exceptions:

* A whole record that fails to decode becomes
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw` together with everything after it,
  with no SSLv2 trial.
* Octets that open no record -- an unsupported content type, a legacy
  version outside ``0x03xx``, a length past the ``2 ** 14 + 2048`` of
  :rfc:`5246#section-6.2.3`, or a header cut short -- stay raw, with no error.
* A parse told to stop at TLS (``protocol='TLS'`` or ``layer='Application'``)
  keeps the rest of the segment raw.
* Each record is a layer, so :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
  bounds how many are dissected.

Known Limitation
----------------

**A record split across TCP segments is not reassembled here**, and decodes as
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as does the partial record a segment
ends inside. A record may be up to 16 KiB against a typical 1460-octet MSS, so
this is routine. ``Extractor(fin, reassembly=['tls'])`` reassembles every record of
the stream (:class:`~pcapkit.foundation.reassembly.tls.reassembly.TLS`), framing it with
:meth:`~pcapkit.protocols.application.tls.protocol.TLS.record_header`, and
:func:`~pcapkit.foundation.analysis.tls.tls_record` decodes it with
:meth:`~pcapkit.protocols.application.tls.protocol.TLS.analyze_record`, as a segment's
first record is decoded.

A record so decoded is read with no
:class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`, so a
``ServerKeyExchange`` or ``ClientKeyExchange`` in it reads the suite of a
``ServerHello`` before it in the record alone.

.. versionadded:: 1.6.0

.. versionchanged:: 1.10.0

   A record read as TLS that breaks a format or value rule warns and is read on,
   and a construction refuses it; one past ``2 ** 14 + 2048`` was refused, and
   the others were read silently (:issue:`3272`).

.. versionchanged:: 1.11.0

   The handshake messages after the hellos and ``EncryptedExtensions``, and a
   ``heartbeat`` record, decode; they were kept at type and length, and as
   octets (:issue:`2969`).

.. versionchanged:: 1.12.0

   A ``ServerKeyExchange`` and a ``ClientKeyExchange`` decode by the cipher
   suite a ``ServerHello`` before them in their record selects (:issue:`3653`),
   or else a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`
   holds (:issue:`3679`); they were kept at type and length.

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.tls.protocol.TLS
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
   .. automethod:: record_header
   .. automethod:: analyze_record
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

Header Schema
-------------

.. module:: pcapkit.protocols.application.tls.schema

.. autoclass:: pcapkit.protocols.application.tls.schema.TLS
   :members:
   :show-inheritance:

Data Model
----------

.. module:: pcapkit.protocols.application.tls.data

.. autoclass:: pcapkit.protocols.application.tls.data.TLS
   :members:
   :show-inheritance:

See :doc:`ssl` for ``ClientHello``, ``ServerHello``, ``EncryptedExtensions``,
``Handshake``, ``Extension`` and its decoded bodies, ``ServerShareTail``,
``Alert`` and ``ChangeCipherSpec``, shared verbatim with
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`.

Constants
---------

.. module:: pcapkit.protocols.application.tls.const

.. versionadded:: 1.7.0

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Transport_Layer_Security
