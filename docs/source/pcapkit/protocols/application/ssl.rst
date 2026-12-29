SSL - Secure Sockets Layer
===============================

.. module:: pcapkit.protocols.application.ssl
.. module:: pcapkit.protocols.application.ssl.protocol

:mod:`pcapkit.protocols.application.ssl.protocol` contains
:class:`~pcapkit.protocols.application.ssl.protocol.SSL`,
which is the umbrella base class for the Secure Sockets Layer protocol
family [*]_ -- the SSL versions, Transport Layer Security and Datagram TLS:

* :class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2` -- SSL 2.0, whose
  record layer shares no wire format with the others;
* :class:`~pcapkit.protocols.application.tls.protocol.TLS` -- SSLv3 and TLS 1.0
  through TLS 1.3, with :class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3` as
  its thin subclass for explicit construction;
* :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` -- DTLS 1.0, 1.2 and 1.3.

:meth:`SSL.id <pcapkit.protocols.application.ssl.protocol.SSL.id>` lists the direct
concrete subclasses, so a lookup keyed on ``SSL`` matches any of them.

The TLS record header (:rfc:`9846#section-5.1`) is a
:class:`~pcapkit.const.tls.content_type.ContentType`, a legacy record version
and a length. The DTLS ``DTLSPlaintext`` header (:rfc:`9147#section-4`) has
the same fields plus an epoch and a 48-bit sequence number *between* the
version and the length, and DTLS adds a fragment header to each handshake
message. Each record header is declared in its subclass's own schema, and
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` reads the epoch and sequence
number. This base class carries the logic TLS and DTLS share -- content-type
dispatch, handshake-message decoding (including the DTLS fragment header), the
extension registry and the header schema of each extension's ``extension_data``
(:mod:`pcapkit.protocols.application.ssl.schema`), and the record-level validation that keeps dispatch from
accepting bytes that cannot be a genuine record.
It also contains
:class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`, which holds the
cipher suite a connection negotiated.

.. versionadded:: 1.6.0

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.application.ssl.protocol.TLS13_VERSION`` and
   ``pcapkit.protocols.application.ssl.protocol.DTLS13_VERSION``, now
   :data:`pcapkit.protocols.application.ssl.const.TLS13_VERSION` and
   :data:`pcapkit.protocols.application.ssl.const.DTLS13_VERSION` (:issue:`2896`).

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.ssl.protocol.SSL
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __extension__
      :no-value:
   .. autoattribute:: __handshake__
      :no-value:

   .. autoattribute:: _dtls
   .. autoattribute:: _version13
   .. autoattribute:: _peeking
   .. autoattribute:: _cipher_suite

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: register_extension
   .. automethod:: register_handshake

   .. rubric:: Utilities

   .. automethod:: _read_ext_unknown
   .. automethod:: _read_ext_server_name
   .. automethod:: _read_ext_max_fragment_length
   .. automethod:: _read_ext_client_certificate_url
   .. automethod:: _read_ext_trusted_ca_keys
   .. automethod:: _read_ext_truncated_hmac
   .. automethod:: _read_ext_status_request
   .. automethod:: _read_ext_user_mapping
   .. automethod:: _read_ext_client_authz
   .. automethod:: _read_ext_server_authz
   .. automethod:: _read_ext_cert_type
   .. automethod:: _read_ext_supported_groups
   .. automethod:: _read_ext_ec_point_formats
   .. automethod:: _read_ext_srp
   .. automethod:: _read_ext_signature_algorithms
   .. automethod:: _read_ext_use_srtp
   .. automethod:: _read_ext_heartbeat
   .. automethod:: _read_ext_alpn
   .. automethod:: _read_ext_status_request_v2
   .. automethod:: _read_ext_signed_certificate_timestamp
   .. automethod:: _read_ext_client_certificate_type
   .. automethod:: _read_ext_server_certificate_type
   .. automethod:: _read_ext_padding
   .. automethod:: _read_ext_encrypt_then_mac
   .. automethod:: _read_ext_extended_main_secret
   .. automethod:: _read_ext_token_binding
   .. automethod:: _read_ext_cached_info
   .. automethod:: _read_ext_tls_lts
   .. automethod:: _read_ext_compress_certificate
   .. automethod:: _read_ext_record_size_limit
   .. automethod:: _read_ext_pwd_protect
   .. automethod:: _read_ext_pwd_clear
   .. automethod:: _read_ext_password_salt
   .. automethod:: _read_ext_ticket_pinning
   .. automethod:: _read_ext_tls_cert_with_extern_psk
   .. automethod:: _read_ext_delegated_credential
   .. automethod:: _read_ext_session_ticket
   .. automethod:: _read_ext_tlmsp
   .. automethod:: _read_ext_tlmsp_proxying
   .. automethod:: _read_ext_tlmsp_delegate
   .. automethod:: _read_ext_supported_ekt_ciphers
   .. automethod:: _read_ext_pre_shared_key
   .. automethod:: _read_ext_early_data
   .. automethod:: _read_ext_supported_versions
   .. automethod:: _read_ext_cookie
   .. automethod:: _read_ext_psk_key_exchange_modes
   .. automethod:: _read_ext_certificate_authorities
   .. automethod:: _read_ext_oid_filters
   .. automethod:: _read_ext_post_handshake_auth
   .. automethod:: _read_ext_signature_algorithms_cert
   .. automethod:: _read_ext_key_share
   .. automethod:: _read_ext_transparency_info
   .. automethod:: _read_ext_connection_id
   .. automethod:: _read_ext_external_id_hash
   .. automethod:: _read_ext_external_session_id
   .. automethod:: _read_ext_ticket_request
   .. automethod:: _read_ext_dnssec_chain
   .. automethod:: _read_ext_sequence_number_encryption_algorithms
   .. automethod:: _read_ext_rrc
   .. automethod:: _read_ext_tls_flags
   .. automethod:: _read_ext_dane_clientid
   .. automethod:: _read_ext_trust_anchors
   .. automethod:: _read_ext_ech_outer_extensions
   .. automethod:: _read_ext_ech
   .. automethod:: _read_ext_renegotiation_info
   .. automethod:: _read_hnd_unknown
   .. automethod:: _read_hnd_hello_request
   .. automethod:: _read_hnd_client_hello
   .. automethod:: _read_hnd_server_hello
   .. automethod:: _read_hnd_hello_verify_request
   .. automethod:: _read_hnd_new_session_ticket
   .. automethod:: _read_hnd_end_of_early_data
   .. automethod:: _read_hnd_encrypted_extensions
   .. automethod:: _read_hnd_request_connection_id
   .. automethod:: _read_hnd_new_connection_id
   .. automethod:: _read_hnd_certificate
   .. automethod:: _read_hnd_server_key_exchange
   .. automethod:: _read_hnd_certificate_request
   .. automethod:: _read_hnd_server_hello_done
   .. automethod:: _read_hnd_certificate_verify
   .. automethod:: _read_hnd_client_key_exchange
   .. automethod:: _read_hnd_client_certificate_request
   .. automethod:: _read_hnd_finished
   .. automethod:: _read_hnd_certificate_url
   .. automethod:: _read_hnd_certificate_status
   .. automethod:: _read_hnd_supplemental_data
   .. automethod:: _read_hnd_key_update
   .. automethod:: _read_hnd_compressed_certificate
   .. automethod:: _read_hnd_ekt_key
   .. automethod:: _make_ext_unknown
   .. automethod:: _make_ext_server_name
   .. automethod:: _make_ext_max_fragment_length
   .. automethod:: _make_ext_client_certificate_url
   .. automethod:: _make_ext_trusted_ca_keys
   .. automethod:: _make_ext_truncated_hmac
   .. automethod:: _make_ext_status_request
   .. automethod:: _make_ext_user_mapping
   .. automethod:: _make_ext_client_authz
   .. automethod:: _make_ext_server_authz
   .. automethod:: _make_ext_cert_type
   .. automethod:: _make_ext_supported_groups
   .. automethod:: _make_ext_ec_point_formats
   .. automethod:: _make_ext_srp
   .. automethod:: _make_ext_signature_algorithms
   .. automethod:: _make_ext_use_srtp
   .. automethod:: _make_ext_heartbeat
   .. automethod:: _make_ext_alpn
   .. automethod:: _make_ext_status_request_v2
   .. automethod:: _make_ext_signed_certificate_timestamp
   .. automethod:: _make_ext_client_certificate_type
   .. automethod:: _make_ext_server_certificate_type
   .. automethod:: _make_ext_padding
   .. automethod:: _make_ext_encrypt_then_mac
   .. automethod:: _make_ext_extended_main_secret
   .. automethod:: _make_ext_token_binding
   .. automethod:: _make_ext_cached_info
   .. automethod:: _make_ext_tls_lts
   .. automethod:: _make_ext_compress_certificate
   .. automethod:: _make_ext_record_size_limit
   .. automethod:: _make_ext_pwd_protect
   .. automethod:: _make_ext_pwd_clear
   .. automethod:: _make_ext_password_salt
   .. automethod:: _make_ext_ticket_pinning
   .. automethod:: _make_ext_tls_cert_with_extern_psk
   .. automethod:: _make_ext_delegated_credential
   .. automethod:: _make_ext_session_ticket
   .. automethod:: _make_ext_tlmsp
   .. automethod:: _make_ext_tlmsp_proxying
   .. automethod:: _make_ext_tlmsp_delegate
   .. automethod:: _make_ext_supported_ekt_ciphers
   .. automethod:: _make_ext_pre_shared_key
   .. automethod:: _make_ext_early_data
   .. automethod:: _make_ext_supported_versions
   .. automethod:: _make_ext_cookie
   .. automethod:: _make_ext_psk_key_exchange_modes
   .. automethod:: _make_ext_certificate_authorities
   .. automethod:: _make_ext_oid_filters
   .. automethod:: _make_ext_post_handshake_auth
   .. automethod:: _make_ext_signature_algorithms_cert
   .. automethod:: _make_ext_key_share
   .. automethod:: _make_ext_transparency_info
   .. automethod:: _make_ext_connection_id
   .. automethod:: _make_ext_external_id_hash
   .. automethod:: _make_ext_external_session_id
   .. automethod:: _make_ext_ticket_request
   .. automethod:: _make_ext_dnssec_chain
   .. automethod:: _make_ext_sequence_number_encryption_algorithms
   .. automethod:: _make_ext_rrc
   .. automethod:: _make_ext_tls_flags
   .. automethod:: _make_ext_dane_clientid
   .. automethod:: _make_ext_trust_anchors
   .. automethod:: _make_ext_ech_outer_extensions
   .. automethod:: _make_ext_ech
   .. automethod:: _make_ext_renegotiation_info
   .. automethod:: _make_hnd_unknown
   .. automethod:: _make_hnd_hello_request
   .. automethod:: _make_hnd_client_hello
   .. automethod:: _make_hnd_server_hello
   .. automethod:: _make_hnd_hello_verify_request
   .. automethod:: _make_hnd_new_session_ticket
   .. automethod:: _make_hnd_end_of_early_data
   .. automethod:: _make_hnd_encrypted_extensions
   .. automethod:: _make_hnd_request_connection_id
   .. automethod:: _make_hnd_new_connection_id
   .. automethod:: _make_hnd_certificate
   .. automethod:: _make_hnd_server_key_exchange
   .. automethod:: _make_hnd_certificate_request
   .. automethod:: _make_hnd_server_hello_done
   .. automethod:: _make_hnd_certificate_verify
   .. automethod:: _make_hnd_client_key_exchange
   .. automethod:: _make_hnd_client_certificate_request
   .. automethod:: _make_hnd_finished
   .. automethod:: _make_hnd_certificate_url
   .. automethod:: _make_hnd_certificate_status
   .. automethod:: _make_hnd_supplemental_data
   .. automethod:: _make_hnd_key_update
   .. automethod:: _make_hnd_compressed_certificate
   .. automethod:: _make_hnd_ekt_key
   .. automethod:: _check_hnd_body
   .. automethod:: _read_tls_vectors
   .. automethod:: _make_tls_vectors
   .. automethod:: _read_tls_signed
   .. automethod:: _make_tls_signed
   .. automethod:: _key_exchange
   .. automethod:: _read_tls_dh_params
   .. automethod:: _read_tls_ecdh_params
   .. automethod:: _scapy_reads_raw
   .. automethod:: _dtls13_reads
   .. automethod:: _extension_negotiated
   .. automethod:: _validate_tls_record
   .. automethod:: _tls_negotiates
   .. automethod:: _tls_content_is_cleartext
   .. automethod:: _read_tls_content
   .. automethod:: _read_tls_handshake_messages
   .. automethod:: _make_tls_handshake_messages
   .. automethod:: _read_tls_handshake_body
   .. automethod:: _read_tls_heartbeat
   .. automethod:: _read_tls_ack
   .. automethod:: _read_tls_extensions
   .. automethod:: _read_ext_schema
   .. automethod:: _make_tls_content
   .. automethod:: _make_tls_heartbeat
   .. automethod:: _make_tls_ack
   .. automethod:: _make_tls_extensions
   .. automethod:: _make_ext_values
   .. automethod:: _make_ext_value
   .. automethod:: _check_tls_record
   .. automethod:: _check_session_id
   .. automethod:: _check_extension
   .. automethod:: _check_placement
   .. automethod:: _conform
   .. automethod:: _mimic

.. autoclass:: pcapkit.protocols.application.ssl.protocol.TLSContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: cipher_suite

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: negotiate

.. _mimic-mode-ssl:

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
   * - TLS and DTLS extensions, by handshake message,
       :mod:`pcapkit.protocols.application.ssl.schema`
     - unset
     - an extension decodes, and builds from keyword arguments, only in the
       messages its specification, or the IANA registry's TLS 1.3 column,
       defines it in (:rfc:`9846#section-4.3`, :issue:`2853`), the TLMSP types
       in a TLS record alone (ETSI TS 103 523-2 V1.2.1 clause 1) and
       ``sequence_number_encryption_algorithms`` in a DTLS one alone
       (draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 5,
       :issue:`2966`)
   * -
     - ``wireshark``
     - an extension decodes and builds in the messages
       ``ssl_dissect_hnd_extension`` reads extensions in, as its ``case``
       there reads it (:file:`dissectors/packet-tls-utils.c`,
       :class:`~pcapkit.protocols.application.ssl.protocol.SSL`). Where the
       ``case`` reads nothing, a zero-length body decodes as empty, except for
       ``connection_id``, and any other body stays raw, since
       ``ssl_end_vector`` flags leftover octets. A DTLS ``Certificate``'s
       ``status_request`` reads nothing, as its ``case`` tests ``is_tls13``,
       which holds for a TLS 1.3 session alone, and ``use_srtp`` decodes in a
       DTLS ``ClientHello`` or ``ServerHello`` alone, as its ``case`` tests
       ``is_dtls``. A type the function has no ``case`` for, as ``cached_info``,
       ``ticket_request`` or ``dnssec_chain`` (:file:`dissectors/packet-tls-utils.c`),
       stays raw in every message, as its ``default`` reads the octets silently
       (:issue:`2966`).
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - in a TLS record, an extension decodes and builds in each message whose
       Scapy class reads an extension list, as the class
       ``_ExtensionsField.m2i`` picks reads it: by type alone, ``server_name``,
       ``status_request`` and ``trusted_ca_keys`` empty for no octets, as their
       ``MayEnd`` length reads them, ``status_request`` a request even in a
       ``Certificate``, ``client_authz`` and ``server_authz`` empty, as their
       classes read no field, ``cert_type`` as ``_TLS_Ext_CertTypeDispatcher``
       picks its class by the body's length, ``TLS_Ext_ServerCertType``'s one
       ``ctype`` for one octet and ``TLS_Ext_ClientCertType``'s list behind a
       two-octet ``ctypeslen`` otherwise (:issue:`2966`), and
       raw where ``_tls_ext_cls`` has no class, as for
       ``signed_certificate_timestamp``, ``compress_certificate``,
       ``encrypted_client_hello`` and ``dnssec_chain``
       (:file:`scapy/layers/tls/extensions.py`).
       ``key_share``, ``pre_shared_key``, ``supported_versions`` and
       ``early_data`` follow its ``msgtype`` tables
       (:file:`scapy/layers/tls/extensions.py`,
       :file:`scapy/layers/tls/keyexchange_tls13.py`), reading a
       ``HelloRetryRequest`` as the ``TLS13HelloRetryRequest`` Scapy dissects
       after a ``ClientHello`` offering TLS 1.3, whose ``msgtype`` is a
       ``ServerHello``'s (:file:`scapy/layers/tls/handshake.py`), and stay raw
       elsewhere. With no such ``ClientHello`` before it in its session,
       ``_TLSMsgListField.m2i`` reads a ``HelloRetryRequest`` as a
       ``TLSServerHello``, whose 28-octet ``random_bytes`` is no
       ``HelloRetryRequest``'s, so ``_ExtensionsField.m2i`` reads its
       ``key_share`` as a ``TLS_Ext_KeyShare_SH``, which fails on a lone
       ``selected_group`` (:file:`scapy/layers/tls/record.py`,
       :file:`scapy/layers/tls/extensions.py`). :mod:`pcapkit` does not follow
       that, as it reads each record on its own, keeping no session state, and
       tells a ``HelloRetryRequest`` by its ``random`` alone (:issue:`3442`).
       Where that lookup reads a ``random_bytes`` or ``msgtype`` the
       message or certificate entry lacks, as for ``key_share`` in an
       ``EncryptedExtensions``, Scapy keeps that as ``Raw``; each such is a
       placement TLS 1.3 does not list, whose row is below (:issue:`3528`).
       Where another type's structure is not empty, an empty body stays raw,
       though its Scapy class reads one with no field, as that reading holds no
       value of the structure. But a ``key_share`` or ``pre_shared_key`` of a
       ``ClientHello``, ``ServerHello`` or ``HelloRetryRequest`` is refused
       wherever its Scapy class fails on it, as ``_TLSMsgListField.m2i`` then
       keeps the hello and the messages after it in its record as one ``Raw``
       (:file:`scapy/layers/tls/record.py`, :issue:`3408`, :issue:`3442`): where
       it ends before a length or field ``Field.getfield`` reads
       (:file:`scapy/fields.py`) -- a ``ClientHello``'s ``client_shares`` or
       ``identities`` length, the ``binders`` length after the octets that
       ``identities`` length bounds, a ``ServerHello``'s 4-octet
       ``KeyShareEntry`` header, or a ``selected_group`` or
       ``selected_identity``; where a ``ServerHello``'s is empty, as
       ``TLS_Ext_KeyShare_SH`` reads no ``server_share`` through its
       ``PacketLenField`` and its ``post_dissection`` fails on the share it
       lacks; where a ``ClientHello``'s ``client_shares`` holds an entry of
       under 4 octets, whose rest ``PacketListField.getfield`` keeps as a
       ``Raw`` item that ``TLS_Ext_KeyShare_CH.post_dissection`` fails on; and,
       where |cryptography|_ is installed, where a ``key_exchange`` of a curve
       is no key ``_tls_named_groups_import`` imports, as
       ``KeyShareEntry.post_dissection`` imports each
       (:file:`scapy/layers/tls/keyexchange_tls13.py`,
       :file:`scapy/layers/tls/crypto/groups.py`). Without |cryptography|_
       :mod:`pcapkit` skips that check, a conservative choice, as Scapy then
       dissects no TLS record at all, failing on the ``HMAC`` it lacks
       (:file:`scapy/layers/tls/crypto/h_mac.py`). Scapy stops checking a
       ``ClientHello``'s shares at a group its session already holds, logging
       it, which :mod:`pcapkit` does not follow, as that is session state; the
       octets after a ``ServerHello``'s ``KeyShareEntry`` have a row of their
       own, below. Scapy still reads a message before a refused hello and a
       record after it, which :mod:`pcapkit` does not follow, as a record that
       fails to decode is ``Raw`` with all after it
       (:mod:`pcapkit.protocols.application.tls.protocol`). A DTLS record's as
       unset, as Scapy dissects no DTLS.
   * - TLS, :meth:`SSL._read_ext_connection_id
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_connection_id>`
     - unset
     - ``connection_id`` decodes in a DTLS ``ClientHello`` or ``ServerHello``
       alone (:rfc:`9146#section-10.2`)
   * -
     - ``wireshark``
     - it decodes in a TLS one too, as
       ``ssl_dissect_hnd_hello_ext_connection_id`` does
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - as unset: ``_ExtensionsField.m2i`` reads it as ``TLS_Ext_Unknown``,
       since ``_tls_ext_cls`` has no class for its type
       (:file:`scapy/layers/tls/extensions.py`)
   * - TLS and DTLS, ``status_request`` of ``ocsp_multi``,
       :meth:`SSL._read_ext_status_request
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request>`
     - unset
     - its body stays raw, and a construction refuses it: ``status_request``
       defines ``ocsp`` alone (:rfc:`6066#section-8`), and value 2 is reserved
       (:rfc:`9846#section-11`)
   * -
     - ``wireshark``
     - it decodes and builds as an ``OCSPStatusRequest`` in a ``ClientHello``,
       as ``ssl_dissect_hnd_hello_ext_status_request`` reads it, and as an
       ``OCSPResponseList`` (:rfc:`6961#section-2.2`) in a TLS ``Certificate``,
       as ``tls_dissect_hnd_certificate_status`` reads it
       (:file:`dissectors/packet-tls-utils.c`). An empty ``ocsp_response_list``
       warns on a parse and is refused on a construction, as ``ssl_add_vector``
       reads on but flags it (:issue:`3316`); an empty ``OCSPResponse`` in it
       is as unset too, so read and built silently, as
       :rfc:`6961#section-2.2` allows it, though ``tls_dissect_ocsp_response``
       flags it
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - as unset: ``TLS_Ext_CSR`` reads its body as ``Raw``, since
       ``_StatusReqField.m2i`` has a class for ``ocsp`` alone
       (:file:`scapy/layers/tls/extensions.py`)
   * - TLS and DTLS, ``status_request_v2``,
       :meth:`SSL._read_ext_status_request_v2
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request_v2>`
     - unset
     - its body stays raw, and a construction refuses it, as
       :rfc:`9846#section-4.5.1.1` deprecates it
   * -
     - ``wireshark``
     - it decodes and builds as a ``CertificateStatusRequestListV2`` in a
       ``ClientHello``, as ``ssl_dissect_hnd_hello_ext_status_request_v2`` reads
       it, each item as ``ssl_dissect_hnd_hello_ext_status_request`` reads it with
       ``has_length``: an ``OCSPStatusRequest`` for ``ocsp`` and ``ocsp_multi``
       whatever ``request_length`` says, and nothing for another type
       (:file:`dissectors/packet-tls-utils.c`). An empty list warns on a parse
       and is refused on a construction, as ``ssl_add_vector`` reads on but flags
       it with warning-level expert info, ``malformed_vector_length``
       (:issue:`3316`). A body whose items overrun the list, or with octets
       after it, stays raw, as ``ssl_add_vector`` and ``ssl_end_vector`` flag
       them
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - as unset: ``_ExtensionsField.m2i`` reads it as ``TLS_Ext_Unknown``,
       since ``_tls_ext_cls`` has no class for its type
       (:file:`scapy/layers/tls/extensions.py`)
   * - TLS and DTLS, a ``responder_id_list`` of ``status_request`` or
       ``status_request_v2`` and the ``request_extensions`` after it,
       :meth:`SSL._read_ext_status_request
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request>`
       and :meth:`SSL._read_ext_status_request_v2
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request_v2>`
     - unset
     - a ``status_request`` whose list is not ``ResponderID`` items
       (:rfc:`6066#section-8`) keeps its body raw, and a construction refuses
       the list given as its octets or a request whose
       ``request_extensions_length`` disagrees with its octets, as ``scapy``
       reads one; ``status_request_v2`` stays raw whole, as
       :rfc:`9846#section-4.5.1.1` deprecates it
   * -
     - ``wireshark``
     - the list is read by its length, and kept as its octets where they are
       not ``ResponderID`` items, the ``request_extensions`` after it decoding,
       in a ``status_request`` and in each ``status_request_v2`` item, as
       ``ssl_dissect_hnd_hello_ext_status_request`` reads its length and skips
       that many octets (:file:`dissectors/packet-tls-utils.c`). It is read and
       built silently, as the ``hs_ext_cert_status_undecoded`` note that
       function adds marks every non-empty list, and so flags none
       (:issue:`3336`). A request whose ``request_extensions_length`` disagrees
       with its octets is as unset, as Wireshark flags extensions past the body
       and octets after them
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - in a TLS record, an ``ocsp`` request decodes and builds as
       ``TLS_Ext_CSR`` reads it, in each message Scapy reads extensions in,
       silently, as Scapy logs nothing of it (:issue:`3351`). Its
       ``PacketListField`` of ``ResponderID`` reads the list by its length,
       keeping an item the list ends inside as far as it goes and octets too
       few for an item's length as ``Raw``, so the list is kept as its octets
       where they are not ``ResponderID`` items. Its ``PacketField`` reads
       ``reqext`` to the end of the request whatever ``reqextlen`` says, so
       ``request_extensions`` holds the octets left, and a request whose length
       disagrees with them keeps its octets for the rebuild
       (:file:`scapy/layers/tls/extensions.py`). A request too short for its
       list and ``reqextlen`` stays raw, as ``_StatusReqField`` then reads it as
       ``Raw``, and so does a body of the status type alone, though Scapy reads
       it with no request, as that reading holds none. ``_tls_ext_cls`` has no
       class for ``status_request_v2``, and a DTLS record's is as unset, as
       Scapy dissects no DTLS
   * - TLS and DTLS, a ``trusted_ca_keys`` authority of an ``IdentifierType``
       :rfc:`6066#section-6` does not define,
       :meth:`SSL._read_ext_trusted_ca_keys
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_trusted_ca_keys>`
     - unset
     - the extension keeps its octets, as such an authority has no identifier
       whose length the decoder can find, and a construction from data
       refuses one but in a rebuild of parsed data (:issue:`2966`)
   * -
     - ``wireshark``
     - it decodes with no identifier, the octets after its type read as the
       next authority, and builds so, as
       ``ssl_dissect_hnd_hello_ext_trusted_ca_keys`` reads none for it
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - as unset, as ``_TAListField.m2i`` reads such an authority and the octets
       after it as one ``Raw`` (:file:`scapy/layers/tls/extensions.py`); a
       DTLS record's as unset, as Scapy dissects no DTLS
   * - TLS and DTLS records, :meth:`SSL._check_tls_record
       <pcapkit.protocols.application.ssl.protocol.SSL._check_tls_record>` and
       :meth:`SSL._read_tls_content
       <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_content>`
     - unset
     - a length past ``2 ** 14 + 2048`` (:rfc:`5246#section-6.2.3`), or past
       ``2 ** 14 + 256`` in a record read as TLS 1.3 or DTLS 1.3
       (:rfc:`9846#section-5.2`), a ``handshake``, ``alert`` or
       ``change_cipher_spec`` record of no octets (:rfc:`5246#section-6.2.1`),
       and a ``change_cipher_spec`` other than 1 (:rfc:`5246#section-7.1`) warn
       on a parse and are refused on a construction. A header sniffed for a
       record, by :meth:`TLS.record_header
       <pcapkit.protocols.application.tls.protocol.TLS.record_header>` or after
       another record, opens none past ``2 ** 14 + 2048``.
   * -
     - ``wireshark``
     - a length past ``2 ** 14 + 2048``, and an empty ``handshake``, ``alert``
       or ``change_cipher_spec`` record that octets follow, are as unset, as
       ``dissect_ssl3_record`` and ``dissect_dtls_record``
       (:file:`dissectors/packet-tls.c`, :file:`dissectors/packet-dtls.c`) call
       ``ssl_check_record_length``, which flags each with
       ``record_length_invalid`` (:issue:`3316`); such an empty record ending
       the octets read is refused, as both read the octet after its header. A
       record read as TLS 1.3 or DTLS 1.3 past ``2 ** 14 + 256``, but not
       ``2 ** 14 + 2048``, is read and built silently, as
       ``ssl_check_record_length`` bounds a TLS record by ``2 ** 14 + 256`` only
       once an earlier hello has made the session TLS 1.3, and a DTLS one never.
       It bounds such a session's later records so too, which :mod:`pcapkit`
       does not follow, as it reads each record on its own.
       ``ssl_dissect_change_cipher_spec`` reads any value silently
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - a TLS record's is read and built, as ``TLSRecord.unpack`` checks none
       (:file:`dpkt/ssl.py`); a DTLS record's as unset, as DPKT dissects no DTLS
   * -
     - ``scapy``
     - a TLS record's is read and built, as ``TLS`` reads any length and
       ``TLSChangeCipherSpec`` any value (:file:`scapy/layers/tls/record.py`);
       a DTLS record's as unset, as Scapy dissects no DTLS
   * - TLS and DTLS hellos, :meth:`SSL._read_hnd_client_hello
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_client_hello>`
       and :meth:`SSL._read_hnd_server_hello
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_server_hello>`
     - unset
     - a ``legacy_session_id`` over 32 octets, an empty or odd
       ``cipher_suites``, empty ``legacy_compression_methods``
       (:rfc:`9846#section-4.2.2`), a ``cookie`` over 32 octets in a
       ``ClientHello`` whose ``client_version``, not its record's version, is
       DTLS 1.0's (:rfc:`4347#section-4.2.1`), a ``cookie`` that is not empty
       in a ``ClientHello`` whose ``supported_versions`` offers DTLS 1.3 alone,
       passing over GREASE values (:rfc:`9147#section-5.3`,
       :rfc:`8701#section-2`), and the ``extensions`` of a ``ClientHello``
       offering TLS 1.3 or DTLS 1.3 under 7 or 8 octets
       (:rfc:`9147#section-5.3`) warn on a parse and are refused on a
       construction; an odd ``cipher_suites`` is kept as its octets. A DTLS 1.2
       ``cookie``, and a DTLS 1.3 one where DTLS 1.2 is offered too, are read
       and built silently up to 255 octets (:rfc:`6347#section-4.2.1`,
       :rfc:`9147#section-5.3`, :issue:`3365`)
   * -
     - ``wireshark``
     - an empty or odd ``cipher_suites``, empty
       ``legacy_compression_methods``, a DTLS 1.0 ``cookie`` over 32 octets and
       a DTLS 1.3-only hello's ``cookie`` over 32 octets are as unset, as
       ``ssl_dissect_hnd_cli_hello`` reads each vector through
       ``ssl_add_vector``, which flags one outside its bound, and the whole
       suites of an odd one, ``ssl_end_vector`` flagging the octet left
       (:issue:`3316`). It bounds the ``cookie`` by 32 octets whatever the
       version and checks nothing more, so a DTLS 1.2 one over 32, and a DTLS
       1.3 one where DTLS 1.2 is offered too, which their RFCs allow, warn on a
       parse and a construction but are built (:issue:`3354`), and a DTLS
       1.3-only hello's of up to 32 octets is read and built silently
       (:issue:`3365`). The others
       are read and built silently, as ``ssl_dissect_hnd_hello_common`` reads a
       session ID of any length and ``ssl_dissect_hnd_extension`` bounds no list
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - a TLS hello's is read and built, as ``TLSClientHello.unpack`` and
       ``TLSServerHello.unpack`` check none, but an odd ``cipher_suites`` is
       refused, as its ``struct.unpack`` raises (:file:`dpkt/ssl.py`); a DTLS
       hello's, its ``cookie`` included, as unset, as DPKT dissects no DTLS:
       ``UDP`` keeps a datagram's payload as octets (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - a TLS hello's is read and built, as ``TLSClientHello`` and
       ``TLSServerHello`` check none (:file:`scapy/layers/tls/handshake.py`),
       but an odd ``cipher_suites`` is refused, as ``_TLSMsgListField.m2i``
       keeps a hello that fails to dissect as ``Raw``
       (:file:`scapy/layers/tls/record.py`); a DTLS hello's, its ``cookie``
       included, as unset, as Scapy dissects no DTLS:
       ``Packet.guess_payload_class`` finds no binding for its port and reads
       the payload as ``Raw`` (:file:`scapy/packet.py`)
   * - TLS and DTLS extensions, their content, :meth:`SSL._check_extension
       <pcapkit.protocols.application.ssl.protocol.SSL._check_extension>`
     - unset
     - a vector under its specification's bound, as an empty ``supported_groups`` list,
       ``HostName``, ``ProtocolName`` or ``key_exchange``, a
       ``server_name_list`` naming two host names (:rfc:`6066#section-3`),
       padding other than zeros (:rfc:`7685#section-3`), a
       ``record_size_limit`` below 64 (:rfc:`8449#section-4`), a
       ``MaxFragmentLength`` or ``HeartbeatMode`` the RFC does not define
       (:rfc:`6066#section-4`, :rfc:`6520#section-2`), a server's ``use_srtp``
       or ``token_binding`` selecting more than one value
       (:rfc:`5764#section-4.1.1`, :rfc:`8472#section-3`), a ``ticket_pinning``
       of more than one ticket or proof (:rfc:`8672#section-3`), a
       ``binding_hash`` of other than 0 or 32 octets
       (:rfc:`8844#section-3.2`), a certificate's or request's ``cached_info``
       ``hash_value`` of other than 32 octets (:rfc:`7924#section-5`), a
       delegated credential's ``rsa_pss_rsae`` ``dc_cert_verify_algorithm``
       (:rfc:`9345#section-4`), an ``oid_filters`` OID listed twice
       (:rfc:`9846#section-4.3.5`), an ``ech_outer_extensions`` naming a type
       twice or naming ``encrypted_client_hello`` (:rfc:`9849#section-5.1`), a
       ``TLMSP`` address, context, ``entity_id`` or enum value ETSI TS 103 523-2
       V1.2.1 clause 4.3.5 does not allow, a ``DelegateToken`` of other than 32
       octets (ETSI TS 103 523-2 V1.2.1 clause C.2.3.2), a ``tls_flags``
       ending in a zero octet (draft-ietf-tls-tlsflags-18 section 2), a
       ``ClientName`` not empty in a ``CertificateRequest``, empty in a
       ``Certificate``, or not of letter, digit, hyphen and underscore labels
       (draft-ietf-dance-client-auth-18 section 7), a ``TrustAnchorID`` over
       32 octets (draft-ietf-tls-trust-anchor-ids-08 section 4), a
       ``ClientHello``'s ``supported_versions``, a ``supported_groups`` or a
       ``signature_algorithms`` of an odd number of octets
       (:rfc:`9846#section-4.3.1`, :rfc:`9846#section-4.3.7`,
       :rfc:`9846#section-4.3.3`), a body of under two octets where its
       structure opens with a two-octet length or field, as a ``ClientHello``'s
       ``server_name`` (:rfc:`6066#section-3`) or a ``ServerHello``'s
       ``key_share`` (:rfc:`9846#section-4.3.8`, :issue:`3447`), or shorter
       than the field it opens with, as an empty ``status_request`` in a
       ``ClientHello`` or ``Certificate`` or ``encrypted_client_hello`` in a
       ``ClientHello`` (:rfc:`6066#section-8`, :rfc:`9846#section-4.5.1.1`,
       :rfc:`9849#section-5`) and a ``NewSessionTicket``'s ``early_data`` of
       under 4 octets (:rfc:`9846#section-4.3.10`, :issue:`3509`), a
       ``HelloRetryRequest``'s ``encrypted_client_hello`` of other than the 8
       octets of its ``confirmation`` (:rfc:`9849#section-5`), which a client
       aborts the handshake on (:rfc:`9849#section-6.1.4`, :issue:`3518`), a body
       holding octets after a structure of fixed-width fields alone, as a
       ``ServerHello``'s ``supported_versions`` or ``pre_shared_key``
       (:rfc:`9846#section-4.3.1`, :rfc:`9846#section-4.3.11`), a
       ``HelloRetryRequest``'s ``supported_versions`` or ``key_share``
       (:rfc:`9846#section-4.3.8`), a ``NewSessionTicket``'s ``early_data``
       (:rfc:`9846#section-4.3.10`) and a ``record_size_limit``
       (:rfc:`8449#section-4`), on which a receiver aborts the handshake with
       ``decode_error`` (:rfc:`9846#section-4.3`, :rfc:`9846#section-6.2`,
       :issue:`3526`), a body
       whose vectors' lengths, in turn, it cuts or runs past, or which holds
       octets after a vector ending its structure, as an empty
       ``ec_point_formats`` or a ``supported_groups`` list longer than its body
       (:rfc:`9846#section-3.4`, :issue:`3490`) and a ``pre_shared_key``'s
       ``binders`` after its ``identities`` (:rfc:`9846#section-4.3.11`,
       :issue:`3509`), an
       ``encrypted_client_hello`` config's ``cipher_suites`` under 4 octets or
       of no whole number of 4-octet suites (:rfc:`9849#section-4`), each of
       these from the body of under two octets onward kept as the extension's
       octets where its structure does not read it, and a body holding octets,
       kept as them,
       where its RFC defines it empty in the message carrying it -- a
       ``ClientHello``'s ``signed_certificate_timestamp``,
       ``extended_main_secret``, ``early_data``, ``post_handshake_auth`` or
       ``transparency_info`` (:rfc:`6962#section-3.3.1`, which says a client
       should, :rfc:`7627#section-5.1`, :rfc:`9846#section-4.3.10`,
       :rfc:`9846#section-4.3.6`, :rfc:`9162#section-6.5`), either hello's
       ``client_certificate_url``, ``truncated_hmac``, ``encrypt_then_mac``,
       ``tls_cert_with_extern_psk`` or, in a DTLS record, ``rrc``
       (:rfc:`6066#section-5`, :rfc:`6066#section-7`, :rfc:`7366#section-2`,
       :rfc:`9973#section-5`, :rfc:`9853#section-3`), a ``ServerHello``'s
       ``server_name``, ``trusted_ca_keys``, ``status_request`` or
       ``extended_main_secret`` (:rfc:`6066#section-3`, :rfc:`6066#section-6`,
       :rfc:`6066#section-8`), an ``EncryptedExtensions``' ``server_name`` or
       ``early_data`` (:rfc:`9846#section-4.3`), and a ``CertificateRequest``'s
       ``status_request`` (:rfc:`9846#section-4.5.1.1`) or
       ``signed_certificate_timestamp``, a request as a ``ClientHello``'s is --
       warn on a parse and are refused on a construction
   * -
     - ``wireshark``
     - a vector under its RFC's bound is as unset where the dissector
       ``ssl_dissect_hnd_extension`` calls for its type reads it through
       ``ssl_add_vector``, which flags it, and so are an odd
       ``supported_versions``, ``supported_groups`` or ``signature_algorithms``
       and ``cipher_suites`` of no whole number of suites, whose octets left
       ``ssl_end_vector`` flags (:issue:`3316`, :issue:`3447`), a body of under
       two octets where the structure opens with a two-octet length, which
       ``ssl_add_vector`` flags, and a body its RFC defines empty holding
       octets, which ``ssl_end_vector`` flags with ``malformed_trailing_data``
       as the ``case`` for its type reads none in that message (:issue:`3357`,
       :issue:`3395`); but a server's ``trusted_ca_keys`` is read as a client's
       ``TrustedAuthorities``, as ``ssl_dissect_hnd_hello_ext_trusted_ca_keys``
       reads one in each message, so an empty body warns as a short one
       ``ssl_add_vector`` flags, and is built, as its RFC allows it
       (:issue:`2966`). Such a body where the structure opens with a two-octet
       field instead, as ``record_size_limit``, a ``ServerHello``'s
       ``supported_versions``, ``pre_shared_key`` or ``key_share`` or a
       ``HelloRetryRequest``'s ``supported_versions`` or ``key_share``, is as
       unset where an extension
       follows it, whose octets ``proto_tree_add_item`` reads on into, and
       refused ending its list, as the field is then read past the hello or
       DTLS message the dissector bounds, which throws (:issue:`3447`). So is
       an empty ``status_request`` in a ``ClientHello`` or TLS 1.3
       ``Certificate`` and a ``NewSessionTicket``'s ``early_data`` of under 4
       octets, which ``ssl_dissect_hnd_hello_ext_status_request``,
       ``tls_dissect_hnd_certificate_status`` and
       ``ssl_dissect_hnd_hello_ext_early_data`` read past the body, flagging
       too much data, or a vector offset past the buffer's end where the octet
       read is ``ocsp`` or ``ocsp_multi``. An empty ``encrypted_client_hello``
       is refused where the ``ECHClientHello`` read from it runs past the
       hello, as ``ssl_dissect_hnd_hello_ext_ech`` reads a ``type`` and an
       ``outer`` one's ``enc`` and ``payload`` by their lengths alone, as
       before a ``supported_versions``, and is as unset otherwise, as before a
       ``renegotiation_info`` (:issue:`3509`). A ``HelloRetryRequest``'s
       ``encrypted_client_hello`` of under 8 octets is refused where its
       ``confirmation``, which ``ssl_dissect_hnd_hello_ext_ech`` reads as 8
       octets whatever the body holds, runs past the hello, as ending its list
       or of under 2 octets before a ``supported_versions``, and is as unset
       otherwise, flagged as too much data; one of over 8 is as unset, the
       octets after the ``confirmation`` flagged by ``ssl_end_vector``
       (:issue:`3518`). So is any other body holding octets after a structure
       of fixed-width fields alone, which ``ssl_end_vector`` flags as trailing
       octets after it, a ``record_size_limit`` in each message
       ``ssl_dissect_hnd_extension`` reads it in among them, a
       ``Certificate``'s included, which unset keeps silently as it decodes
       none there (:issue:`3526`).
       Ending an entry's list before
       another ``CertificateEntry``, a ``status_request`` is refused, though
       Wireshark reads on into that entry, flagging it, which :mod:`pcapkit`
       does not follow, as the list of the entry is all the reader is given.
       A body whose vectors'
       lengths, in turn, it cuts or runs past, which ``ssl_add_vector`` flags,
       or which holds octets after a vector ending its structure, which
       ``ssl_end_vector`` flags, is as unset too, a ``ServerHello``'s
       ``supported_groups``, a ``status_request_v2``, a TLS ``connection_id``,
       which unset keeps silently, and a ``pre_shared_key``'s ``binders``
       (:issue:`3509`) among them; but
       ``ssl_dissect_hnd_hello_ext_ec_point_formats`` and
       ``ssl_dissect_hnd_hello_ext_connection_id`` read the length and the
       vector after it unbounded by the body, flagging it as too much data where
       the read stays inside the extension list, and throwing where it runs
       past it, which is refused (:issue:`3490`).
       Wireshark reads a TLS ``ServerHello``, ``HelloRetryRequest`` or
       ``EncryptedExtensions`` in its whole segment instead, reading on into a
       message or record after it, flagging it, which :mod:`pcapkit` does not
       follow, as those octets are not the extension's. But an empty first
       ``ProtocolName`` ending a ``ClientHello`` is refused, as
       ``ssl_dissect_hnd_hello_ext_alpn`` reads its first octet for the JA4
       fingerprint, past the hello. The others are read and built silently: an
       empty ``server_name`` or ``key_share``, on which
       ``ssl_dissect_hnd_hello_ext_server_name`` and
       ``ssl_dissect_hnd_hello_ext_key_share`` return; an
       empty ``ec_point_format_list``, ``HpkePublicKey``, ``public_name`` or
       ``encrypted_client_hello`` payload, each of which
       ``ssl_dissect_hnd_hello_ext_ec_point_formats`` or
       ``ssl_dissect_hnd_hello_ext_ech`` reads by its length alone; an empty
       ``ResponderID``, as ``ssl_dissect_hnd_hello_ext_status_request`` leaves
       the ``responder_id_list`` undecoded, noting a non-empty one with
       ``hs_ext_cert_status_undecoded`` whatever it holds; and two host names,
       padding other than zeros, a ``record_size_limit`` below 64, a
       ``MaxFragmentLength`` or ``HeartbeatMode`` the RFC does not define, an
       empty ``cert_type``, ``client_certificate_type`` or
       ``server_certificate_type`` list, a ``ClientHello``'s empty ``use_srtp``
       list, a server's ``token_binding`` of more than one key parameter,
       ``certificate_authorities`` under 3 octets, a delegated credential's
       ``rsa_pss_rsae`` ``dc_cert_verify_algorithm``, an OID listed twice and
       an ``ech_outer_extensions`` naming a type twice or naming
       ``encrypted_client_hello``, which their dissectors check none of; but
       a server's ``use_srtp`` of other than one profile is as
       unset, as ``dtls_dissect_hnd_hello_ext_use_srtp`` flags it
       (:file:`dissectors/packet-dtls.c`, :issue:`2966`). A type
       ``ssl_dissect_hnd_extension`` has no ``case`` for is read and built
       silently, as its ``default`` reads the octets, a body its RFC defines
       empty holding octets included. ``tls_dissect_sct`` reads the fields of
       an empty ``SerializedSCT`` from the octets after it, refusing where they
       run out, which :mod:`pcapkit` does not follow, as those octets are not
       the SCT's (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - a TLS extension's is read and built, as ``parse_extensions`` keeps each
       ``extension_data`` of a hello raw, a body its RFC defines empty holding
       octets included, ``TLSCertificateRequest`` and ``TLSNewSessionTicket``,
       each a ``TLSUnknownHandshake``, read no field of a ``CertificateRequest``
       or ``NewSessionTicket``, and ``TLSCertificate`` reads a ``Certificate``
       as certificates alone, with no extensions (:file:`dpkt/ssl.py`).
       A ``HelloRetryRequest``'s ``encrypted_client_hello`` of other than 8
       octets (:issue:`3518`) and a body holding octets after a structure of
       fixed-width fields alone (:issue:`3526`) are read and built too.
       ``TLSHandshake.unpack`` has no class for an
       ``EncryptedExtensions``, raising ``SSL3Exception`` whatever it holds,
       which :mod:`pcapkit` does not follow, as that failure is the message
       type's rather than the octets'. A DTLS one's as unset, as DPKT dissects
       no DTLS
   * -
     - ``scapy``
     - a TLS extension's is read and built, as its class checks none
       (:file:`scapy/layers/tls/extensions.py`): a body its RFC defines empty
       holding octets is ``TLS_Ext_Unknown``'s ``val`` for a type Scapy has no
       class for, as ``signed_certificate_timestamp``, a ``Raw`` payload after
       the ``MayEnd`` length of ``TLS_Ext_ClientCertURL``,
       ``TLS_Ext_TruncatedHMAC``, ``TLS_Ext_EncryptThenMAC``,
       ``TLS_Ext_ExtendedMasterSecret``, ``TLS_Ext_EarlyDataIndication`` and
       ``TLS_Ext_PostHandshakeAuth``, and for ``server_name``,
       ``trusted_ca_keys`` and ``status_request`` what ``TLS_Ext_ServerName``'s
       or ``TLS_Ext_TrustedCAInd``'s list or ``TLS_Ext_CSR``'s request cannot
       read, kept as a ``Raw`` item by
       ``PacketListField.getfield`` (:file:`scapy/fields.py`) or, past
       ``servernameslen``, a ``Raw`` payload. But such a ``server_name`` of one
       octet and a ``ClientHello``'s or ``HelloRetryRequest``'s, which every
       other value keeps as its octet, as no ``ServerNameList`` reads from it
       (:issue:`3425`, :issue:`3442`), such a ``trusted_ca_keys`` of one octet,
       as ``TLS_Ext_TrustedCAInd`` reads two for ``talen`` (:issue:`2966`), any
       other body of one octet where the
       structure Scapy reads for its type in that message opens with a
       two-octet length or field, a ``NewSessionTicket``'s ``early_data`` of 1
       to 3 octets, whose 4-octet ``max_early_data_size``
       ``TLS_Ext_EarlyDataIndicationTicket`` reads past it (:issue:`3509`), an
       odd ``supported_versions``,
       ``supported_groups`` or ``signature_algorithms`` (:issue:`3447`), one
       whose list length disagrees with the body where Scapy reads an odd
       number of its octets, the fewer of the length and the octets left
       (:issue:`3490`), and
       an empty ``key_exchange`` of a curve ``_tls_named_curves`` lists are
       refused, as ``_TLSMsgListField.m2i`` keeps a message and the messages
       after it in its record as one ``Raw`` where ``Field.getfield`` reads a
       length, field or list item past the body (:file:`scapy/fields.py`), as
       ``TLS_Ext_ServerName`` does its two-octet ``servernameslen``, or where
       ``TLS_Ext_SupportedVersion_CH`` or ``KeyShareEntry.post_dissection``
       fails (:file:`scapy/layers/tls/record.py`,
       :file:`scapy/layers/tls/keyexchange_tls13.py`,
       :file:`scapy/layers/tls/crypto/groups.py`). Of no octets, such a body
       reads silently, as the ``MayEnd`` length of its class ends the reading
       (:file:`scapy/packet.py`), as ``TLS_Ext_CSR`` does an empty
       ``status_request`` and ``TLS_Ext_EarlyDataIndicationTicket`` an empty
       ``early_data``, and ``TLS_Ext_Unknown`` keeps an empty
       ``encrypted_client_hello`` (:issue:`3509`), but for a ``key_share`` or
       ``pre_shared_key``, whose row is above. So does any other body whose
       vectors' lengths, in turn, it cuts, runs past or leaves octets after, a
       ``pre_shared_key``'s ``binders`` length it does not cut among them
       (:issue:`3509`), as ``Field.getfield`` reads what of the vector the body
       holds and the class keeps the octets after it as its payload
       (:issue:`3490`). A ``HelloRetryRequest``'s ``encrypted_client_hello`` of
       other than 8 octets reads silently as well, as ``TLS_Ext_Unknown``'s
       ``val``, Scapy having no class for the type (:issue:`3518`), and so does
       a body holding octets after a structure of fixed-width fields alone, as
       its class reads the fields and keeps those octets as its ``Raw``
       payload (:issue:`3526`). Scapy still
       reads a message before it and a record after it, which :mod:`pcapkit`
       does not follow, as a record that fails to decode is ``Raw`` with all
       after it (:mod:`pcapkit.protocols.application.tls.protocol`). A DTLS
       one's as unset, as Scapy dissects no DTLS
   * - TLS 1.3 and DTLS 1.3 extensions, their placement,
       :meth:`SSL._check_placement
       <pcapkit.protocols.application.ssl.protocol.SSL._check_placement>`
     - unset
     - a type the ``TLS 1.3`` column of the IANA registry does not list for
       its message, as a ``HelloRetryRequest``'s ``pre_shared_key``, warns on a
       parse and is refused on a construction, its body read as before, as a
       receiver aborts the handshake with ``illegal_parameter`` on it
       (:rfc:`9846#section-4.3`, :issue:`3528`). A ``HelloRetryRequest``,
       ``EncryptedExtensions``, ``Certificate``, ``CertificateRequest`` or
       ``NewSessionTicket`` is TLS 1.3's, as no earlier version gives it
       extensions, and a ``ClientHello`` or ``ServerHello`` is where its
       ``supported_versions`` offers or selects TLS 1.3 or DTLS 1.3
       (:rfc:`9846#section-4.2.2`, :rfc:`9846#section-4.3.1`,
       :rfc:`9147#section-5.3`). A type the column marks ``-``, which TLS 1.2
       alone carries (:rfc:`5246#section-7.4.1.4`), and a DTLS-only
       ``connection_id`` in a TLS record are left as they are
   * -
     - ``wireshark``
     - read and built silently where the type's ``case`` reads its structure
       in that message, as ``ssl_dissect_hnd_extension`` checks no placement;
       as unset where the ``case`` reads nothing and the body holds octets,
       which ``ssl_end_vector`` flags, but for a type with no ``case``, whose
       ``default`` reads them silently; and refused for an empty
       ``connection_id`` ending its list, whose length octet
       ``ssl_dissect_hnd_hello_ext_connection_id`` reads before it looks at the
       message, throwing (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as ``parse_extensions`` keeps
       a hello's extensions raw and DPKT reads no other message's
       (:file:`dpkt/ssl.py`); a DTLS record's as unset, as DPKT dissects no
       DTLS
   * -
     - ``scapy``
     - in a TLS record, read and built silently, as ``_ExtensionsField.m2i``
       reads the type's class there, but refused for a ``key_share``, whose
       lookup reads the ``random_bytes`` only a hello has, and for a
       ``Certificate``'s ``pre_shared_key``, ``early_data`` or
       ``supported_versions``, whose lookup reads the ``msgtype`` its entry
       lacks, as Scapy then keeps the message or the entry as ``Raw``
       (:file:`scapy/layers/tls/extensions.py`). A DTLS record's as unset, as
       Scapy dissects no DTLS
   * - TLS handshake messages, :meth:`SSL._read_tls_handshake_messages
       <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_handshake_messages>`
       and :meth:`SSL._make_tls_handshake_messages
       <pcapkit.protocols.application.ssl.protocol.SSL._make_tls_handshake_messages>`
     - unset
     - a ``ServerHello``'s ``key_share`` holding octets after its
       ``KeyShareEntry`` reads from the entry, keeping its octets as
       ``__declared__``, which a rebuild writes, and warns on a parse and is
       refused on a construction, given the octets in the ``key_share`` or as a
       :class:`~pcapkit.protocols.application.ssl.data.ServerShareTail`, as no
       ``KeyShareServerHello`` reads them (:rfc:`9846#section-4.3.8`,
       :issue:`3474`)
   * -
     - ``wireshark``
     - as unset, as ``ssl_dissect_hnd_hello_ext_key_share`` reads one
       ``KeyShareEntry`` and ``ssl_end_vector`` then flags the octets after it
       with ``malformed_trailing_data`` (:file:`dissectors/packet-tls-utils.c`,
       :issue:`3316`)
   * -
     - ``dpkt``
     - in a TLS record, pcapkit decodes such a ``key_share``'s entry as unset,
       and reads and builds it silently, as ``parse_extensions`` keeps each
       ``extension_data`` of a hello raw, never reading the entry
       (:file:`dpkt/ssl.py`); a DTLS record's as unset, as DPKT dissects no
       DTLS
   * -
     - ``scapy``
     - in a TLS record, the hello's first ``key_share`` reads from its
       ``KeyShareEntry``, and the octets after it follow the hello as a
       :class:`~pcapkit.protocols.application.ssl.data.ServerShareTail`,
       silently, as ``KeyShareEntry.extract_padding`` hands them back as the
       padding of the ``PacketLenField`` that ``TLS_Ext_KeyShare_SH`` reads its
       ``server_share`` through, and ``_TLSMsgListField.getfield`` reads the
       record on from that padding
       (:file:`scapy/layers/tls/keyexchange_tls13.py`, :file:`scapy/fields.py`,
       :file:`scapy/layers/tls/record.py`, :issue:`3443`). A rebuild and a
       construction, under any value, write a tail right after a hello whose
       first ``key_share`` is a ``KeyShareServerHello`` back after that share's
       entry, inside the hello's ``length``, so both round trips stay exact
       here, and any other tail as octets of their own, outside any message's
       ``length``; :obj:`bytes` after the hello stay a message of their own.
       Where a later ``key_share`` holds such octets too,
       Scapy reads only the first's on, leaving the later one's as its entry's
       padding, as :mod:`pcapkit` keeps them that ``key_share``'s. But Scapy
       reads the octets as ``Raw`` only where no handshake class reads them, as
       for under 4 octets, and otherwise as the messages a class reads, a
       ``TLSHelloRequest`` for each 4 zero octets; with such octets, though not
       without, it keeps the record's messages after the hello as the hello's
       ``Padding``; and it reads a later ``key_share``'s octets on where the
       first holds none, logging that its share overwrites the first.
       :mod:`pcapkit` follows none of these: messages read from such octets, or
       the octets of a later ``key_share``, could not be told from the record's
       own messages on a rebuild, nor put back, and a message holds no octets
       past its ``length``. A DTLS record's as unset, as Scapy dissects no DTLS
   * - DTLS handshake fragments, :meth:`SSL._make_tls_handshake_messages
       <pcapkit.protocols.application.ssl.protocol.SSL._make_tls_handshake_messages>`
     - unset
     - a construction holds a fragment made from a decoded body to every rule
       a whole message of its ``msg_type`` is held to, its extensions'
       included, though a parse
       reads a fragment's body as its octets
       (:rfc:`6347#section-4.2.3`, :rfc:`9147#section-5.5`, :issue:`3362`,
       :issue:`3403`)
   * -
     - ``wireshark``
     - a parse reads a fragment as its octets and a construction holds one
       as its whole message is held, as ``dissect_dtls_handshake`` skips a
       fragment until ``fragment_add`` has reassembled its message, then
       dissects the whole one (:file:`dissectors/packet-dtls.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DTLS dissector: ``UDP`` keeps a datagram's
       payload as octets (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DTLS layer: ``Packet.guess_payload_class``
       finds no binding for its port and reads the payload as ``Raw``
       (:file:`scapy/packet.py`)
   * - TLS and DTLS handshake message bodies, :attr:`SSL.__handshake__
       <pcapkit.protocols.application.ssl.protocol.SSL.__handshake__>`
     - unset
     - a body decodes under the version its record names, or the one a
       ``ServerHello`` before it in the record selects
       (:rfc:`9846#section-4.3.1`), a DTLS version read as the TLS version it
       is defined from (:rfc:`6347#section-1`, :rfc:`9147#section-1`). A type
       that version defines no structure for stays its octets: a
       ``HelloRequest`` or ``ServerHelloDone`` under TLS 1.3 or DTLS 1.3
       (:rfc:`9846#appendix-B.3`), a ``HelloVerifyRequest`` outside DTLS 1.0
       and 1.2 (:rfc:`6347#section-4.2.1`, :rfc:`9147#section-5.2`), an
       ``EndOfEarlyData`` outside TLS (:rfc:`9147#section-5.6`), a
       ``RequestConnectionId`` or ``NewConnectionId`` outside DTLS 1.3
       (:rfc:`9147#section-9`), and a ``KeyUpdate``, ``EndOfEarlyData``,
       ``RequestConnectionId`` or ``NewConnectionId`` under a version before
       TLS 1.2, whose legacy version TLS 1.3's and DTLS 1.3's records carry
       (:rfc:`9846#section-5.1`, :rfc:`9147#section-4`). After a
       ``ServerHello`` selecting a version before TLS 1.3 or DTLS 1.3, a type
       only they define stays its octets whatever the record's version: a
       ``KeyUpdate``, ``EndOfEarlyData``, ``EncryptedExtensions``,
       ``RequestConnectionId``, ``NewConnectionId`` or
       ``CompressedCertificate``. A body other than a hello's or an
       ``EncryptedExtensions``' that its structure does not read stays its
       octets silently, as an ``extension_data`` does
   * -
     - ``wireshark``
     - as unset, but a ``RequestConnectionId`` or ``NewConnectionId`` stays
       its octets, as ``dissect_dtls_handshake`` has no ``case`` for either
       (:file:`dissectors/packet-dtls.c`). Wireshark reads a body under the
       version its session negotiated, which :mod:`pcapkit` does not follow,
       as a
       :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`
       carries the cipher suite alone: before TLS 1.3 a record's version is
       the one in use (:rfc:`5246#section-6.2.1`), and TLS 1.3 encrypts every
       handshake message after the ``ServerHello`` (:rfc:`9846#section-1.3`).
       Nor does it follow Wireshark in reading a type only TLS 1.3 defines
       under any version, as no earlier version defines one
   * -
     - ``dpkt``
     - in a TLS record, as unset, but each value the rows below report is
       read and built silently, as ``TLSHandshake`` keeps a body other than a hello's or
       a ``Certificate``'s as ``TLSUnknownHandshake``'s octets
       (:file:`dpkt/ssl.py`). It raises ``SSL3Exception`` on a ``msg_type``
       its ``HANDSHAKE_TYPES`` lacks, as a ``KeyUpdate``, and reads a TLS 1.3
       ``Certificate`` with the structure before it, which :mod:`pcapkit`
       does not follow, as ``TLSRecord``, which reads the record, keeps its
       fragment as octets. A DTLS record's as unset, as DPKT dissects no DTLS
   * -
     - ``scapy``
     - in a TLS record, as unset, but a ``KeyUpdate`` or ``EndOfEarlyData``
       stays its octets unless a ``ServerHello`` before it in the record
       selects TLS 1.3, as ``_TLSMsgListField.m2i`` reads a message by
       ``_tls13_handshake_cls`` only for a TLS 1.3 session and otherwise by
       ``_tls_handshake_cls``, which lists neither
       (:file:`scapy/layers/tls/record.py`). Scapy reads the messages after
       such a one as ``Raw`` with it, reads a ``HelloVerifyRequest`` in a TLS
       record, and reads the ``supported_signature_algorithms`` of a
       ``CertificateRequest`` and the ``algorithm`` of a ``CertificateVerify``
       where its session knows no version, which :mod:`pcapkit` does not
       follow, as each message's ``length`` delimits it, only DTLS defines a
       ``HelloVerifyRequest`` (:rfc:`6347#section-4.2.1`), and a record's
       version is the one its messages are read under. A DTLS record's as
       unset, as Scapy dissects no DTLS
   * - DTLS ``HelloVerifyRequest``, :meth:`SSL._read_hnd_hello_verify_request
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_hello_verify_request>`
     - unset
     - a ``cookie`` up to 255 octets is read and built silently, as a DTLS 1.2
       server sends DTLS 1.0's ``server_version`` too, so the message does not
       say whether DTLS 1.0's bound of 32 holds (:rfc:`6347#section-4.2.1`,
       :rfc:`4347#section-4.2.1`)
   * -
     - ``wireshark``
     - a ``cookie`` over 32 octets warns on a parse and a construction but is
       built, as ``dissect_dtls_hnd_hello_verify_request`` bounds it by 32
       through ``ssl_add_vector``, which flags it
       (:file:`dissectors/packet-dtls.c`, :pr:`3359`)
   * -
     - ``dpkt``
     - as unset, as DPKT dissects no DTLS
   * -
     - ``scapy``
     - as unset, as Scapy dissects no DTLS
   * - TLS and DTLS ``NewSessionTicket``, :meth:`SSL._read_hnd_new_session_ticket
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_new_session_ticket>`
     - unset
     - in TLS 1.3 or DTLS 1.3, an empty ``ticket`` and a ``ticket_lifetime``
       past 604800 seconds warn on a parse and are refused on a construction
       (:rfc:`9846#section-4.7.1`)
   * -
     - ``wireshark``
     - the empty ``ticket`` as unset, as ``ssl_dissect_hnd_new_ses_ticket``
       reads it through ``ssl_add_vector`` bounded by 1, which flags it
       (:issue:`3316`); the ``ticket_lifetime`` read and built silently, as it
       checks none (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as ``TLSNewSessionTicket``
       keeps the body as octets (:file:`dpkt/ssl.py`); a DTLS record's as
       unset
   * -
     - ``scapy``
     - in a TLS record, read and built silently, as ``TLS13NewSessionTicket``
       checks neither (:file:`scapy/layers/tls/handshake.py`); a DTLS record's
       as unset
   * - TLS and DTLS ``Certificate``, :meth:`SSL._read_hnd_certificate
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_certificate>`
     - unset
     - an empty certificate, and SSL 3.0's empty ``certificate_list``, warn on
       a parse and are refused on a construction (:rfc:`5246#section-7.4.2`,
       :rfc:`9846#section-4.5.1`, :rfc:`6101#section-5.6.2`); each certificate
       is kept as its DER octets
   * -
     - ``wireshark``
     - the empty certificate as unset, as ``ssl_dissect_hnd_cert`` reads each
       through ``ssl_add_vector`` bounded by 1, which flags it
       (:issue:`3316`); SSL 3.0's empty list read and built silently, as it
       bounds the list ``<0..2^24-1>`` in every version
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as ``TLSCertificate`` checks
       no bound (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, read and built silently. Scapy parses each certificate
       as X.509 through ``Cert``, reading the record from the message on as
       ``Raw`` where one does not parse, an empty one included
       (:file:`scapy/layers/tls/handshake.py`), which :mod:`pcapkit` does not
       follow, as it keeps a certificate as its DER octets and reads no ASN.1
       in it. A DTLS record's as unset
   * - TLS and DTLS ``ServerKeyExchange``, :meth:`SSL._read_hnd_server_key_exchange
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_server_key_exchange>`
     - unset
     - read by the key exchange of the cipher suite a ``ServerHello`` before it
       in its record selects, or else a
       :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext` holds
       (:meth:`SSL._key_exchange
       <pcapkit.protocols.application.ssl.protocol.SSL._key_exchange>`). It stays
       its octets without either, under a suite of another key
       exchange, under TLS 1.3 and DTLS 1.3 (:rfc:`9846#appendix-B.3`), under an
       elliptic-curve or PSK suite in SSL 3.0, which defines neither
       (:rfc:`6101#section-5.6.3`), with a ``curve_type`` other than
       ``named_curve``, the only one :rfc:`8422#section-5.4` keeps, and under
       ``rsa``, ``dh_dss`` and ``dh_rsa``, which send none
       (:rfc:`5246#section-7.4.3`), an export ``rsa`` suite's ``ServerRSAParams``
       of SSL 3.0 and TLS 1.0 included (:rfc:`2246#section-7.4.3`). An empty
       ``dh_p``, ``dh_g``, ``dh_Ys`` or ``point`` warns on a parse and is refused
       on a construction (:rfc:`5246#section-7.4.3`, :rfc:`8422#section-5.4`),
       and an SSL 3.0 ``signed_params`` has a 2-octet length, as OpenSSL 1.0.2's
       ``ssl3_get_key_exchange`` (:file:`ssl/s3_clnt.c`) reads one: the RFC
       gives a ``digitally-signed`` element no encoding
   * -
     - ``wireshark``
     - as unset, but under an ARIA suite it stays its octets, as Wireshark's
       ``cipher_suites`` lists none, and the empty vectors are read and built
       silently, as ``dissect_ssl3_hnd_srv_keyex_dhe`` and
       ``dissect_ssl3_hnd_srv_keyex_ecdh`` bound none
       (:file:`dissectors/packet-tls-utils.c`). Wireshark reads the message by
       the suite its session negotiated, which :mod:`pcapkit` follows only
       when given a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`,
       as TCP and UDP hand TLS no endpoints to tell sessions apart by.
       It reads an ``rsa`` suite's as ``ServerRSAParams`` and an
       ``ECDH_ECDSA`` or ``ECDH_RSA`` one's as ``ServerECDHParams``, which
       :mod:`pcapkit` does not follow, as only an export suite sends
       ``ServerRSAParams``, which TLS 1.1 forbids negotiating
       (:rfc:`4346#section-7.4.3`), and :rfc:`8422#appendix-B` removes the other
       two
   * -
     - ``dpkt``
     - in a TLS record, as unset, but the empty vectors are read and built
       silently, as ``TLSServerKeyExchange`` is ``TLSUnknownHandshake``, which
       keeps the body as octets (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, as unset, but it stays its octets under a suite
       ``_tls_cipher_suites_cls`` makes no key exchange usable for, as a
       ``DHE_DSS``, PSK, ARIA or Camellia GCM one
       (:file:`scapy/layers/tls/crypto/suites.py`), and with parameters
       ``register_pubkey`` loads no key from, as ``post_dissection`` lets the
       failure through and the message is kept as ``Raw``: an empty vector, a
       ``dh_p`` under 512 bits, a ``dh_g`` under 2, and, where |cryptography|_
       is installed, a ``point`` it imports no key from
       (:file:`scapy/layers/tls/keyexchange.py`). Scapy reads the message by the
       suite its session negotiated, which :mod:`pcapkit` follows only when
       given a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`,
       as for ``wireshark``. It guesses its structure where no
       ``ServerHello`` was seen, reads an export ``rsa`` suite's as
       ``ServerRSAParams``, and keeps as ``Raw`` a ``ServerDHParams`` whose
       group OpenSSL refuses, which :mod:`pcapkit` does not follow, as it reads
       no structure the cipher suite does not select, decodes no
       ``ServerRSAParams``, as for ``wireshark``, and runs none of the
       finite-field Diffie-Hellman |cryptography|_ deprecates
       (:mod:`pcapkit.foundation.engines.scapy`). A DTLS record's as unset
   * - TLS and DTLS ``CertificateRequest``, :meth:`SSL._read_hnd_certificate_request
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_certificate_request>`
     - unset
     - before TLS 1.3 and DTLS 1.3, an empty ``certificate_types``, an empty
       ``supported_signature_algorithms`` (:rfc:`5246#section-7.4.4`,
       :rfc:`5246#section-7.4.1.4.1`), an empty distinguished name, and an SSL
       3.0 or TLS 1.0 ``certificate_authorities`` under 3 octets
       (:rfc:`6101#section-5.6.4`, :rfc:`2246#section-7.4.4`) warn on a parse
       and are refused on a construction
   * -
     - ``wireshark``
     - the three empty vectors as unset, as ``ssl_dissect_hnd_cert_req``,
       ``ssl_dissect_hash_alg_list`` and
       ``tls_dissect_certificate_authorities`` read them through
       ``ssl_add_vector`` bounded by 1 or 2, which flags them
       (:issue:`3316`); the short ``certificate_authorities`` read and built
       silently, as it bounds it ``<0..2^16-1>`` in every version
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as ``TLSCertificateRequest``
       keeps the body as octets (:file:`dpkt/ssl.py`); a DTLS record's as
       unset
   * -
     - ``scapy``
     - in a TLS record, read and built silently, as ``TLSCertificateRequest``
       bounds none of them (:file:`scapy/layers/tls/handshake.py`); a DTLS
       record's as unset
   * - TLS and DTLS ``ClientKeyExchange``, :meth:`SSL._read_hnd_client_key_exchange
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_client_key_exchange>`
     - unset
     - read by the key exchange of the cipher suite a ``ServerHello`` before it
       in its record selects, or else a
       :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext` holds,
       as a ``ServerKeyExchange`` is, and kept as its octets under a key
       exchange or a version that defines none. The client sends it and the
       server the ``ServerHello``, so no record on the wire carries both, and a
       ``ClientKeyExchange`` from a capture decodes only when the parse is
       given a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`.
       ``dh_public`` is implicit where no octets are left for it
       (:rfc:`5246#section-7.4.7.2`), and an SSL 3.0
       ``EncryptedPreMasterSecret`` is the rest of the body, as many SSL 3.0
       implementations encode it with no length bytes, the specification being
       unclear (:rfc:`5246#section-7.4.7.1`). An empty ``dh_Yc`` or ``ecdh_Yc``
       warns on a parse and is refused on a construction
       (:rfc:`5246#section-7.4.7.2`, :rfc:`8422#section-5.7`)
   * -
     - ``wireshark``
     - as unset, but under an ARIA suite it stays its octets, as Wireshark's
       ``cipher_suites`` lists none, so does an implicit ``dh_public``, as
       ``dissect_ssl3_hnd_cli_keyex_dhe`` reads an explicit ``dh_Yc`` alone and
       throws past the body's end, and the empty vectors are read and built
       silently, as it and ``dissect_ssl3_hnd_cli_keyex_ecdh`` bound neither
       (:file:`dissectors/packet-tls-utils.c`). Wireshark reads the message by
       the suite its session negotiated, which :mod:`pcapkit` follows only
       when given a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`,
       as for a ``ServerKeyExchange``, and an ``ECDH_ECDSA`` or
       ``ECDH_RSA`` one's as ``ClientECDiffieHellmanPublic``, which it does not
       follow, as :rfc:`8422#appendix-B` removes those two
   * -
     - ``dpkt``
     - in a TLS record, as unset, but the empty vectors are read and built
       silently, as ``TLSClientKeyExchange`` is ``TLSUnknownHandshake``, which
       keeps the body as octets (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, as unset, but it stays its octets under a suite whose
       ``ServerKeyExchange`` does, and under an ``rsa`` one, as
       ``EncryptedPreMasterSecret.dispatch_hook`` keeps the body as
       ``_UnEncryptedPreMasterSecret``'s octets without the server's RSA key,
       and the empty vectors are read and built silently, as
       ``ClientDiffieHellmanPublic`` and ``ClientECDiffieHellmanPublic`` bound
       neither (:file:`scapy/layers/tls/keyexchange.py`). Scapy reads the message
       by the suite its session negotiated, which :mod:`pcapkit` follows only
       when given a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`,
       as for a ``ServerKeyExchange``, and loads ``dh_Yc`` or
       ``ecdh_Yc`` as a key after a ``ServerKeyExchange`` in it, which
       :mod:`pcapkit` does not follow, as the context carries the suite and not
       the server's parameters. A DTLS record's as unset
   * - TLS and DTLS ``ClientCertificateRequest``, :meth:`SSL._read_hnd_client_certificate_request
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_client_certificate_request>`
     - unset
     - from TLS 1.2 and DTLS 1.2 on, it reads with a TLS 1.3
       ``CertificateRequest``'s extensions, ``server_name`` included
       (:rfc:`9261#section-1`, :rfc:`9261#section-4`); under an earlier
       version, it stays its octets. An empty ``extensions``, and an
       extension the ``CR`` column of :rfc:`9846#section-4.3` does not list,
       warn on a parse and are refused on a construction
   * -
     - ``wireshark``
     - its octets, as neither ``dissect_tls_handshake_full`` nor
       ``dissect_dtls_handshake`` has a ``case`` for it
       (:file:`dissectors/packet-tls.c`, :file:`dissectors/packet-dtls.c`)
   * -
     - ``dpkt``
     - in a TLS record, as unset, but each value read and built silently, as
       DPKT reads no ``ClientCertificateRequest`` (:file:`dpkt/ssl.py`); a
       DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, its octets, as ``_tls_handshake_cls`` has no class
       for it (:file:`scapy/layers/tls/handshake.py`); a DTLS record's as
       unset
   * - TLS and DTLS ``CertificateURL``, :meth:`SSL._read_hnd_certificate_url
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_certificate_url>`
     - unset
     - from TLS 1.0 to 1.2, and in DTLS 1.0 and 1.2, it decodes
       (:rfc:`6066#section-5`); SSL 3.0 has no extension to negotiate it with
       (:rfc:`6101#section-5.6.1.2`), and TLS 1.3 and DTLS 1.3 reserve it
       (:rfc:`9846#appendix-B.3`), so under either it stays its octets. An
       empty ``url_and_hash_list``, an empty ``url`` and a ``padding`` other
       than 1 warn on a parse and are refused on a construction
   * -
     - ``wireshark``
     - in a TLS record, read and built silently, as
       ``ssl_dissect_hnd_cert_url`` checks none; a DTLS record's stays its
       octets, as ``dissect_dtls_handshake`` reads it as a ``KeyUpdate``
       (:file:`dissectors/packet-tls-utils.c`, :file:`dissectors/packet-dtls.c`).
       Wireshark reads one under SSL 3.0 and TLS 1.3 too, which :mod:`pcapkit`
       does not follow, as neither defines it
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as DPKT reads no
       ``CertificateURL`` (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, read and built silently, but a ``padding`` other than
       1 leaves it its octets, as ``URLAndOptionalHash`` reads it as
       :rfc:`4366#section-3.3`'s ``hash_present``, a count of hashes
       (:file:`scapy/layers/tls/handshake.py`); a DTLS record's as unset.
       Scapy reads one under SSL 3.0 too, which :mod:`pcapkit` does not
       follow, as SSL 3.0 does not define it (:rfc:`6101#section-5.6`)
   * - TLS and DTLS ``CertificateStatus``, :meth:`SSL._read_hnd_certificate_status
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_certificate_status>`
     - unset
     - from TLS 1.0 to 1.2, and in DTLS 1.0 and 1.2, an ``ocsp`` one decodes
       (:rfc:`6066#section-8`), and one of any other ``status_type``, which has
       no ``response`` structure, stays its octets; under SSL 3.0, TLS 1.3 and
       DTLS 1.3 it stays its octets, as for a ``CertificateURL``, TLS 1.3
       carrying the status in the ``Certificate``
       (:rfc:`9846#section-4.5.1.1`). An empty ``OCSPResponse`` warns on a
       parse and is refused on a construction
   * -
     - ``wireshark``
     - the empty ``OCSPResponse`` as unset, as ``tls_dissect_ocsp_response``
       reads it through ``ssl_add_vector`` bounded by 1, which flags it
       (:issue:`3316`); an ``ocsp_multi`` one decodes as an
       ``OCSPResponseList`` (:rfc:`6961#section-2.2`), whose empty list is as
       unset too, as ``tls_dissect_hnd_certificate_status`` bounds it by 1
       (:file:`dissectors/packet-tls-utils.c`). Wireshark reads one under SSL
       3.0 and TLS 1.3 too, which :mod:`pcapkit` does not follow, as SSL 3.0
       does not define it (:rfc:`6101#section-5.6`) and TLS 1.3 carries the
       status in a ``status_request`` extension of the ``Certificate``
       (:rfc:`9846#section-4.5.1.1`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as DPKT reads no
       ``CertificateStatus`` (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, read and built silently, as ``TLSCertificateStatus``
       checks no bound (:file:`scapy/layers/tls/handshake.py`); a DTLS
       record's as unset. Scapy reads one under SSL 3.0 too, and a
       ``response`` of any ``status_type``, which :mod:`pcapkit` does not
       follow, as only ``ocsp`` has one
   * - TLS and DTLS ``SupplementalData``, :meth:`SSL._read_hnd_supplemental_data
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_supplemental_data>`
     - unset
     - under the versions a ``CertificateURL`` decodes under, it decodes
       (:rfc:`4680#section-2`), each entry's data kept as its octets; under
       any other it stays its octets. An empty ``supp_data`` warns on a parse
       and is refused on a construction
   * -
     - ``wireshark``
     - its octets, as ``dissect_tls_handshake_full`` reads none and
       ``dissect_dtls_handshake`` reads it as a ``KeyUpdate``
       (:file:`dissectors/packet-tls.c`, :file:`dissectors/packet-dtls.c`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as DPKT reads no
       ``SupplementalData`` (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, read and built silently, as ``TLSSupplementalData``
       checks no bound (:file:`scapy/layers/tls/handshake.py`); a DTLS
       record's as unset. Scapy reads one under SSL 3.0 too, which
       :mod:`pcapkit` does not follow, as SSL 3.0 does not define it
       (:rfc:`6101#section-5.6`)
   * - TLS 1.3 and DTLS 1.3 ``KeyUpdate``, :meth:`SSL._read_hnd_key_update
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_key_update>`
     - unset
     - a ``request_update`` other than 0 or 1, which its receiver answers with
       ``illegal_parameter``, warns on a parse and is refused on a construction
       (:rfc:`9846#section-4.7.3`)
   * -
     - ``wireshark``
     - read and built silently, as ``tls13_dissect_hnd_key_update`` reads any
       value (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as DPKT reads no
       ``KeyUpdate`` (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, read and built silently, as ``TLS13KeyUpdate`` reads
       any value (:file:`scapy/layers/tls/handshake.py`); a DTLS record's as
       unset
   * - TLS 1.3 and DTLS 1.3 ``CompressedCertificate``, :meth:`SSL._read_hnd_compressed_certificate
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_compressed_certificate>`
     - unset
     - it decodes as a ``KeyUpdate`` does, under TLS 1.2's or DTLS 1.2's
       legacy version and later (:rfc:`8879#section-3`), its certificate kept
       compressed. An empty ``compressed_certificate_message`` warns on a
       parse and is refused on a construction (:rfc:`8879#section-4`)
   * -
     - ``wireshark``
     - in a TLS record, the empty ``compressed_certificate_message`` as
       unset, as ``ssl_dissect_hnd_compress_certificate`` reads it through
       ``ssl_add_vector`` bounded by 1, which flags it (:issue:`3316`), and an
       ``uncompressed_length`` of 0 warns on a parse, a rebuild and a
       construction and is built (:issue:`3354`): tshark 5.0.1 flags every
       one "Invalid uncompressed length" once it has read the message,
       whatever its algorithm, and reads on, decompressing none. It also
       flags a certificate that decompresses to fewer octets than a nonzero
       ``uncompressed_length``, which :mod:`pcapkit` does not follow: it keeps
       every certificate compressed rather than decompressing only some, as
       Python's standard library has no brotli codec. A DTLS record's stays
       its octets, as ``dissect_dtls_handshake`` reads none
       (:file:`dissectors/packet-tls-utils.c`, :file:`dissectors/packet-dtls.c`)
   * -
     - ``dpkt``
     - in a TLS record, read and built silently, as DPKT reads no
       ``CompressedCertificate`` (:file:`dpkt/ssl.py`); a DTLS record's as
       unset
   * -
     - ``scapy``
     - in a TLS record, its octets, as ``_tls13_handshake_cls`` has no class
       for it (:file:`scapy/layers/tls/handshake.py`); a DTLS record's as
       unset
   * - DTLS ``EKTKey``, :meth:`SSL._read_hnd_ekt_key
       <pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_ekt_key>`
     - unset
     - in a DTLS record of any version, it decodes, as DTLS-SRTP carries it
       (:rfc:`8870#section-5.2.2`); a TLS record's stays its octets. An empty
       ``ekt_key_value`` or ``srtp_master_salt``, and one over 256 octets,
       warn on a parse and are refused on a construction
   * -
     - ``wireshark``
     - its octets, as ``dissect_dtls_handshake`` has no ``case`` for it
       (:file:`dissectors/packet-dtls.c`)
   * -
     - ``dpkt``
     - as unset, as DPKT dissects no DTLS
   * -
     - ``scapy``
     - as unset, as Scapy dissects no DTLS
   * - TLS and DTLS heartbeat records, :meth:`SSL._read_tls_heartbeat
       <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_heartbeat>`
     - unset
     - a TLS record's decodes only where it opens with a
       ``heartbeat_request`` or ``heartbeat_response`` whose ``payload``
       leaves 16 octets of ``padding``, as a TLS record does not say whether
       it is encrypted, and a DTLS record's only in epoch 0
       (:rfc:`9147#section-4.2`); any other stays its octets. A ``padding``
       under 16 octets warns on a parse of a DTLS record and is refused on a
       construction of either (:rfc:`6520#section-4`)
   * -
     - ``wireshark``
     - a DTLS record's ``padding`` under 16 octets leaves it its octets,
       silently, as ``dissect_dtls_heartbeat`` reads such a message as an
       encrypted one (:file:`dissectors/packet-dtls.c`). Wireshark reads a TLS
       record of up to 19 octets as cleartext as well, and a DTLS one that
       leaves the padding in a later epoch, which :mod:`pcapkit` does not
       follow, as neither can be told from ciphertext
       (:file:`dissectors/packet-tls.c`)
   * -
     - ``dpkt``
     - in a TLS record, as unset, but a construction's short ``padding`` is
       built silently, as ``TLSRecord`` keeps the fragment as octets
       (:file:`dpkt/ssl.py`); a DTLS record's as unset
   * -
     - ``scapy``
     - in a TLS record, its octets, and a construction's short ``padding`` is
       built silently, as Scapy has no class for the content type and reads it
       as ``Raw`` (:file:`scapy/layers/tls/record.py`); a DTLS record's as
       unset
   * - DTLS ACK records, :meth:`SSL._read_tls_ack
       <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_ack>`
     - unset
     - a cleartext ``record_numbers`` decodes where 16-octet ``RecordNumber``
       items tile it, an empty one silently (:rfc:`9147#section-7`), under
       each DTLS version, as EKT acknowledges an ``EKTKey`` with it
       (:rfc:`8870#section-5.2.2`); any other, and a TLS record's, stays its
       octets
   * -
     - ``wireshark``
     - an empty ``record_numbers`` warns on a parse and a construction but is
       built, as ``dissect_dtls_ack`` reads it through ``ssl_add_vector``
       bounded by 2, which flags it (:file:`dissectors/packet-dtls.c`,
       :pr:`3359`). Wireshark reads ``RecordNumber`` items on through a
       vector they do not tile, which :mod:`pcapkit` does not follow, as the
       octets left over are no ``RecordNumber``
   * -
     - ``dpkt``
     - as unset, as DPKT dissects no DTLS
   * -
     - ``scapy``
     - as unset, as Scapy dissects no DTLS

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ssl.schema

.. versionadded:: 1.7.0

.. autoclass:: pcapkit.protocols.application.ssl.schema.Extension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.UnknownExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.Empty
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.Opaque8
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.Opaque16
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.Opaque24
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerNameList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerNameExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.MaxFragmentLength
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.MaxFragmentLengthExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ClientCertificateURLExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TrustedAuthority
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TrustedAuthorities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TrustedCAKeysExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TruncatedHMACExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.OCSPStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.WiresharkOCSPStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ScapyOCSPStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.WiresharkCertificateStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ScapyCertificateStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.OCSPResponseList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.WiresharkCertificateStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.StatusRequestExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.UserMappingTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.UserMappingExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.AuthzDataFormats
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ClientAuthzExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerAuthzExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateTypeSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ScapyCertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertTypeExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.NamedGroupList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SupportedGroupsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECPointFormatList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECPointFormatsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SRPIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SRPExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SignatureSchemeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SignatureAlgorithmsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.UseSRTPData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.UseSRTPExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.HeartbeatMode
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.HeartbeatExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ProtocolNameList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ALPNExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateStatusRequestItemV2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateStatusRequestListV2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.StatusRequestV2Extension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SignedCertificateTimestampList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SignedCertificateTimestampExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ClientCertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ClientCertificateTypeSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ClientCertificateTypeExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerCertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerCertificateTypeSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerCertificateTypeExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.Padding
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PaddingExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.EncryptThenMACExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ExtendedMainSecretExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TokenBindingParameters
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TokenBindingExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CachedObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CachedInformationClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CachedInformationServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CachedInfoExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLSLTSExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateCompressionAlgorithms
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CompressCertificateExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.RecordSizeLimit
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.RecordSizeLimitExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PwdName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PwdProtectExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PwdClearExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PasswordSalt
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PasswordSaltExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PinningTicketClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PinningTicketServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TicketPinningExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLSCertWithExternPSKExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.DelegatedCredential
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.DelegatedCredentialExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SessionTicket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SessionTicketExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPContextAccess
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPMboxAlternativeCipherSuite
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPMiddleboxInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPResumedMiddleboxInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPMiddleboxList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPContextDescription
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPHandshakeID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPProxyingExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPDelegateToken
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLMSPDelegateExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SupportedEKTCiphers
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SelectedEKTCipher
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SupportedEKTCiphersExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PskIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.OfferedPsks
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PreSharedKeyServerHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PreSharedKeyExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.EarlyDataNewSessionTicket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.EarlyDataExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SupportedVersionsClientHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SupportedVersionsServerHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SupportedVersionsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.Cookie
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CookieExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PskKeyExchangeModes
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PskKeyExchangeModesExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateAuthorities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.CertificateAuthoritiesExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.OIDFilter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.OIDFilterExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.OIDFiltersExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.PostHandshakeAuthExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SignatureAlgorithmsCertExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.KeyShareEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.KeyShareClientHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.KeyShareHelloRetryRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.KeyShareServerHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.KeyShareExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TransItemList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TransparencyInfoExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ConnectionId
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ConnectionIdExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ExternalIdentityHash
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ExternalIdHashExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ExternalSessionId
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ExternalSessionIdExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ClientTicketRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ServerTicketRequestHint
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TicketRequestExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.DnssecChainClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.DnssecChainServer
   :members:
   :show-inheritance:

   .. note:: :rfc:`9102#section-2.3` leads the chain with its length and the :rfc:`9102#appendix-A.1` vector does not;
      the chain reads as led by it where those two octets give the length of the rest, and as bare otherwise.

.. autoclass:: pcapkit.protocols.application.ssl.schema.DnssecChainExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SupportedSeqNumEncAlgs
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SelectedSeqNumEncAlg
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.SequenceNumberEncryptionAlgorithmsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.RRCExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.FlagExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TLSFlagsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ClientName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.DaneClientIdExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.RequestedTrustAnchorList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.AvailableTrustAnchorList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.TrustAnchorsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.OuterExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHOuterExtensionsExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.HpkeSymmetricCipherSuite
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHClientHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHHelloRetryRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHConfigExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHConfigContents
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHConfig
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHEncryptedExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.ECHExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.RenegotiationInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.schema.RenegotiationInfoExtension
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.ssl.data

.. autoclass:: pcapkit.protocols.application.ssl.data.Handshake
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerShareTail
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.HandshakeBody
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ClientHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.EncryptedExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.HelloRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.HelloVerifyRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.NewSessionTicket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.NewSessionTicket13
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.EndOfEarlyData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.RequestConnectionId
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.NewConnectionId
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Certificate
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Certificate13
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerDHParams
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerECDHParams
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerKeyExchange
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateRequest13
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerHelloDone
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateVerify
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ClientKeyExchange
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Finished
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.KeyUpdate
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ClientCertificateRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.URLAndHash
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateURL
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SupplementalDataEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SupplementalData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CompressedCertificate
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.EKTKey
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Extension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ExtensionData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerNameList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.NamedGroupList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SignatureSchemeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ProtocolNameList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SupportedVersionsClientHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SupportedVersionsServerHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.KeyShareClientHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.KeyShareHelloRetryRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.KeyShareServerHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.KeyShareEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ConnectionId
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Empty
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.OCSPStatusRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.OCSPResponseList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateStatusRequestItemV2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateStatusRequestListV2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECPointFormatList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SignedCertificateTimestampList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Padding
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateCompressionAlgorithms
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.RecordSizeLimit
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SessionTicket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.OfferedPsks
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.PskIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.PreSharedKeyServerHello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.EarlyDataNewSessionTicket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Cookie
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.PskKeyExchangeModes
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECHClientHelloOuter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECHClientHelloInner
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECHHelloRetryRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECHEncryptedExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECHConfig
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECHConfigContents
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.HpkeKeyConfig
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.HpkeSymmetricCipherSuite
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ECHConfigExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.RenegotiationInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.MaxFragmentLength
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TrustedAuthority
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TrustedAuthorities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.UserMappingTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.AuthzDataFormats
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateTypeSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ScapyCertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SRPIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.UseSRTPData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.HeartbeatMode
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ClientCertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ClientCertificateTypeSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerCertificateTypeList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerCertificateTypeSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TokenBindingParameters
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CachedObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CachedInformationClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CachedInformationServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.PwdName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.PasswordSalt
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.PinningTicketClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.PinningTicketServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Credential
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.DelegatedCredential
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPContextAccess
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPMboxAlternativeCipherSuite
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPMiddleboxInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPContextDescription
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPHandshakeID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TLMSPDelegateToken
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SupportedEKTCiphers
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SelectedEKTCipher
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.CertificateAuthorities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.OIDFilter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.OIDFilterExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.TransItemList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ExternalIdentityHash
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ExternalSessionId
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ClientTicketRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ServerTicketRequestHint
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.DnssecChainClient
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.DnssecChainServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SupportedSeqNumEncAlgs
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.SelectedSeqNumEncAlg
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.FlagExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ClientName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.RequestedTrustAnchorList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.AvailableTrustAnchorList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.OuterExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.Alert
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ChangeCipherSpec
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.HeartbeatMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.RecordNumber
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssl.data.ACK
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.ssl.const

.. versionadded:: 1.7.0

.. autodata:: pcapkit.protocols.application.ssl.const.TLS13_VERSION

.. autodata:: pcapkit.protocols.application.ssl.const.DTLS13_VERSION

.. autodata:: pcapkit.protocols.application.ssl.const._HRR_RANDOM
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.ssl.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ssl.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Transport_Layer_Security
