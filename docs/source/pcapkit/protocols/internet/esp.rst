ESP - Encapsulating Security Payload
====================================

.. module:: pcapkit.protocols.internet.esp
.. module:: pcapkit.protocols.internet.esp.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.internet.esp._CRYPTO``,
   ``pcapkit.protocols.internet.esp.load_cryptography``,
   ``pcapkit.protocols.internet.esp._resolve``,
   ``pcapkit.protocols.internet.esp.CipherSuite``,
   ``pcapkit.protocols.internet.esp.IntegritySuite``,
   ``pcapkit.protocols.internet.esp.CIPHER_SUITES``,
   ``pcapkit.protocols.internet.esp.INTEGRITY_SUITES``,
   ``pcapkit.protocols.internet.esp.ESPStatus``,
   ``pcapkit.protocols.internet.esp.SecurityAssociation`` and
   ``pcapkit.protocols.internet.esp.ESPContext``, with no alias: they are in this
   module, and :mod:`pcapkit.protocols.internet.esp` exports the protocol class alone.
   ``pcapkit.protocols.internet.esp.Cipher`` and
   ``pcapkit.protocols.internet.esp.Integrity``, which it re-exported, with no alias:
   use :class:`pcapkit.const.esp.cipher.Cipher` and
   :class:`pcapkit.const.esp.integrity.Integrity` instead (:issue:`2534`).

.. versionremoved:: 1.11.0

   ``pcapkit.protocols.internet.esp.protocol.IntegritySuite``,
   ``pcapkit.protocols.internet.esp.protocol.INTEGRITY_SUITES`` and
   ``pcapkit.protocols.internet.esp.protocol._resolve``, now
   :class:`pcapkit.corekit.ipsec.IntegritySuite`,
   :data:`pcapkit.corekit.ipsec.INTEGRITY_SUITES` and
   :func:`pcapkit.corekit.ipsec.resolve_transform`, which AH reads too
   (:issue:`2965`).

:mod:`pcapkit.protocols.internet.esp.protocol` contains
:class:`~pcapkit.protocols.internet.esp.protocol.ESP`, the extractor for
Encapsulating Security Payload (ESP) [*]_, and the security association,
algorithm and status types below. The ESP structure:

======= ========= ===================== ==============================================
Octets      Bits        Name                    Description
======= ========= ===================== ==============================================
  0           0   ``esp.spi``             Security Parameters Index (SPI)
  4          32   ``esp.seq``             Sequence Number
  8          64   ``esp.payload_data``    Payload Data (variable, encrypted)
  ?           ?   ``esp.padding``         Padding (0-255 bytes, encrypted)
  ?           ?   ``esp.pad_len``         Pad Length (encrypted)
  ?           ?   ``esp.next``            Next Header (encrypted)
  ?           ?   ``esp.icv``             Integrity Check Value (ICV, variable)
======= ========= ===================== ==============================================

ESP is **not** self describing: :rfc:`4303` puts ``Pad Length`` and ``Next Header``
*inside* the ciphertext, and leaves the ``Integrity Check Value``'s length to the
Security Association (SA), negotiated out of band. So:

* **Without** SA context, :class:`~pcapkit.protocols.internet.esp.protocol.ESP`
  parses the ``SPI`` and ``Sequence Number`` and reports the rest as an opaque
  encrypted payload, saying so through
  :attr:`esp.status <pcapkit.protocols.internet.esp.data.ESP.status>`. It
  neither guesses at the trailer nor raises.
* **With** SA context, it splits off the ICV, verifies integrity, decrypts,
  strips the padding by ``Pad Length``, and dispatches the plaintext on
  ``Next Header`` -- so an ESP-tunnelled TCP segment decodes as TCP.

.. versionadded:: 1.5.0

.. autoclass:: pcapkit.protocols.internet.esp.protocol.ESP
   :no-members:
   :show-inheritance:

   .. autoattribute:: _ipv6_aligned

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: protocol
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: id
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _make_opaque
   .. automethod:: _read_trailer
   .. automethod:: _payload_bytes

Security Associations
---------------------

SA context is supplied through the protocol-keyed context channel of
:mod:`pcapkit.corekit.context`:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.internet.esp.protocol import (Cipher, ESPContext, Integrity,
                                               SecurityAssociation)

   sa = SecurityAssociation(
       spi=0x4321,
       encryption=Cipher.AES_CBC,
       encryption_key=bytes.fromhex('90d382b410eeba7ad938c46cec1a82bf'),
       integrity=Integrity.HMAC_SHA2_256_128,
       integrity_key=bytes.fromhex('00' * 32),
       destination='192.168.123.100',   # optional, disambiguates several tunnels
   )
   extraction = pcapkit.extract('esp.pcap', context=ESPContext(sa))

.. autoclass:: pcapkit.protocols.internet.esp.protocol.SecurityAssociation
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: encryption_key
   .. autoproperty:: salt
   .. autoproperty:: integrity_key
   .. autoproperty:: icv_length
   .. autoproperty:: authenticated
   .. autoproperty:: seq

   .. rubric:: Methods

   .. automethod:: matches
   .. automethod:: unavailable
   .. automethod:: extend
   .. automethod:: advance
   .. automethod:: compute_icv
   .. automethod:: decrypt
   .. automethod:: encrypt

   .. rubric:: Data Models

   .. automethod:: __repr__

   .. rubric:: Utilities

   .. automethod:: _split_key
   .. automethod:: _missing
   .. automethod:: _missing_cryptography
   .. automethod:: _cryptography
   .. automethod:: _gostcrypto
   .. automethod:: _gostcrypto_on_graalpy
   .. automethod:: _split_seq
   .. automethod:: _aead_inputs
   .. automethod:: _cipher
   .. automethod:: _block
   .. automethod:: _seal
   .. automethod:: _open

.. autoclass:: pcapkit.protocols.internet.esp.protocol.ESPContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: associations

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: register
   .. automethod:: match
   .. automethod:: first_valid
   .. automethod:: mark_valid

   .. rubric:: Data Models

   .. automethod:: __repr__

Extended Sequence Numbers
-------------------------

An SA with ``esn=True`` uses the 64-bit sequence numbers of :rfc:`4303` §2.2.1,
whose high-order 32 bits are never transmitted yet enter the ICV (§3.3.2.1), every
combined mode suite's associated data and the implicit IV of :rfc:`8750`.
:class:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation` infers them
as a receiver does, by Appendix A2.2, from the highest sequence number it has
authenticated,
:attr:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation.seq`, which
each authentic packet advances (Appendix A2.1).
:attr:`esp.esn <pcapkit.protocols.internet.esp.data.ESP.esn>` reports the number
each packet was processed under, and
:meth:`ESP.make <pcapkit.protocols.internet.esp.protocol.ESP.make>` takes it as
``esn``. A capture that starts after the SA was established needs ``seq`` set to
the receiver's ``T`` at its start:

.. code-block:: python

   sa = SecurityAssociation(
       spi=0x4321,
       encryption=Cipher.AES_GCM_16,
       encryption_key=bytes.fromhex('4c80cdefbb5d10da906ac73c3613a634'   # key
                                    '2e443b68'),                         # salt
       esn=True,
       seq=0x0000000500000040,   # T: high-order bits 5, low-order 0x40
   )

With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, the high-order
bits are the SA's ``seqh`` instead, Wireshark's "ESN High Bits", moved by at most
one subspace against the first packet under the same SPI to authenticate
(:meth:`ESPContext.first_valid
<pcapkit.protocols.internet.esp.protocol.ESPContext.first_valid>`), as
``dissect_esp`` in Wireshark's :file:`epan/dissectors/packet-ipsec.c` moves them
(:issue:`3229`, :ref:`mimic-mode-esp`). The implicit IV of ``ENCR_AES_GCM_16_IIV`` and
``ENCR_CHACHA20_POLY1305_IIV`` then leaves them out, zero-extending the low-order
32 bits as ``dissect_esp`` builds the nonce, on read and on build (:issue:`3253`).
``ENCR_AES_CCM_8_IIV`` keeps :rfc:`8750`'s, since Wireshark has no AES-CCM
transform.

With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, the high-order bits
are the SA's ``seqh`` as is, on read and for a construction given no ``esn``, as
``SecurityAssociation._decrypt_esp`` and ``_encrypt_esp`` in Scapy's
:file:`scapy/layers/ipsec.py` take their SA's ``esn`` (:issue:`3265`,
:ref:`mimic-mode-esp`).

Algorithm Registries
--------------------

ESP has no algorithm registry of its own -- IKEv2 negotiates an SA's
algorithms -- so :class:`Cipher <pcapkit.const.esp.cipher.Cipher>` and
:class:`Integrity <pcapkit.const.esp.integrity.Integrity>` are generated into
:mod:`pcapkit.const.esp` from the IKEv2 *transform ID* sub-registries, and
re-exported from this module. They enumerate everything **IANA has
registered**: 3DES, AES-CTR, the AES-CCM and Camellia families,
ChaCha20-Poly1305, the implicit IV variants of :rfc:`8750`, the :rfc:`9227`
MGM suites, and the transforms long since deprecated.

Each also carries a transform's prefix-stripped spelling as an alias, as ESP
and :rfc:`8221` name the algorithms, so
:attr:`Cipher.AES_CBC <pcapkit.const.esp.cipher.Cipher.AES_CBC>` and
:attr:`Cipher.ENCR_AES_CBC <pcapkit.const.esp.cipher.Cipher.ENCR_AES_CBC>`
are one member. The registry spells "no integrity algorithm" ``NONE``, not
``AUTH_NONE``, and :attr:`Integrity.NONE
<pcapkit.const.esp.integrity.Integrity.NONE>` follows it.

.. _esp-algorithm-support:

Algorithm Support
-----------------

**Registration is not support.** A member of either enumeration says only that
IANA assigned the transform an ID; what :mod:`pcapkit` can apply is the separate
:data:`~pcapkit.protocols.internet.esp.protocol.CIPHER_SUITES` and
:data:`~pcapkit.corekit.ipsec.INTEGRITY_SUITES` tables, and
:meth:`CipherSuite.get <pcapkit.protocols.internet.esp.protocol.CipherSuite.get>` /
:meth:`IntegritySuite.get <pcapkit.corekit.ipsec.IntegritySuite.get>`
refuse anything outside them rather than half-working:

.. code-block:: python

   >>> Cipher.get('ENCR_3DES')          # registered, so the enum has it
   <Cipher.ENCR_3DES: 3>
   >>> CipherSuite.get('ENCR_3DES')     # but ESP cannot apply it
   Traceback (most recent call last):
     ...
   pcapkit.utilities.exceptions.ProtocolError: ESP: unsupported encryption
   algorithm: 'ENCR_3DES'; pcapkit implements ENCR_NULL, ENCR_AES_CBC,
   ENCR_AES_CTR, ENCR_AES_CCM_8, ENCR_AES_CCM_12, ENCR_AES_CCM_16,
   ENCR_AES_GCM_8, ENCR_AES_GCM_12, ENCR_AES_GCM_16, ENCR_NULL_AUTH_AES_GMAC,
   ENCR_CAMELLIA_CBC, ENCR_CAMELLIA_CTR, ENCR_CAMELLIA_CCM_8,
   ENCR_CAMELLIA_CCM_12, ENCR_CAMELLIA_CCM_16, ENCR_CHACHA20_POLY1305,
   ENCR_AES_CCM_8_IIV, ENCR_AES_GCM_16_IIV, ENCR_CHACHA20_POLY1305_IIV,
   ENCR_KUZNYECHIK_MGM_KTREE, ENCR_MAGMA_MGM_KTREE,
   ENCR_KUZNYECHIK_MGM_MAC_KTREE, ENCR_MAGMA_MGM_MAC_KTREE

A suite marked ``requires_cryptography`` below needs the optional
|cryptography|_ dependency, and one marked ``requires_gostcrypto`` the optional
``gostcrypto``; ``pip install pypcapkit[crypto]`` installs both. :mod:`pcapkit`
works without them; an SA naming such a suite then warns and leaves its payloads
opaque.

The tables below are the authority on what an SA may name: the rows marked ✅ are
exactly the keys of
:data:`~pcapkit.protocols.internet.esp.protocol.CIPHER_SUITES`, a ❌ row's note
says why, and everything else the registry lists is enumerated and rejected. A
mode |cryptography|_ lacks runs in-tree on a block cipher it has: Camellia-CTR and
Camellia-CCM on Camellia-ECB, and ``AUTH_AES_XCBC_96`` on AES-ECB. The
:rfc:`9227` suites run :rfc:`9058`'s MGM and their key tree in-tree, on
``gostcrypto``'s Kuznyechik, Magma and HMAC-Streebog. On GraalPy those suites are
unsupported, because ``gostcrypto``'s HMAC-Streebog computes wrongly there (see
:meth:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation._gostcrypto_on_graalpy`).

================================= =================== ============ ===================================================
Encryption                        :rfc:`8221` status  Implemented  Notes
================================= =================== ============ ===================================================
``ENCR_NULL``                     MUST                ✅           :rfc:`2410`; needs no |cryptography|_
``ENCR_AES_CBC``                  MUST                ✅           :rfc:`3602`; 128/192/256-bit keys
``ENCR_AES_GCM_16``               MUST                ✅           :rfc:`4106`; 8-octet explicit IV
``ENCR_AES_GCM_8``                --                  ✅           :rfc:`4106`, 8-octet ICV
``ENCR_AES_GCM_12``               --                  ✅           :rfc:`4106`, 12-octet ICV
``ENCR_AES_CCM_8``                SHOULD              ✅           :rfc:`4309`; 3-octet salt
``ENCR_AES_CCM_12``               --                  ✅           :rfc:`4309`, 12-octet ICV
``ENCR_AES_CCM_16``               --                  ✅           :rfc:`4309`, 16-octet ICV
``ENCR_CHACHA20_POLY1305``        SHOULD              ✅           :rfc:`7634`; 256-bit key
``ENCR_AES_CTR``                  --                  ✅           :rfc:`3686`; needs an integrity algorithm
``ENCR_NULL_AUTH_AES_GMAC``       --                  ✅           :rfc:`4543`; authenticates, never encrypts
``ENCR_CAMELLIA_CBC``             --                  ✅           :rfc:`5529`; 128/192/256-bit keys
``ENCR_CAMELLIA_CTR``             --                  ✅           :rfc:`5529`; needs an integrity algorithm
``ENCR_CAMELLIA_CCM_8``           --                  ✅           :rfc:`5529`; 3-octet salt
``ENCR_CAMELLIA_CCM_12``          --                  ✅           :rfc:`5529`, 12-octet ICV
``ENCR_CAMELLIA_CCM_16``          --                  ✅           :rfc:`5529`, 16-octet ICV
``ENCR_AES_GCM_16_IIV``           --                  ✅           :rfc:`8750`; IV from the sequence number
``ENCR_AES_CCM_8_IIV``            --                  ✅           :rfc:`8750`; IV from the sequence number
``ENCR_CHACHA20_POLY1305_IIV``    --                  ✅           :rfc:`8750`; IV from the sequence number
``ENCR_KUZNYECHIK_MGM_KTREE``     --                  ✅           :rfc:`9227`; needs ``gostcrypto``
``ENCR_MAGMA_MGM_KTREE``          --                  ✅           :rfc:`9227`; needs ``gostcrypto``
``ENCR_KUZNYECHIK_MGM_MAC_KTREE`` --                  ✅           :rfc:`9227`; authenticates, never encrypts
``ENCR_MAGMA_MGM_MAC_KTREE``      --                  ✅           :rfc:`9227`; authenticates, never encrypts
``ENCR_3DES``                     SHOULD NOT          ❌           registered, deliberately omitted
DES, Blowfish, 3IDEA              MUST NOT            ❌           registered, deliberately omitted
================================= =================== ============ ===================================================

"DES, Blowfish, 3IDEA" above covers ``ENCR_DES``, ``ENCR_DES_IV64``,
``ENCR_DES_IV32``, ``ENCR_BLOWFISH`` and ``ENCR_3IDEA``.

Likewise, the rows marked ✅ below are exactly the keys of
:data:`~pcapkit.corekit.ipsec.INTEGRITY_SUITES`, which AH shares:

============================ =================== ============ ===================================================
Integrity                    :rfc:`8221` status   Implemented  Notes
============================ =================== ============ ===================================================
``NONE``                     MUST (AEAD only)    ✅           for AEAD suites
``AUTH_HMAC_SHA2_256_128``   MUST                ✅           :rfc:`4868`
``AUTH_HMAC_SHA2_512_256``   SHOULD              ✅           :rfc:`4868`
``AUTH_HMAC_SHA2_384_192``   --                  ✅           :rfc:`4868`
``AUTH_HMAC_SHA1_96``        MUST-               ✅           :rfc:`2404`; still widely captured
``AUTH_AES_CMAC_96``         --                  ✅           :rfc:`4494`; 128-bit key
``AUTH_AES_XCBC_96``         SHOULD / MAY        ✅           :rfc:`3566`; 128-bit key
``AUTH_AES_128_GMAC``        MAY                 ✅           :rfc:`4543`; AH only (§5.3)
``AUTH_AES_192_GMAC``        --                  ✅           :rfc:`4543`; AH only (§5.3)
``AUTH_AES_256_GMAC``        MAY                 ✅           :rfc:`4543`; AH only (§5.3)
MD5, DES-MAC, KPDK-MD5       MUST NOT            ❌           registered, deliberately omitted
============================ =================== ============ ===================================================

:class:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation` refuses the
``AUTH_AES_*_GMAC`` transforms, which :rfc:`4543` §5.3 keeps to AH; ESP's GMAC is
the combined mode ``ENCR_NULL_AUTH_AES_GMAC``. "MD5, DES-MAC, KPDK-MD5" covers
``AUTH_HMAC_MD5_96``, ``AUTH_HMAC_MD5_128``, ``AUTH_DES_MAC`` and ``AUTH_KPDK_MD5``.

The implemented suites' parameters, as
:data:`~pcapkit.protocols.internet.esp.protocol.CIPHER_SUITES` and
:data:`~pcapkit.corekit.ipsec.INTEGRITY_SUITES` record them, with
lengths and sizes in octets:

================================= =========== ============= =============== ============== ============== ============= =============== ========================= =======================
Encryption                        ``is_aead`` ``iv_length`` ``implicit_iv`` ``block_size`` ``icv_length`` ``key_sizes`` ``salt_length`` ``requires_cryptography`` ``requires_gostcrypto``
================================= =========== ============= =============== ============== ============== ============= =============== ========================= =======================
``ENCR_NULL``                     no          0             no              1              0              0             0               no                        no
``ENCR_AES_CBC``                  no          16            no              16             0              16, 24, 32    0               yes                       no
``ENCR_AES_CTR``                  no          8             no              1              0              16, 24, 32    4               yes                       no
``ENCR_AES_CCM_8``                yes         8             no              1              8              16, 24, 32    3               yes                       no
``ENCR_AES_CCM_12``               yes         8             no              1              12             16, 24, 32    3               yes                       no
``ENCR_AES_CCM_16``               yes         8             no              1              16             16, 24, 32    3               yes                       no
``ENCR_AES_GCM_8``                yes         8             no              1              8              16, 24, 32    4               yes                       no
``ENCR_AES_GCM_12``               yes         8             no              1              12             16, 24, 32    4               yes                       no
``ENCR_AES_GCM_16``               yes         8             no              1              16             16, 24, 32    4               yes                       no
``ENCR_NULL_AUTH_AES_GMAC``       yes         8             no              1              16             16, 24, 32    4               yes                       no
``ENCR_CAMELLIA_CBC``             no          16            no              16             0              16, 24, 32    0               yes                       no
``ENCR_CAMELLIA_CTR``             no          8             no              1              0              16, 24, 32    4               yes                       no
``ENCR_CAMELLIA_CCM_8``           yes         8             no              1              8              16, 24, 32    3               yes                       no
``ENCR_CAMELLIA_CCM_12``          yes         8             no              1              12             16, 24, 32    3               yes                       no
``ENCR_CAMELLIA_CCM_16``          yes         8             no              1              16             16, 24, 32    3               yes                       no
``ENCR_CHACHA20_POLY1305``        yes         8             no              1              16             32            4               yes                       no
``ENCR_AES_CCM_8_IIV``            yes         0             yes             1              8              16, 24, 32    3               yes                       no
``ENCR_AES_GCM_16_IIV``           yes         0             yes             1              16             16, 24, 32    4               yes                       no
``ENCR_CHACHA20_POLY1305_IIV``    yes         0             yes             1              16             32            4               yes                       no
``ENCR_KUZNYECHIK_MGM_KTREE``     yes         8             no              1              12             32            12              no                        yes
``ENCR_MAGMA_MGM_KTREE``          yes         8             no              1              8              32            4               no                        yes
``ENCR_KUZNYECHIK_MGM_MAC_KTREE`` yes         8             no              1              12             32            12              no                        yes
``ENCR_MAGMA_MGM_MAC_KTREE``      yes         8             no              1              8              32            4               no                        yes
================================= =========== ============= =============== ============== ============== ============= =============== ========================= =======================

========================== ============ ============ ============== ============ ========================= ============= ===============
Integrity                  ``mac``      ``digest``   ``icv_length`` ``key_size`` ``requires_cryptography`` ``iv_length`` ``salt_length``
========================== ============ ============ ============== ============ ========================= ============= ===============
``NONE``                   :data:`None` :data:`None` 0              0            no                        0             0
``AUTH_HMAC_SHA1_96``      ``hmac``     ``sha1``     12             20           no                        0             0
``AUTH_AES_XCBC_96``       ``xcbc``     :data:`None` 12             16           yes                       0             0
``AUTH_AES_CMAC_96``       ``cmac``     :data:`None` 12             16           yes                       0             0
``AUTH_AES_128_GMAC``      ``gmac``     :data:`None` 16             16           yes                       8             4
``AUTH_AES_192_GMAC``      ``gmac``     :data:`None` 16             24           yes                       8             4
``AUTH_AES_256_GMAC``      ``gmac``     :data:`None` 16             32           yes                       8             4
``AUTH_HMAC_SHA2_256_128`` ``hmac``     ``sha256``   16             32           no                        0             0
``AUTH_HMAC_SHA2_384_192`` ``hmac``     ``sha384``   24             48           no                        0             0
``AUTH_HMAC_SHA2_512_256`` ``hmac``     ``sha512``   32             64           no                        0             0
========================== ============ ============ ============== ============ ========================= ============= ===============

.. autoclass:: pcapkit.protocols.internet.esp.protocol.CipherSuite
   :members:
   :undoc-members:
   :show-inheritance:

.. autodata:: pcapkit.protocols.internet.esp.protocol.CIPHER_SUITES
   :no-value:

Known Limitations
-----------------

* **An ESN is inferred, never re-synchronised.** :rfc:`4303` Appendix A3's
  retries for a receiver that lost ``2**32`` packets are not made, so an SA whose
  ``seq`` is too far from a capture's sequence numbers fails their integrity
  checks *cleanly*.
* **Traffic Flow Confidentiality (TFC) padding (§2.7) is not detected.** It
  cannot be told from real payload without the inner protocol's own length
  field, so the next layer gets it as plaintext.
* Re-parsing a capture with the same context starts from the shared SA's advanced
  ``T``, so a second pass can infer other high-order bits and fail authentication.
* **Anti-replay is not performed.** :mod:`pcapkit` is an analyser, not a
  receiver; the sequence number is reported, never checked, and an SA tracks the
  window's upper edge only to infer an ESN.
* An ICV failure is reported rather than raised, so one bad packet does not
  abort a capture.

Processing Status
-----------------

Where in :meth:`ESP.read <pcapkit.protocols.internet.esp.protocol.ESP.read>` each
status is set:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 20
   ---
   flowchart TD
       accTitle: ESP Processing Status
       accDescr {
           Flowchart: ESP.read takes the SPI, the sequence number and the rest as
           payload. With no ESPContext SA matching the SPI and outer destination the
           status is NO_SA, kept opaque with no warning, and with one the full sequence
           number is make's seq if constructed, else association.extend's, and a payload
           shorter than the SA's ICV is TRUNCATED. Otherwise the ICV is split off, and
           the status is UNSUPPORTED, the ICV still reported, where
           association.unavailable() gives a reason, such as cryptography not installed,
           AUTH_FAILED where a separate integrity algorithm's compute_icv differs from
           the ICV, or where association.decrypt meets a failing combined-mode tag, most
           likely a wrong key, as InvalidTag or a tag pcapkit checks itself,
           DECRYPT_FAILED where it raises ProtocolError or _read_trailer finds the
           trailer not self-consistent, and else DECRYPTED, the plaintext dispatched on
           Next Header.
       }

       R["ESP.read: SPI,<br/>sequence number,<br/>the rest as payload"] --> M
       M{"an ESPContext SA<br/>matching the SPI and<br/>outer destination?"}
       M -->|yes| X["the full sequence<br/>number: make's seq<br/>if constructed, else<br/>association.extend"]
       M -->|no| NOSA["NO_SA: kept opaque,<br/>no warning"]
       X --> T{"payload shorter<br/>than the SA's ICV?"}
       T -->|no| SPLIT["split off the ICV"]
       T -->|yes| TR["TRUNCATED"]
       SPLIT --> U{"association.unavailable()<br/>gives a reason?<br/>e.g. cryptography<br/>not installed"}
       U -->|no| I{"a separate<br/>integrity<br/>algorithm?"}
       U -->|yes| UN["UNSUPPORTED:<br/>the ICV still reported"]
       I -->|"no, or the<br/>ICV verifies"| D["association.decrypt"]
       I -->|"yes, and compute_icv<br/>differs from the ICV"| AF["AUTH_FAILED"]
       D -->|plaintext| TRL{"_read_trailer:<br/>the trailer<br/>self-consistent?"}
       D -->|ProtocolError| DF["DECRYPT_FAILED"]
       D -->|"a combined-mode<br/>tag fails, most<br/>likely a wrong key:<br/>InvalidTag, or a tag<br/>pcapkit checks itself"| AF
       TRL -->|yes| OK["DECRYPTED"]
       TRL -->|no| DF
       OK --> NXT["plaintext dispatched<br/>on Next Header"]

       click R "esp.html#pcapkit.protocols.internet.esp.protocol.ESP.read"
       click M "esp.html#pcapkit.protocols.internet.esp.protocol.ESPContext.match"
       click X "esp.html#pcapkit.protocols.internet.esp.protocol.SecurityAssociation.extend"
       click U "esp.html#pcapkit.protocols.internet.esp.protocol.SecurityAssociation.unavailable"
       click D "esp.html#pcapkit.protocols.internet.esp.protocol.SecurityAssociation.decrypt"
       click TRL "esp.html#pcapkit.protocols.internet.esp.protocol.ESP._read_trailer"

``TRUNCATED`` is checked before ``UNSUPPORTED`` since the ICV length comes from the
SA, not from |cryptography|_, and every status but ``DECRYPTED`` is made by
:meth:`~pcapkit.protocols.internet.esp.protocol.ESP._make_opaque`. A verified ICV, or
a combined mode's tag, calls
:meth:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation.advance`.

With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, an
``ENCR_AES_GCM_16_IIV`` payload decrypts with no associated data and its tag
unchecked, as ``dissect_esp`` in Wireshark's
:file:`epan/dissectors/packet-ipsec.c` decrypts it under ``NULL`` authentication
(:issue:`3262`, :ref:`mimic-mode-esp`). Nothing then authenticates the packet, so it
advances nothing and its padding is held to ``strict``, while
:meth:`ESP.make <pcapkit.protocols.internet.esp.protocol.ESP.make>` still writes
the tag.

.. autoclass:: pcapkit.protocols.internet.esp.protocol.ESPStatus
   :members:
   :show-inheritance:

.. autofunction:: pcapkit.protocols.internet.esp.protocol.load_cryptography

.. autodata:: pcapkit.protocols.internet.esp.protocol._CRYPTO
   :no-value:

.. autofunction:: pcapkit.protocols.internet.esp.protocol.load_gostcrypto

.. autodata:: pcapkit.protocols.internet.esp.protocol._GOST
   :no-value:

.. _mimic-mode-esp:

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
   * - ESP, :meth:`SecurityAssociation.extend
       <pcapkit.protocols.internet.esp.protocol.SecurityAssociation.extend>`
     - unset
     - under Extended Sequence Numbers, a packet's high-order 32 bits are
       inferred from the highest sequence number the SA has authenticated
       (:rfc:`4303#appendix-A.2.2`)
   * -
     - ``wireshark``
     - they are the SA's ``seqh``, moved by at most one subspace against the
       first packet under the same SPI to authenticate, with a window of
       ``0x8000``, as ``dissect_esp`` moves an SA's "ESN High Bits"
       (:file:`dissectors/packet-ipsec.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT keeps no SA: ``ESP`` holds the SPI and the
       Sequence Number alone (:file:`dpkt/esp.py`)
   * -
     - ``scapy``
     - they are the SA's ``seqh`` as is, and :meth:`ESP.make
       <pcapkit.protocols.internet.esp.protocol.ESP.make>` takes them for an
       ``esn`` left out, as ``SecurityAssociation._decrypt_esp`` and
       ``_encrypt_esp`` take the SA's ``esn`` (:file:`scapy/layers/ipsec.py`)
   * - ESP, an implicit IV, :meth:`SecurityAssociation.decrypt
       <pcapkit.protocols.internet.esp.protocol.SecurityAssociation.decrypt>`
       and :meth:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation.encrypt`
     - unset
     - under Extended Sequence Numbers, it is the full 64-bit sequence number
       (:rfc:`8750#section-4`)
   * -
     - ``wireshark``
     - for ``ENCR_AES_GCM_16_IIV`` and ``ENCR_CHACHA20_POLY1305_IIV``, it is the
       low-order 32 bits, zero-extended, as ``dissect_esp`` builds their nonce
       (:file:`dissectors/packet-ipsec.c`); ``ENCR_AES_CCM_8_IIV`` is as unset,
       since Wireshark has no AES-CCM transform
   * -
     - ``dpkt``
     - as unset
   * -
     - ``scapy``
     - as unset
   * - ESP, the ``ENCR_AES_GCM_16_IIV`` tag, :meth:`SecurityAssociation.decrypt
       <pcapkit.protocols.internet.esp.protocol.SecurityAssociation.decrypt>`
     - unset
     - it is verified, over the SPI and the sequence number as associated data
       (:rfc:`8750#section-4`, :rfc:`4106#section-5`)
   * -
     - ``wireshark``
     - the payload decrypts with no associated data and its tag unchecked, so
       the packet authenticates nothing, as ``dissect_esp`` leaves this
       suite's ``icv_type`` unchecked under ``NULL`` authentication
       (:file:`dissectors/packet-ipsec.c`); a construction still writes the
       tag
   * -
     - ``dpkt``
     - as unset, since DPKT keeps no SA: ``ESP`` holds the SPI and the
       Sequence Number alone (:file:`dpkt/esp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no implicit IV transform: each AEAD entry of
       ``CRYPT_ALGOS`` reads an explicit IV (:file:`scapy/layers/ipsec.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.esp.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.internet.esp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.esp.schema.ESP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.internet.esp.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.internet.esp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.esp.data.ESP
   :members:
   :show-inheritance:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.esp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.esp.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IPsec
