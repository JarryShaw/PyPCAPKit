==============================================================================
:class:`~pcapkit.protocols.application.ssl.protocol.SSL` Constant Enumerations
==============================================================================

.. module:: pcapkit.const.tls

Shared by the record-layer implementations under
:class:`~pcapkit.protocols.application.ssl.protocol.SSL`:
:class:`~pcapkit.protocols.application.tls.protocol.TLS` (SSLv3 through TLS 1.3) and
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`.

.. list-table::

   * - :class:`TLS_ContentType <pcapkit.const.tls.content_type.ContentType>`
     - TLS/DTLS Content Types [*]_
   * - :class:`TLS_HandshakeType <pcapkit.const.tls.handshake_type.HandshakeType>`
     - TLS/DTLS HandshakeType [*]_
   * - :class:`TLS_ExtensionType <pcapkit.const.tls.extension_type.ExtensionType>`
     - TLS/DTLS ExtensionType Values [*]_
   * - :class:`TLS_ECPointFormat <pcapkit.const.tls.ec_point_format.ECPointFormat>`
     - TLS EC Point Formats [*]_
   * - :class:`TLS_CertificateStatusType <pcapkit.const.tls.certificate_status_type.CertificateStatusType>`
     - TLS Certificate Status Types [*]_
   * - :class:`TLS_PskKeyExchangeMode <pcapkit.const.tls.psk_key_exchange_mode.PskKeyExchangeMode>`
     - TLS PskKeyExchangeMode Values [*]_
   * - :class:`TLS_CertificateCompressionAlgorithm <pcapkit.const.tls.certificate_compression_algorithm.CertificateCompressionAlgorithm>`
     - TLS Certificate Compression Algorithm IDs [*]_
   * - :class:`TLS_HpkeKemId <pcapkit.const.tls.hpke_kem_id.HpkeKemId>`
     - HPKE KEM Identifiers [*]_
   * - :class:`TLS_HpkeKdfId <pcapkit.const.tls.hpke_kdf_id.HpkeKdfId>`
     - HPKE KDF Identifiers [*]_
   * - :class:`TLS_HpkeAeadId <pcapkit.const.tls.hpke_aead_id.HpkeAeadId>`
     - HPKE AEAD Identifiers [*]_
   * - :class:`TLS_SupplementalDataType <pcapkit.const.tls.supplemental_data_type.SupplementalDataType>`
     - TLS Supplemental Data Formats [*]_

.. versionadded:: 1.6.0

TLS/DTLS Content Types
======================

.. module:: pcapkit.const.tls.content_type

Generated from :class:`pcapkit.vendor.tls.content_type.ContentType`.

.. autoclass:: pcapkit.const.tls.content_type.ContentType
   :members:
   :undoc-members:
   :show-inheritance:

TLS/DTLS HandshakeType
======================

.. module:: pcapkit.const.tls.handshake_type

Generated from :class:`pcapkit.vendor.tls.handshake_type.HandshakeType`, including
the DTLS-only messages :rfc:`9147#section-5.2` adds to the registry.

.. autoclass:: pcapkit.const.tls.handshake_type.HandshakeType
   :members:
   :undoc-members:
   :show-inheritance:

TLS/DTLS ExtensionType Values
=============================

.. module:: pcapkit.const.tls.extension_type

Generated from :class:`pcapkit.vendor.tls.extension_type.ExtensionType`.

.. autoclass:: pcapkit.const.tls.extension_type.ExtensionType
   :members:
   :undoc-members:
   :show-inheritance:

TLS EC Point Formats
====================

.. module:: pcapkit.const.tls.ec_point_format

Generated from :class:`pcapkit.vendor.tls.ec_point_format.ECPointFormat`.

.. autoclass:: pcapkit.const.tls.ec_point_format.ECPointFormat
   :members:
   :undoc-members:
   :show-inheritance:

TLS Certificate Status Types
============================

.. module:: pcapkit.const.tls.certificate_status_type

Generated from :class:`pcapkit.vendor.tls.certificate_status_type.CertificateStatusType`.

.. autoclass:: pcapkit.const.tls.certificate_status_type.CertificateStatusType
   :members:
   :undoc-members:
   :show-inheritance:

TLS PskKeyExchangeMode Values
=============================

.. module:: pcapkit.const.tls.psk_key_exchange_mode

Generated from :class:`pcapkit.vendor.tls.psk_key_exchange_mode.PskKeyExchangeMode`.

.. autoclass:: pcapkit.const.tls.psk_key_exchange_mode.PskKeyExchangeMode
   :members:
   :undoc-members:
   :show-inheritance:

TLS Certificate Compression Algorithm IDs
=========================================

.. module:: pcapkit.const.tls.certificate_compression_algorithm

Generated from :class:`pcapkit.vendor.tls.certificate_compression_algorithm.CertificateCompressionAlgorithm`.

.. autoclass:: pcapkit.const.tls.certificate_compression_algorithm.CertificateCompressionAlgorithm
   :members:
   :undoc-members:
   :show-inheritance:

HPKE KEM Identifiers
====================

.. module:: pcapkit.const.tls.hpke_kem_id

Generated from :class:`pcapkit.vendor.tls.hpke_kem_id.HpkeKemId`.

.. autoclass:: pcapkit.const.tls.hpke_kem_id.HpkeKemId
   :members:
   :undoc-members:
   :show-inheritance:

HPKE KDF Identifiers
====================

.. module:: pcapkit.const.tls.hpke_kdf_id

Generated from :class:`pcapkit.vendor.tls.hpke_kdf_id.HpkeKdfId`.

.. autoclass:: pcapkit.const.tls.hpke_kdf_id.HpkeKdfId
   :members:
   :undoc-members:
   :show-inheritance:

HPKE AEAD Identifiers
=====================

.. module:: pcapkit.const.tls.hpke_aead_id

Generated from :class:`pcapkit.vendor.tls.hpke_aead_id.HpkeAeadId`.

.. autoclass:: pcapkit.const.tls.hpke_aead_id.HpkeAeadId
   :members:
   :undoc-members:
   :show-inheritance:

TLS Supplemental Data Formats
=============================

.. module:: pcapkit.const.tls.supplemental_data_type

.. versionadded:: 1.11.0

Generated from :class:`pcapkit.vendor.tls.supplemental_data_type.SupplementalDataType`.

.. autoclass:: pcapkit.const.tls.supplemental_data_type.SupplementalDataType
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-5
.. [*] https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-7
.. [*] https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#tls-extensiontype-values-1
.. [*] https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-9
.. [*] https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#certificate-status
.. [*] https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-pskkeyexchangemode
.. [*] https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#tls-certificate-compression-algorithm-ids
.. [*] https://www.iana.org/assignments/hpke/hpke.xhtml#hpke-kem-ids
.. [*] https://www.iana.org/assignments/hpke/hpke.xhtml#hpke-kdf-ids
.. [*] https://www.iana.org/assignments/hpke/hpke.xhtml#hpke-aead-ids
.. [*] https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-12
