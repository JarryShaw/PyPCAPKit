BER Encoding Size
=================

.. module:: pcapkit.corekit.schema.der

:mod:`pcapkit.corekit.schema.der` sizes a BER encoding (ITU-T X.690), and tells
the lengths DER bars, for the CGA Parameters public key ICMPv6 and the Mobility
Header both read [:rfc:`3972#section-3`], and for ICMPv6's certificates and trust
anchor names, and checks such a key's shape (:issue:`4156`).

.. versionadded:: 1.13.0

.. autofunction:: pcapkit.corekit.schema.der.der_size

.. autofunction:: pcapkit.corekit.schema.der.spki_shaped

.. autodata:: pcapkit.corekit.schema.der.EMPTY_SPKI
