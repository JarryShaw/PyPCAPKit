Cyclic Redundancy Checks
========================

.. module:: pcapkit.corekit.checksum.crc

:mod:`pcapkit.corekit.checksum.crc` contains the cyclic redundancy checks the
protocols compute and verify: the CRC-16 of the CALIPSO option, which HOPOPT and
IPv6-Opts share (:rfc:`5570#section-5.1.7`), the 16-bit FCS of :rfc:`1662`
Appendix C, and the functions that compute and verify the option's Checksum
field with it (:issue:`2970`). Parsing verifies the checksum only if
:data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on, and records the outcome
as the option's ``checksum_status``, a
:class:`~pcapkit.corekit.checksum.internet.ChecksumStatus`; construction computes
one left out unless :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is off. A
mismatch warns with a :exc:`~pcapkit.utilities.warnings.ChecksumWarning`.

The CRC covers the whole option, its Option Type and Opt Data Len included, with
the Checksum zeroed, and the field holds it least significant octet first, as
:rfc:`1662` Appendix C.2 writes the FCS. It imports nothing from
:mod:`pcapkit.protocols`, which builds on it (:issue:`2580`).

.. versionadded:: 1.11.0

.. autofunction:: pcapkit.corekit.checksum.crc.crc16
.. autofunction:: pcapkit.corekit.checksum.crc.calipso_checksum
.. autofunction:: pcapkit.corekit.checksum.crc.verify_calipso
