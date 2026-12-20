# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""Checksums
===============

.. module:: pcapkit.corekit.checksum

:mod:`pcapkit.corekit.checksum` holds one module per checksum family the
protocols compute and verify, so that a new family sits beside the others
(:issue:`2580`). :mod:`~pcapkit.corekit.checksum.internet` is the
one's-complement Internet checksum (:rfc:`1071`), and
:mod:`~pcapkit.corekit.checksum.crc` the cyclic redundancy checks, such as the
CALIPSO option's CRC-16 (:rfc:`5570#section-5.1.7`) and SCTP's CRC32c
(:rfc:`9260#section-6.8`).
:mod:`~pcapkit.corekit.checksum.spec` holds the declaration through which a
protocol class names its checksum (:issue:`3945`).

.. versionadded:: 1.6.0

"""
from pcapkit.corekit.checksum.crc import (calipso_checksum, crc16, crc32c, sctp_checksum,
                                          verify_calipso, verify_sctp)
from pcapkit.corekit.checksum.internet import (ChecksumStatus, compute_checksum, fragment_payload,
                                               internet_checksum, partial_checksum, verify_checksum,
                                               verify_message)
from pcapkit.corekit.checksum.spec import (INTERNET, MESSAGE, Algorithm, Checksum, Context, Cover,
                                           Offload, compute_declared, verify_declared)

__all__ = [
    'ChecksumStatus',
    'internet_checksum', 'compute_checksum', 'partial_checksum', 'verify_checksum',
    'verify_message', 'fragment_payload',
    'crc16', 'calipso_checksum', 'verify_calipso', 'crc32c', 'sctp_checksum', 'verify_sctp',
    'Checksum', 'Algorithm', 'INTERNET', 'MESSAGE', 'Context', 'Cover', 'Offload',
    'verify_declared', 'compute_declared',
]
