# -*- coding: utf-8 -*-
"""constants for TALI protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

__all__ = ['TALI_SYNC', 'TALI_HEADER_LENGTH', 'TALI_PRIMITIVE_LENGTH', 'TALI_OPERATION_LENGTH',
           'TALI_VERSIONS', 'TALI_OPCODES', 'TALI_PRIMITIVE', 'TALI_OPERATION']

#: The SYNC field, which opens every message (:rfc:`3094#section-3.1`).
TALI_SYNC = b'TALI'

#: The octets of the header, its SYNC, OPCODE and LENGTH (:rfc:`3094#section-3.1`).
TALI_HEADER_LENGTH = 10

#: The octets of the PRIMITIVE a version 2.0 opcode's message carries
#: (:rfc:`3094#section-4.4`).
TALI_PRIMITIVE_LENGTH = 4

#: The octets of the Primitive Operation of an ``mgmt`` message
#: (:rfc:`3094#section-4.5.1`).
TALI_OPERATION_LENGTH = 4

#: The LENGTH values each OPCODE takes in each version, its least and its most, by
#: version and OPCODE: those of Table 3 for version 1.0 (:rfc:`3094#section-3.1`),
#: and for version 2.0 those of Table 11 (:rfc:`3094#section-4.5`), Table 3's for
#: the OPCODEs it leaves alone; an OPCODE a version does not key is not of it.
TALI_VERSIONS = {
    '1.0': {
        'test': (0, 0),
        'allo': (0, 0),
        'proh': (0, 0),
        'proa': (0, 0),
        'moni': (0, 200),
        'mona': (0, 200),
        'sccp': (12, 265),
        'isot': (8, 273),
        'mtp3': (5, 280),
        'saal': (11, 280),
    },
    '2.0': {
        'test': (0, 0),
        'allo': (0, 0),
        'proh': (0, 0),
        'proa': (0, 0),
        'moni': (0, 200),
        'mona': (0, 200),
        'sccp': (9, 265),
        'isot': (8, 273),
        'mtp3': (8, 280),
        'saal': (8, 280),
        'mgmt': (4, 4096),
        'xsrv': (4, 4096),
        'spcl': (4, 4096),
    },
}

#: The OPCODEs :rfc:`3094` defines, those of version 2.0, which keeps every OPCODE of
#: version 1.0; another OPCODE has no format.
TALI_OPCODES = tuple(TALI_VERSIONS['2.0'])

#: The OPCODEs of version 2.0, whose message opens its data with a PRIMITIVE
#: (:rfc:`3094#section-4.4`).
TALI_PRIMITIVE = ('mgmt', 'xsrv', 'spcl')

#: The OPCODE whose PRIMITIVE is followed by a Primitive Operation, ``mgmt``
#: (:rfc:`3094#section-4.5.1`).
TALI_OPERATION = 'mgmt'
