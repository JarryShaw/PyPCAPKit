# -*- coding: utf-8 -*-
"""data models for SNMPv3

The PDUs it carries are the family's, in :mod:`pcapkit.protocols.application.snmp.data`.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.protocols.application.snmp.data import PDU, BulkPDU

__all__ = [
    'SNMPv3',
    'Flags', 'USM', 'ScopedPDU',
]


@info_final
class Flags(Data):
    """Data model for msgFlags (:rfc:`3412#section-6.4`), read from its first octet."""

    #: authFlag.
    auth: 'bool'
    #: privFlag.
    priv: 'bool'
    #: reportableFlag.
    reportable: 'bool'
    #: The five bits past reportableFlag, which are reserved.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, auth: 'bool', priv: 'bool', reportable: 'bool', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class USM(Data):
    """Data model for the ``UsmSecurityParameters`` of the User-based Security Model
    (:rfc:`3414#section-2.4`)."""

    #: msgAuthoritativeEngineID.
    engine_id: 'bytes'
    #: msgAuthoritativeEngineBoots.
    engine_boots: 'int'
    #: msgAuthoritativeEngineTime.
    engine_time: 'int'
    #: msgUserName.
    user_name: 'bytes'
    #: msgAuthenticationParameters.
    authentication_parameters: 'bytes'
    #: msgPrivacyParameters.
    privacy_parameters: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, engine_id: 'bytes', engine_boots: 'int', engine_time: 'int', user_name: 'bytes', authentication_parameters: 'bytes', privacy_parameters: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ScopedPDU(Data):
    """Data model for a plaintext ``ScopedPDU`` (:rfc:`3412#section-6.8`)."""

    #: contextEngineID.
    context_engine_id: 'bytes'
    #: contextName.
    context_name: 'bytes'
    #: The PDU its ``data`` carries (:rfc:`3416#section-3`).
    pdu: 'PDU | BulkPDU'

    if TYPE_CHECKING:
        def __init__(self, context_engine_id: 'bytes', context_name: 'bytes', pdu: 'PDU | BulkPDU') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SNMPv3(Protocol):
    """Data model for an ``SNMPv3Message`` (:rfc:`3412#section-6`)."""

    #: msgVersion, ``3``.
    version: 'int'
    #: msgID.
    msg_id: 'int'
    #: msgMaxSize.
    max_size: 'int'
    #: msgFlags.
    flags: 'Flags'
    #: msgSecurityModel.
    security_model: 'int'
    #: msgSecurityParameters, the User-based Security Model's where msgSecurityModel
    #: names it, or else the octets, which :rfc:`3412#section-6.6` leaves to the
    #: Security Model.
    security_parameters: 'USM | bytes'
    #: msgData, the plaintext ``ScopedPDU``, or the octets of an ``encryptedPDU``,
    #: which no key is known to decrypt (:rfc:`3412#section-6.7`).
    scoped_pdu: 'ScopedPDU | bytes'

    if TYPE_CHECKING:
        #: The message as captured, present only where its BER encoding is not the
        #: one :meth:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3.make`
        #: writes from the fields above.
        raw: 'bytes'

        def __init__(self, version: 'int', msg_id: 'int', max_size: 'int', flags: 'Flags', security_model: 'int', security_parameters: 'USM | bytes', scoped_pdu: 'ScopedPDU | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
