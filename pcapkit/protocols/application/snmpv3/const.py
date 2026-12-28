# -*- coding: utf-8 -*-
"""constants for SNMPv3

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.protocols.application.snmp.const import SNMP_MIMIC

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = [
    'SNMPV3_VERSION', 'SNMPV3_MAX_SIZE_MIN', 'SNMPV3_FLAGS_LENGTH', 'SNMPV3_AUTH_FLAG', 'SNMPV3_PRIV_FLAG',
    'SNMPV3_REPORTABLE_FLAG', 'SNMPV3_RESERVED_SHIFT', 'SNMPV3_RESERVED_MAX', 'SNMPV3_USM',
    'SNMPV3_USER_NAME_MAX', 'SNMPV3_CONFIRMED', 'SNMPV3_MIMIC',
]

#: The ``msgVersion`` of an SNMPv3 message, ``snmpv3(3)`` (:rfc:`3412#section-6`).
SNMPV3_VERSION = 3
#: The least msgMaxSize, ``484`` (:rfc:`3412#section-6`).
SNMPV3_MAX_SIZE_MIN = 484
#: The octets of msgFlags, ``SIZE(1)`` (:rfc:`3412#section-6`).
SNMPV3_FLAGS_LENGTH = 1
#: The authFlag bit of msgFlags (:rfc:`3412#section-6`).
SNMPV3_AUTH_FLAG = 0x01
#: The privFlag bit of msgFlags.
SNMPV3_PRIV_FLAG = 0x02
#: The reportableFlag bit of msgFlags.
SNMPV3_REPORTABLE_FLAG = 0x04
#: The shift of msgFlags' reserved bits, the five past reportableFlag
#: (:rfc:`3412#section-6.4`).
SNMPV3_RESERVED_SHIFT = 3
#: The largest value those reserved bits hold.
SNMPV3_RESERVED_MAX = 0x1F
#: The msgSecurityModel of the User-based Security Model, whose
#: msgSecurityParameters are a ``UsmSecurityParameters`` (:rfc:`3411#section-5`,
#: :rfc:`3414#section-2.4`).
SNMPV3_USM = 3
#: The longest msgUserName, ``SIZE(0..32)`` (:rfc:`3414#section-2.4`).
SNMPV3_USER_NAME_MAX = 32
#: The PDU types of the Confirmed Class, whose reportableFlag is always one; those
#: of the Unconfirmed Class have it zero (:rfc:`3411#section-2.8`,
#: :rfc:`3412#section-6.4`).
SNMPV3_CONFIRMED = frozenset({0, 1, 3, 5, 6})

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
#: message breaking the rule a site of its own names; an engine left out is as
#: unset there, as the SNMPv3 page's Mimic Mode table says. The PDU's sites are
#: those of :data:`~pcapkit.protocols.application.snmp.const.SNMP_MIMIC`, but
#: Scapy's, which has no SNMPv3 dissector.
SNMPV3_MIMIC = {
    'flags_size': {},
    'reserved': {'wireshark': 'accept'},
    'level': {'wireshark': 'accept'},
    'privacy': {'wireshark': 'accept'},
    'reportable': {'wireshark': 'accept'},
    'user_name': {},
}  # type: dict[str, dict[str, Verdict]]

#: Each site's verdicts, ``{site: {engine: verdict}}``, which
#: :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` reads as
#: :class:`~pcapkit.utilities.conformance.RuleSet`: those of
#: :data:`SNMPV3_MIMIC`, and the PDU's of
#: :data:`~pcapkit.protocols.application.snmp.const.SNMP_MIMIC` but Scapy's,
#: with Wireshark flagging an empty msgUserName, which :rfc:`3414#section-2.4`
#: allows (:issue:`4198`).
_SNMPV3_MIMIC = {
    **{site: {engine: verdict for engine, verdict in engines.items() if engine != 'scapy'}
       for site, engines in SNMP_MIMIC.items()},
    **SNMPV3_MIMIC,
    'user_name_empty': {'wireshark': 'flag'},
}  # type: dict[str, dict[str, Verdict]]
