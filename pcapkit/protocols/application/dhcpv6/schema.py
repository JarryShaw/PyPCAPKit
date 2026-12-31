# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for DHCPv6

.. versionadded:: 1.11.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.ipaddress import IPv6AddressField
from pcapkit.corekit.fields.misc import ConditionalField
from pcapkit.corekit.fields.numbers import NumberField, UInt8Field, UInt32Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.dhcpv6.const import DHCPV4_TYPES, FAILOVER_TYPES, RELAY_TYPES
from pcapkit.protocols.application.dhcpv6.mimic import MIMIC_RULES
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.conformance import Verdict, engine_verdict

__all__ = ['DHCPv6']

if TYPE_CHECKING:
    from ipaddress import IPv6Address
    from typing import Any


def dhcpv6_relay(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the message is in the relay agent/server format (:rfc:`9915#section-9`).

    Args:
        pkt: Packet data.

    Returns:
        Whether its msg-type is Relay-forward or Relay-reply.

    """
    return pkt['msg_type'] in RELAY_TYPES


def dhcpv6_flagged(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the message carries flags where a transaction-id is (:rfc:`7341#section-6`).

    Args:
        pkt: Packet data.

    Returns:
        Whether its msg-type is DHCPv4-query or DHCPv4-response.

    """
    return pkt['msg_type'] in DHCPV4_TYPES


def dhcpv6_failover(msg_type: 'int') -> 'bool':
    """Whether a message type names the failover format (:rfc:`8156#section-5.2`).

    Under an engine reading it as the client/server format, at the ``'failover'``
    site of :data:`~pcapkit.protocols.application.dhcpv6.mimic.MIMIC_RULES`, it names
    none.

    Args:
        msg_type: Message type.

    Returns:
        Whether it is BNDUPD to CONTACT, its header carrying a sent-time.

    """
    return msg_type in FAILOVER_TYPES and engine_verdict(MIMIC_RULES.failover) != Verdict.CLIENT_SERVER


@schema_final
class DHCPv6(Schema):
    """Header schema for a DHCPv6 message: the header of the client/server
    format (:rfc:`9915#section-8`), of the relay agent/server format
    (:rfc:`9915#section-9`), of DHCPv4 over DHCPv6 (:rfc:`7341#section-6`) or of
    the failover format (:rfc:`8156#section-5.2`), and the options after it.

    .. versionadded:: 1.11.0

    """

    #: Message type.
    msg_type: 'int' = UInt8Field()
    #: Transaction ID, of the client/server and failover formats.
    transaction_id: 'int' = ConditionalField(
        NumberField(length=3, signed=False),
        lambda pkt: not dhcpv6_relay(pkt) and not dhcpv6_flagged(pkt),
    )
    #: Sent time, of the failover format.
    sent_time: 'int' = ConditionalField(UInt32Field(), lambda pkt: dhcpv6_failover(pkt['msg_type']))
    #: Flags, of DHCPv4 over DHCPv6.
    flags: 'int' = ConditionalField(NumberField(length=3, signed=False), dhcpv6_flagged)
    #: Hop count, of the relay agent/server format.
    hop_count: 'int' = ConditionalField(UInt8Field(), dhcpv6_relay)
    #: Link address, likewise.
    link_address: 'IPv6Address' = ConditionalField(IPv6AddressField(), dhcpv6_relay)
    #: Peer address, likewise.
    peer_address: 'IPv6Address' = ConditionalField(IPv6AddressField(), dhcpv6_relay)
    #: The options, to the end of the datagram.
    options: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, msg_type: 'int', options: 'bytes', transaction_id: 'int' = ...,  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     sent_time: 'int' = ..., flags: 'int' = ..., hop_count: 'int' = ...,
                     link_address: 'IPv6Address | str | int | bytes' = ...,
                     peer_address: 'IPv6Address | str | int | bytes' = ...) -> 'None': ...
