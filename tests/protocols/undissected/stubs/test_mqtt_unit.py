# -*- coding: utf-8 -*-
"""What MQTT's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/mqtt.py` holds the place of MQTT,
which #2977 dissects over TCP port 1883.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: An MQTT 3.1.1 CONNECT with a clean session, a keep-alive of 60 seconds and the
#: client identifier ``pcap`` (MQTT Version 3.1.1, section 3.1).
CONNECT = bytes.fromhex('1010' '00044d515454' '04' '02' '003c' '000470636170')


class MQTTStubTests(_ledger.StubLedger):
    """MQTT, at TCP port 1883."""

    STUB = 'pcapkit/protocols/application/NotImplemented/mqtt.py'
    PROBES = (
        _ledger.tcp(1883, CONNECT),
    )
