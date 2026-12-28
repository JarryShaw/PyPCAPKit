
from pcapkit.utilities.conformance import Rule, RuleSet

# -*- coding: utf-8 -*-
"""constants for SNAP protocol

.. versionadded:: 1.13.0

"""

__all__ = []  # type: list[str]

#: The OUIs other than ``00-00-00`` under which each engine reads the PID as an
#: EtherType: Cisco's ``00-00-F8`` under ``wireshark``, as ``dissect_snap``
#: reads it (:ref:`mimic-mode-snap`).
_MIMIC_ETHERTYPE_OUIS = RuleSet(
    Rule('pid', 'wireshark', frozenset({0x0000F8})),
)
