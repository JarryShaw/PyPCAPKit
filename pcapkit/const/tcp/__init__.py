# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.transport.tcp.protocol.TCP` Constant Enumerations
==================================================================================

.. module:: pcapkit.const.tcp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.transport.tcp.protocol.TCP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`TCP_Checksum <pcapkit.const.tcp.checksum.Checksum>`
     - TCP Checksum [*]_
   * - :class:`TCP_MPTCPOption <pcapkit.const.tcp.mp_tcp_option.MPTCPOption>`
     - Multipath TCP options [*]_
   * - :class:`TCP_Option <pcapkit.const.tcp.option.Option>`
     - TCP Option Kind Numbers [*]_
   * - :class:`TCP_Flags <pcapkit.const.tcp.flags.Flags>`
     - TCP Header Flags [*]_
   * - :class:`TCP_EncryptionProtocol <pcapkit.const.tcp.encryption_protocol.EncryptionProtocol>`
     - TCP Encryption Protocol Identifiers [*]_
   * - :class:`TCP_MPTCPRSTReason <pcapkit.const.tcp.mp_tcprst_reason.MPTCPRSTReason>`
     - MPTCP MP_TCPRST Reason Codes [*]_
   * - :class:`TCP_ExID <pcapkit.const.tcp.exid.ExID>`
     - TCP Experimental Option Experiment Identifiers [*]_

.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-2
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#mptcp-option-subtypes
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-1
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-header-flags
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-encryption
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#mptcp-mp-tcprst-reason-codes
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-udp-exids

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.tcp.checksum import Checksum as TCP_Checksum
    from pcapkit.const.tcp.encryption_protocol import EncryptionProtocol as TCP_EncryptionProtocol
    from pcapkit.const.tcp.exid import ExID as TCP_ExID
    from pcapkit.const.tcp.flags import Flags as TCP_Flags
    from pcapkit.const.tcp.mp_tcp_option import MPTCPOption as TCP_MPTCPOption
    from pcapkit.const.tcp.mp_tcprst_reason import MPTCPRSTReason as TCP_MPTCPRSTReason
    from pcapkit.const.tcp.option import Option as TCP_Option

__all__ = ['TCP_Checksum', 'TCP_Option', 'TCP_MPTCPOption', 'TCP_Flags', 'TCP_EncryptionProtocol',
           'TCP_MPTCPRSTReason', 'TCP_ExID']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'TCP_Checksum': ('checksum', 'Checksum'),
    'TCP_Option': ('option', 'Option'),
    'TCP_MPTCPOption': ('mp_tcp_option', 'MPTCPOption'),
    'TCP_Flags': ('flags', 'Flags'),
    'TCP_EncryptionProtocol': ('encryption_protocol', 'EncryptionProtocol'),
    'TCP_MPTCPRSTReason': ('mp_tcprst_reason', 'MPTCPRSTReason'),
    'TCP_ExID': ('exid', 'ExID'),
})
