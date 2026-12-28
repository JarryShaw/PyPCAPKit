# -*- coding: utf-8 -*-
"""constants for SSH protocol

.. versionadded:: 1.11.0

"""
import re

from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = [
    'SSH_IDENTIFICATION', 'SSH_IDENTIFICATION_MAX', 'SSH_PROTOVERSIONS', 'SSH_COMPAT_VERSION',
    'SSH_SOFTWARE_VERSION',
    'SSH_BLOCK_SIZE', 'SSH_PADDING_MIN',
]

#: An identification string with its line end excluded, holding ``SSH-``, the
#: protocol version, ``-``, the software version, and the comments after a
#: single SP where any follow (:rfc:`4253#section-4.2`).
SSH_IDENTIFICATION = re.compile(rb'SSH-(?P<protoversion>[^-]*)-(?P<softwareversion>[^ ]*)(?: (?P<comments>.*))?\Z',
                                re.DOTALL)
#: The most octets an identification string holds, its CR LF included
#: (:rfc:`4253#section-4.2`).
SSH_IDENTIFICATION_MAX = 255
#: The protocol versions of SSH 2.0, which are ``2.0`` (:rfc:`4253#section-4.2`)
#: and ``1.99``, which a server compatible with older versions sends and a
#: client takes as ``2.0`` (:rfc:`4253#section-5.1`).
SSH_PROTOVERSIONS = frozenset({b'2.0', b'1.99'})
#: The protocol version after which a server sends no CR
#: (:rfc:`4253#section-5.1`).
SSH_COMPAT_VERSION = b'1.99'
#: A software version, in printable US-ASCII but for whitespace and the minus
#: sign (:rfc:`4253#section-4.2`).
SSH_SOFTWARE_VERSION = re.compile(rb'[\x21-\x2c\x2e-\x7e]*\Z')

#: The size a cleartext binary packet's length is a multiple of. A packet is a
#: multiple of the cipher's block size or 8, whichever is larger, and the cipher
#: has no block size before the first key exchange ends (:rfc:`4253#section-6`).
SSH_BLOCK_SIZE = 8
#: The fewest octets of random padding a binary packet holds
#: (:rfc:`4253#section-6`).
SSH_PADDING_MIN = 4

#: The least packet length Wireshark's ``ssh_dissect_key_exchange`` flags as
#: overly large, ``SSH_MAX_PACKET_LEN`` in :file:`epan/dissectors/packet-ssh.c`.
_WIRESHARK_PACKET_LENGTH_MAX = 32768

#: Each site's verdicts, by engine (:ref:`mimic-mode-ssh`). Wireshark's
#: ``ssh_dissect_protocol`` and ``ssh_dissect_key_exchange``
#: (:file:`dissectors/packet-ssh.c`) and Scapy's ``SSHVersionExchange`` and
#: ``SSH`` (:file:`scapy/layers/ssh.py`) read silently a layer breaking a rule,
#: and Wireshark flags an overly large packet length. DPKT does not dissect SSH.
_MIMIC_RULES = RuleSet(
    Rule('ssh', ('wireshark', 'scapy'), 'accept'),
    # A length RFC 4253 allows and Wireshark flags, warned of and built (#3354).
    Rule('packet_length', 'wireshark', 'flag', when=lambda length: length >= _WIRESHARK_PACKET_LENGTH_MAX),
)
