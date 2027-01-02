# -*- coding: utf-8 -*-
"""Cyclic Redundancy Checks
==============================

.. module:: pcapkit.corekit.checksum.crc

:mod:`pcapkit.corekit.checksum.crc` contains the cyclic redundancy checks the
protocols compute and verify: the CRC-16, the 16-bit FCS of :rfc:`1662`
Appendix C, which L2F and the CALIPSO option of HOPOPT and IPv6-Opts use
(:rfc:`5570#section-5.1.7`), with the functions that compute and verify that
option's Checksum field; and the CRC32c of SCTP (:rfc:`9260#section-6.8`), with those
of its Checksum field. It imports nothing from :mod:`pcapkit.protocols`, which
builds on it (:issue:`2580`).

Verification is opt-in and computation opt-out, by
:data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` and
:data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`, and the outcome a parse
records is a :class:`~pcapkit.corekit.checksum.internet.ChecksumStatus`, as for
the Internet checksum (:issue:`2970`). A mismatch warns with a
:exc:`~pcapkit.utilities.warnings.ChecksumWarning`.

.. versionadded:: 1.11.0

.. versionchanged:: 1.13.0

   Holds the CRC32c of SCTP, which was ``SCTP.crc32c`` (:issue:`3949`).

"""
from typing import TYPE_CHECKING

from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.utilities.contextvars import frame_length, in_fragment, rebuilding
from pcapkit.utilities.exceptions import stacklevel
from pcapkit.utilities.warnings import ChecksumWarning, warn

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['crc16', 'calipso_checksum', 'verify_calipso', 'crc32c', 'sctp_checksum', 'verify_sctp']


def _fcs16_table() -> 'tuple[int, ...]':
    """The FCS-16 lookup table, as :rfc:`1662` Appendix C.1 generates it.

    Returns:
        The entry of each octet value, for the generator polynomial
        ``x**0 + x**5 + x**12 + x**16`` taken least significant bit first.

    """
    table = []  # type: list[int]
    for octet in range(256):
        value = octet
        for _ in range(8):
            value = (value >> 1) ^ 0x8408 if value & 1 else value >> 1
        table.append(value)
    return tuple(table)


#: The FCS-16 lookup table of :rfc:`1662` Appendix C.2.
_FCS16_TABLE = _fcs16_table()


def _crc32c_table() -> 'tuple[int, ...]':
    """The CRC32c lookup table, as :rfc:`9260#appendix-A` generates it.

    Returns:
        The entry of each octet value, for the Castagnoli polynomial
        ``0x1EDC6F41`` taken least significant bit first.

    """
    table = []  # type: list[int]
    for octet in range(256):
        value = octet
        for _ in range(8):
            value = (value >> 1) ^ 0x82F63B78 if value & 1 else value >> 1
        table.append(value)
    return tuple(table)


#: The CRC32c lookup table of :rfc:`9260#appendix-A`.
_CRC32C_TABLE = _crc32c_table()

#: Octets of an SCTP common header ahead of its Checksum, which are the ports
#: and the Verification Tag (:rfc:`9260#section-3.1`).
_SCTP_CHECKSUM_OFFSET = 8

#: Octets of a CALIPSO option ahead of its Checksum, which are the Option Type,
#: Opt Data Len, Domain of Interpretation, Cmpt Length and Sens Level
#: (:rfc:`5570#section-5.1`).
_CALIPSO_CHECKSUM_OFFSET = 8


def crc16(data: 'bytes') -> 'int':
    """Compute the CRC-16 of ``data``, the 16-bit FCS of :rfc:`1662` Appendix C.

    Args:
        data: Octets the CRC covers.

    Returns:
        The complement of the FCS run from ``0xFFFF`` over ``data``, the value
        :rfc:`1662` Appendix C.2 has a sender write.

    """
    fcs = 0xFFFF
    for octet in data:
        fcs = (fcs >> 8) ^ _FCS16_TABLE[(fcs ^ octet) & 0xFF]
    return fcs ^ 0xFFFF


def calipso_checksum(option: 'bytes') -> 'bytes':
    """Compute the Checksum field of a CALIPSO option.

    The CRC-16 covers the whole option, its Option Type and Opt Data Len
    included, with the Checksum zeroed (:rfc:`5570#section-5.1.7`), and is
    written least significant octet first, as :rfc:`1662` Appendix C.2 writes
    it and Linux's ``calipso_genopt`` does.

    Args:
        option: Octets of the option, from its Option Type to the end of what
            its Opt Data Len counts; those of its Checksum are not read.

    Returns:
        The two octets of the Checksum field.

    """
    end = _CALIPSO_CHECKSUM_OFFSET + 2
    value = crc16(option[:_CALIPSO_CHECKSUM_OFFSET] + b'\x00\x00' + option[end:])
    return value.to_bytes(2, 'little')


def verify_calipso(alias: 'str', option: 'bytes') -> 'ChecksumStatus':
    """Verify the Checksum field of a CALIPSO option.

    Args:
        alias: Protocol alias, to name in the warning.
        option: Octets of the option as captured, from its Option Type on.

    Returns:
        :attr:`~ChecksumStatus.VALID` if the field holds what
        :func:`calipso_checksum` computes, :attr:`~ChecksumStatus.TRUNCATED`
        if fewer octets were captured than its Opt Data Len counts, and
        :attr:`~ChecksumStatus.INVALID` otherwise.

    Warns:
        ChecksumWarning: If the checksum is :attr:`~ChecksumStatus.INVALID`,
            unless a payload is being rebuilt, as
            :func:`~pcapkit.corekit.checksum.internet.verify_checksum` does.

    """
    end = _CALIPSO_CHECKSUM_OFFSET + 2
    if len(option) < end or len(option) < option[1] + 2:
        return ChecksumStatus.TRUNCATED

    option = option[:option[1] + 2]
    field, expected = option[_CALIPSO_CHECKSUM_OFFSET:end], calipso_checksum(option)
    if field == expected:
        return ChecksumStatus.VALID
    if not rebuilding.get():
        warn(f'{alias}: CALIPSO checksum {field.hex()} is wrong; {expected.hex()} expected',
             ChecksumWarning, stacklevel=stacklevel())
    return ChecksumStatus.INVALID


def crc32c(data: 'bytes') -> 'int':
    """Compute the CRC32c of ``data`` (:rfc:`9260#appendix-A`).

    Args:
        data: Octets the CRC covers.

    Returns:
        The complement of the CRC run from ``0xFFFFFFFF`` over ``data``.

    .. versionadded:: 1.13.0

       Moved here from ``SCTP.crc32c`` (:issue:`3949`).

    """
    crc = 0xFFFFFFFF
    for octet in data:
        crc = (crc >> 8) ^ _CRC32C_TABLE[(crc ^ octet) & 0xFF]
    return crc ^ 0xFFFFFFFF


def sctp_checksum(packet: 'bytes') -> 'bytes':
    """Compute the Checksum field of an SCTP packet.

    The CRC32c covers the whole packet with the Checksum zeroed
    (:rfc:`9260#section-6.8`), and is written least significant octet first, as
    :rfc:`9260#appendix-A` has it.

    Args:
        packet: Octets of the packet, from its common header on; those of its
            Checksum are not read.

    Returns:
        The four octets of the Checksum field.

    .. versionadded:: 1.13.0

    """
    end = _SCTP_CHECKSUM_OFFSET + 4
    return crc32c(packet[:_SCTP_CHECKSUM_OFFSET] + bytes(4) + packet[end:]).to_bytes(4, 'little')


def verify_sctp(alias: 'str', packet: 'bytes', field: 'bytes', *,
                length: 'Optional[int]' = None) -> 'ChecksumStatus':
    """Verify the Checksum field of an SCTP packet.

    The checksum covers the whole packet, so, as
    :func:`~pcapkit.corekit.checksum.internet.verify_message` does, it is not
    verified in an IP fragment, and where no layer before the packet declares
    its length the octets the capture cut off the frame, as
    :data:`~pcapkit.utilities.contextvars.frame_length` gives them, are covered
    too (:issue:`2470`, :issue:`2689`).

    Args:
        alias: Protocol alias, to name in the warning.
        packet: Octets of the packet as captured, from its common header on.
        field: The Checksum field, as on the wire.
        length: Octets of the packet, as the enclosing layer declares them;
            those of ``packet`` by default.

    Returns:
        :attr:`~ChecksumStatus.NO_PSEUDO_HEADER` for the payload of an IP
        fragment; :attr:`~ChecksumStatus.VALID` if the field holds what
        :func:`sctp_checksum` computes, :attr:`~ChecksumStatus.TRUNCATED` if
        fewer octets were captured than those covered or the common header, and
        :attr:`~ChecksumStatus.INVALID` otherwise.

    Warns:
        ChecksumWarning: If the checksum is :attr:`~ChecksumStatus.INVALID`,
            unless a payload is being rebuilt, as
            :func:`~pcapkit.corekit.checksum.internet.verify_checksum` does.

    .. versionadded:: 1.13.0

    """
    if in_fragment.get():
        return ChecksumStatus.NO_PSEUDO_HEADER
    end = max(len(packet) if length is None else length, _SCTP_CHECKSUM_OFFSET + 4)
    lengths = frame_length.get()
    if lengths is not None:
        end += max(lengths[1] - lengths[0], 0)
    if len(packet) < end:
        return ChecksumStatus.TRUNCATED

    expected = sctp_checksum(packet[:end])
    if field == expected:
        return ChecksumStatus.VALID
    if not rebuilding.get():
        warn(f'{alias}: checksum {field.hex()} is wrong; {expected.hex()} expected',
             ChecksumWarning, stacklevel=stacklevel())
    return ChecksumStatus.INVALID
