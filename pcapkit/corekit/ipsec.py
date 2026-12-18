# -*- coding: utf-8 -*-
"""IPsec Algorithms
======================

.. module:: pcapkit.corekit.ipsec

:mod:`pcapkit.corekit.ipsec` contains what
:class:`~pcapkit.protocols.internet.esp.protocol.ESP` and
:class:`~pcapkit.protocols.internet.ah.protocol.AH` share: the integrity
algorithms an ICV is computed with, :class:`IntegritySuite` and
:data:`INTEGRITY_SUITES`; :func:`resolve_transform`, which resolves a member of
an IKEv2 transform registry; and :func:`extend_sequence` and
:func:`split_sequence`, which infer and split an Extended Sequence Number
(:issue:`2965`).

.. versionadded:: 1.11.0

   Moved here from ``pcapkit.protocols.internet.esp.protocol``:
   :class:`IntegritySuite`, :data:`INTEGRITY_SUITES`, and
   :func:`resolve_transform`, there ``_resolve`` and now public.

"""
import hashlib
import hmac
from typing import TYPE_CHECKING, cast

from pcapkit.const.esp.integrity import Integrity
from pcapkit.corekit.infoclass import Info, info_final
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import ProtocolWarning, warn

if TYPE_CHECKING:
    from typing import Any, Optional, Type

    from typing_extensions import Literal

    from pcapkit.const.esp.cipher import Cipher

__all__ = ['IntegritySuite', 'INTEGRITY_SUITES', 'resolve_transform', 'extend_sequence',
           'split_sequence']

#: Cached |cryptography|_ primitives of the AES MACs, see :func:`_load_cmac`. It is
#: :data:`NotImplemented` before the import is attempted and :data:`None` once it
#: has failed, so a missing dependency is not retried on every packet.
_CMAC = NotImplemented  # type: Any


def resolve_transform(registry: 'Type[Cipher] | Type[Integrity]', value: 'Any', *,
                      prefix: 'str', kind: 'str', alias: 'str') -> 'Any':
    """Resolve ``value`` to a member of an IKEv2 transform registry.

    Args:
        registry: :class:`Cipher <pcapkit.const.esp.cipher.Cipher>` or
            :class:`Integrity <pcapkit.const.esp.integrity.Integrity>`.
        value: A member of ``registry``, an IKEv2 transform ID, or a
            transform name.
        prefix: Prefix the registry spells its names with, i.e. ``'ENCR_'``
            or ``'AUTH_'``.
        kind: Word naming the registry for the error message, i.e.
            ``'encryption'`` or ``'integrity'``.
        alias: Protocol to name in the error message.

    Returns:
        The corresponding member of ``registry``.

    Raises:
        ProtocolError: If ``value`` names nothing the registry holds.

    Notes:
        Both enumerations carry each transform's prefix-stripped spelling as
        an alias, so a plain lookup already accepts ``'AES_CBC'`` as well as
        ``'ENCR_AES_CBC'``. ``prefix`` is still needed for the few names that
        are no Python identifier once stripped, and so have no alias --
        ``ENCR_3DES`` and ``ENCR_3IDEA``.

        Resolution is deliberately separate from *support*: it answers only
        whether IANA registered the transform. See :meth:`IntegritySuite.get`.

    """
    if isinstance(value, registry):
        return value
    if isinstance(value, int):
        try:
            return registry(value)
        except ValueError:
            raise ProtocolError(f'{alias}: unknown {kind} algorithm: {value!r}') from None

    name = str(value).upper().replace('-', '_')
    for candidate in (name, f'{prefix}{name}'):
        if candidate in registry.__members__:
            return registry[candidate]
    raise ProtocolError(f'{alias}: unknown {kind} algorithm: {value!r}')


def extend_sequence(seq: 'int', *, top: 'int', window: 'int') -> 'int':
    """Infer the full Extended Sequence Number of a packet from its low-order 32 bits.

    The high-order 32 bits ``Seqh`` are chosen from ``top`` and ``window`` by
    :rfc:`4303` Appendix A2.2, which :rfc:`4302` Appendix B2.2 repeats for AH,
    modulo ``2**32`` as Appendix A2.3 computes them.

    Args:
        seq: Sequence Number field of the packet, ``Seql``.
        top: Highest sequence number authenticated, ``T``.
        window: Size ``W`` of the anti-replay window, in packets.

    Returns:
        The full sequence number.

    """
    high, low = top >> 32, top & 0xFFFFFFFF
    bottom = (low - window + 1) % 0x100000000
    if low >= window - 1:
        # Case A: the window lies in one subspace, and a packet below it is in the next.
        high = high if seq >= bottom else high + 1
    else:
        # Case B: the window spans the previous subspace and this one.
        high = high - 1 if seq >= bottom else high
    return ((high % 0x100000000) << 32) | seq


def split_sequence(seq: 'int', *, esn: 'bool', alias: 'str') -> 'tuple[bytes, bytes]':
    """Split a full sequence number into the octets sent and those kept back.

    Args:
        seq: Full sequence number.
        esn: Whether the SA uses Extended Sequence Numbers.
        alias: Protocol to name in the error message.

    Returns:
        A 2-tuple of the low-order 4 octets, which the Sequence Number field
        carries, and the high-order 4 octets under ESN, never transmitted
        [:rfc:`4302` §2.5.1, :rfc:`4303` §2.2.1], or ``b''`` without.

    Raises:
        ProtocolError: If ``seq`` does not fit in 32 bits, or in 64 with
            ``esn``.

    """
    bits = 64 if esn else 32
    if not 0 <= seq < 1 << bits:
        raise ProtocolError(f'{alias}: invalid sequence number: {seq!r} does not fit in {bits} '
                            f'bits')
    low = (seq & 0xFFFFFFFF).to_bytes(4, 'big')
    return low, (seq >> 32).to_bytes(4, 'big') if esn else b''


@info_final
class IntegritySuite(Info):
    """Parameters of an IPsec integrity algorithm :mod:`pcapkit` implements.

    A member of :class:`Integrity <pcapkit.const.esp.integrity.Integrity>`
    records only that IANA registered the transform; membership of
    :data:`INTEGRITY_SUITES` is what makes an algorithm supported, by
    :class:`~pcapkit.protocols.internet.esp.protocol.ESP` and
    :class:`~pcapkit.protocols.internet.ah.protocol.AH` alike.

    .. versionchanged:: 1.10.0

       New fields ``mac`` and ``requires_cryptography``; ``digest`` is
       :data:`None` for a MAC that is not an HMAC (:issue:`2958`).

    .. versionchanged:: 1.11.0

       Moved here from ``pcapkit.protocols.internet.esp.protocol``; :meth:`get`
       takes ``alias``, and :meth:`check_key`, :meth:`unavailable` and
       :meth:`compute` are new (:issue:`2965`). :attr:`mac` may be ``'xcbc'``
       (:issue:`3550`).

    .. versionchanged:: 1.12.0

       New fields ``iv_length`` and ``salt_length``; :attr:`mac` may be
       ``'gmac'``, and :meth:`compute` takes ``salt`` and ``iv``
       (:issue:`3652`).

    """

    #: Integrity algorithm the suite describes.
    integrity: 'Integrity'
    #: Hash the HMAC runs, named for :mod:`hashlib`, or :data:`None` when
    #: :attr:`mac` is not ``'hmac'``.
    digest: 'Optional[str]'
    #: Length of the truncated ICV, in octets.
    icv_length: 'int'
    #: Key length required by the specification, in octets, short of any salt.
    key_size: 'int'
    #: MAC the ICV truncates, ``'hmac'`` [:rfc:`2104`], ``'cmac'``
    #: [:rfc:`4493`], ``'xcbc'`` [:rfc:`3566` §4] or ``'gmac'`` [:rfc:`4543`
    #: §2], or :data:`None` when the algorithm computes no ICV of its own.
    mac: 'Optional[Literal["hmac", "cmac", "xcbc", "gmac"]]'
    #: Whether the algorithm needs the optional |cryptography|_ dependency.
    requires_cryptography: 'bool'
    #: Length of the IV the ICV field carries ahead of the ICV, in octets
    #: [:rfc:`4543` §4], or 0 for an algorithm without one.
    iv_length: 'int'
    #: Length of the salt ending the keying material, in octets [:rfc:`4543`
    #: §5.4], or 0 for an algorithm without one.
    salt_length: 'int'

    @property
    def mac_length(self) -> 'int':
        """Length of the MAC's output, in octets, which :attr:`icv_length` truncates.

        An HMAC outputs its hash's digest [:rfc:`2104` §2], and every other
        :attr:`mac` is an AES MAC, which outputs one 128-bit block
        [:rfc:`4493` §2.4, :rfc:`3566` §4.3, :rfc:`4543` §3.4]. 0 when the
        algorithm computes no ICV of its own.

        .. versionadded:: 1.11.1

        """
        if self.mac is None:
            return 0
        if self.digest is not None:
            return getattr(hashlib, self.digest)().digest_size
        return 16

    @classmethod
    def get(cls, value: 'Integrity | str | int', *, alias: 'str') -> 'IntegritySuite':
        """Look up how to apply an integrity algorithm.

        Args:
            value: An :class:`Integrity
                <pcapkit.const.esp.integrity.Integrity>` member, an IKEv2
                transform ID, or a name such as ``'HMAC-SHA-256-128'``,
                ``'hmac_sha2_256_128'`` or ``'AUTH_HMAC_SHA2_256_128'``.
            alias: Protocol to name in the error message.

        Returns:
            The suite describing how to apply the algorithm.

        Raises:
            ProtocolError: If ``value`` names no registered algorithm, or
                names one :mod:`pcapkit` does not implement.

        """
        if isinstance(value, str):
            # accept the RFC 4868 spelling ``HMAC_SHA_256_128`` as well as the
            # IKEv2 spelling ``HMAC_SHA2_256_128``
            name = value.upper().replace('-', '_').replace('HMAC_SHA_', 'HMAC_SHA2_')
            if name in ('HMAC_SHA2_1_96', 'HMAC_SHA2_1'):
                name = 'HMAC_SHA1_96'
            value = name

        integrity = resolve_transform(Integrity, value, prefix='AUTH_', kind='integrity', alias=alias)
        suite = INTEGRITY_SUITES.get(integrity)
        if suite is None:
            raise ProtocolError(f'{alias}: unsupported integrity algorithm: {integrity.name!r}; '
                                f'pcapkit implements '
                                f'{", ".join(key.name for key in INTEGRITY_SUITES)}')
        return suite

    def check_key(self, key: 'bytes', *, alias: 'str') -> 'None':
        """Check that ``key`` is as long as the algorithm specifies.

        Args:
            key: Integrity key.
            alias: Protocol to name in the message.

        Raises:
            ProtocolError: If the MAC is a CMAC, an XCBC-MAC or a GMAC and
                ``key`` is of the wrong length, since AES rejects any length
                but its own, and :rfc:`3566` §4.1 any but 128 bits. An HMAC
                takes a key of any length, so it only warns.

        """
        if self.mac is None or len(key) == self.key_size:
            return
        if self.mac in ('cmac', 'xcbc', 'gmac'):
            raise ProtocolError(f'{alias}: invalid integrity key: {self.integrity.name} needs a '
                                f'{self.key_size}-octet key, got {len(key)!r} octets')
        # NOTE: #2411 -- ``warn`` reports the caller's frame, so the prefix is all that
        # names the protocol.
        warn(f'{alias}: invalid integrity key: {self.integrity.name} expects a '
             f'{self.key_size}-octet key, got {len(key)} octets; '
             f'the ICV will very likely fail to verify', ProtocolWarning)

    def unavailable(self, *, alias: 'str') -> 'Optional[str]':
        """Say whether the algorithm can be applied at all.

        Args:
            alias: Protocol to name in the reason.

        Returns:
            A reason the algorithm cannot be applied, as it needs
            |cryptography|_ and that is not installed, or :data:`None` when
            it can.

        """
        if self.requires_cryptography and _load_cmac() is None:
            return (f'{alias}: unavailable integrity algorithm: {self.integrity.name!r} needs the '
                    f'optional "cryptography" dependency, which is not installed')
        return None

    def compute(self, message: 'bytes', *, key: 'bytes', length: 'int', alias: 'str',
                salt: 'bytes' = b'', iv: 'bytes' = b'') -> 'bytes':
        """Compute the ICV of ``message``.

        The MAC of ``message`` under ``key``, its leftmost ``length`` octets
        kept, as :rfc:`2404`, :rfc:`3566`, :rfc:`4494` and :rfc:`4868`
        truncate it. None of them asks for the implicit padding of
        :rfc:`4302#section-3.3.3.2.2`. A GMAC is GCM over an empty plaintext,
        ``message`` its AAD and ``salt`` then ``iv`` its nonce [:rfc:`4543`
        §2 and §3.2].

        Args:
            message: Octets the ICV covers.
            key: Integrity key, short of any salt.
            length: Octets of the ICV.
            alias: Protocol to name in the error message.
            salt: Salt, :attr:`salt_length` octets.
            iv: IV the ICV field carries, :attr:`iv_length` octets.

        Returns:
            The truncated ICV.

        Raises:
            ProtocolError: If ``salt`` or ``iv`` is not of the length the
                algorithm takes, or the algorithm computes no ICV, or needs
                |cryptography|_ and it is not installed, see
                :meth:`unavailable`.

        """
        if len(salt) != self.salt_length:
            raise ProtocolError(f'{alias}: invalid salt: {self.integrity.name} needs '
                                f'{self.salt_length} octets, got {len(salt)!r}')
        if len(iv) != self.iv_length:
            raise ProtocolError(f'{alias}: invalid IV: {self.integrity.name} needs '
                                f'{self.iv_length} octets, got {len(iv)!r}')
        if self.mac in ('cmac', 'xcbc', 'gmac'):
            primitives = _load_cmac()
            if primitives is None:
                raise ProtocolError(cast('str', self.unavailable(alias=alias)))
            cmac, aes, cipher, modes = primitives
            if self.mac == 'gmac':
                encryptor = cipher(aes(key), modes.GCM(salt + iv)).encryptor()
                encryptor.authenticate_additional_data(message)
                encryptor.finalize()
                return encryptor.tag[:length]
            if self.mac == 'xcbc':
                return _xcbc(cipher, aes, modes, key, message)[:length]
            mac = cmac.CMAC(aes(key))
            mac.update(message)
            return mac.finalize()[:length]

        digest = self.digest
        if self.mac is None or digest is None:
            raise ProtocolError(f'{alias}: integrity algorithm computes no ICV: {self.integrity.name!r}')
        return hmac.new(key, message, getattr(hashlib, digest)).digest()[:length]


def _load_cmac() -> 'Optional[tuple[Any, Any, Any, Any]]':
    """Load the |cryptography|_ primitives AES-CMAC, AES-XCBC-MAC and AES-GMAC need.

    Returns:
        The :mod:`cryptography.hazmat.primitives.cmac` module, the AES block
        cipher, and the ``Cipher`` class and ``modes`` module of
        :mod:`cryptography.hazmat.primitives.ciphers`, or :data:`None` when
        |cryptography|_ is not installed. The outcome is cached, so the import
        is attempted at most once.

    """
    global _CMAC  # pylint: disable=global-statement

    if _CMAC is NotImplemented:
        try:
            from cryptography.hazmat.primitives import \
                cmac as _crypto_cmac  # pylint: disable=import-outside-toplevel
            from cryptography.hazmat.primitives.ciphers import \
                Cipher as _Cipher  # pylint: disable=import-outside-toplevel
            from cryptography.hazmat.primitives.ciphers import \
                modes as _modes  # pylint: disable=import-outside-toplevel
            from cryptography.hazmat.primitives.ciphers.algorithms import \
                AES as _AES  # pylint: disable=import-outside-toplevel
        except ImportError:
            _CMAC = None
        else:
            _CMAC = (_crypto_cmac, _AES, _Cipher, _modes)
    return _CMAC


def _xcbc(cipher: 'Any', aes: 'Any', modes: 'Any', key: 'bytes', message: 'bytes') -> 'bytes':
    """Compute the AES-XCBC-MAC of ``message``, untruncated [:rfc:`3566` §4].

    Args:
        cipher: The ``Cipher`` class of |cryptography|_.
        aes: Its AES block cipher.
        modes: Its ``modes`` module.
        key: The 128-bit key ``K``.
        message: Octets to authenticate.

    Returns:
        The 128-bit ``E[n]``.

    """
    keys = cipher(aes(key), modes.ECB()).encryptor().update(
        bytes([1]) * 16 + bytes([2]) * 16 + bytes([3]) * 16)
    split = (len(message) - 1) // 16 * 16 if message else 0
    head, last = message[:split], message[split:]
    # Step (4): a whole last block takes K2, a short or empty one 10* padding and K3.
    if len(last) == 16:
        mask = keys[16:32]
    else:
        mask, last = keys[32:], last + bytes([0x80]) + bytes(15 - len(last))
    last = (int.from_bytes(last, 'big') ^ int.from_bytes(mask, 'big')).to_bytes(16, 'big')
    # Steps (2) to (4) are CBC under K1 from a zero IV, whose last block is ``E[n]``.
    encryptor = cipher(aes(keys[:16]), modes.CBC(bytes(16))).encryptor()
    return (encryptor.update(head + last) + encryptor.finalize())[-16:]


#: Integrity algorithms :mod:`pcapkit` implements, keyed by IKEv2 transform.
#: :attr:`Integrity.NONE <pcapkit.const.esp.integrity.Integrity.NONE>` is here
#: because "no separate integrity algorithm" is a supported ESP configuration --
#: it is what an AEAD suite, and an unprotected SA, use -- though not an AH one.
#: The ``AUTH_AES_*_GMAC`` transforms are AH's alone [:rfc:`4543` §5.3].
INTEGRITY_SUITES = {
    Integrity.NONE: IntegritySuite(
        integrity=Integrity.NONE, digest=None, icv_length=0, key_size=0,
        mac=None, requires_cryptography=False, iv_length=0, salt_length=0,
    ),
    Integrity.AUTH_HMAC_SHA1_96: IntegritySuite(
        integrity=Integrity.AUTH_HMAC_SHA1_96, digest='sha1', icv_length=12, key_size=20,
        mac='hmac', requires_cryptography=False, iv_length=0, salt_length=0,
    ),
    Integrity.AUTH_AES_XCBC_96: IntegritySuite(
        integrity=Integrity.AUTH_AES_XCBC_96, digest=None, icv_length=12, key_size=16,
        mac='xcbc', requires_cryptography=True, iv_length=0, salt_length=0,
    ),
    Integrity.AUTH_AES_CMAC_96: IntegritySuite(
        integrity=Integrity.AUTH_AES_CMAC_96, digest=None, icv_length=12, key_size=16,
        mac='cmac', requires_cryptography=True, iv_length=0, salt_length=0,
    ),
    Integrity.AUTH_AES_128_GMAC: IntegritySuite(
        integrity=Integrity.AUTH_AES_128_GMAC, digest=None, icv_length=16, key_size=16,
        mac='gmac', requires_cryptography=True, iv_length=8, salt_length=4,
    ),
    Integrity.AUTH_AES_192_GMAC: IntegritySuite(
        integrity=Integrity.AUTH_AES_192_GMAC, digest=None, icv_length=16, key_size=24,
        mac='gmac', requires_cryptography=True, iv_length=8, salt_length=4,
    ),
    Integrity.AUTH_AES_256_GMAC: IntegritySuite(
        integrity=Integrity.AUTH_AES_256_GMAC, digest=None, icv_length=16, key_size=32,
        mac='gmac', requires_cryptography=True, iv_length=8, salt_length=4,
    ),
    Integrity.AUTH_HMAC_SHA2_256_128: IntegritySuite(
        integrity=Integrity.AUTH_HMAC_SHA2_256_128, digest='sha256', icv_length=16, key_size=32,
        mac='hmac', requires_cryptography=False, iv_length=0, salt_length=0,
    ),
    Integrity.AUTH_HMAC_SHA2_384_192: IntegritySuite(
        integrity=Integrity.AUTH_HMAC_SHA2_384_192, digest='sha384', icv_length=24, key_size=48,
        mac='hmac', requires_cryptography=False, iv_length=0, salt_length=0,
    ),
    Integrity.AUTH_HMAC_SHA2_512_256: IntegritySuite(
        integrity=Integrity.AUTH_HMAC_SHA2_512_256, digest='sha512', icv_length=32, key_size=64,
        mac='hmac', requires_cryptography=False, iv_length=0, salt_length=0,
    ),
}  # type: dict[Integrity, IntegritySuite]
