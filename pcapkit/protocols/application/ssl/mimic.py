# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SSL
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SSL, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
import types
from typing import TYPE_CHECKING

from pcapkit.protocols.application.ssl.const import _SCAPY_CURVE_NAMES, _SCAPY_CURVES
from pcapkit.protocols.application.ssl.data import ServerDHParams as Data_ServerDHParams
from pcapkit.protocols.application.ssl.data import ServerECDHParams as Data_ServerECDHParams
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Any, Optional

__all__ = ['MIMIC_RULES']


#: Cached |cryptography|_ modules, see :func:`_load_cryptography`. It is
#: :data:`NotImplemented` before the import is attempted and :data:`None` once
#: it has failed, so a missing dependency is not retried on every key.
_CRYPTO = NotImplemented  # type: Any


def _load_cryptography() -> 'Optional[types.SimpleNamespace]':
    """Load the optional |cryptography|_ modules Scapy imports a ``key_exchange`` with.

    Returns:
        The modules, by name, and ``unsupported`` the exception of a curve the
        backend lacks; or :data:`None` when |cryptography|_ is not installed.

    """
    global _CRYPTO  # pylint: disable=global-statement

    if _CRYPTO is NotImplemented:
        try:
            # pylint: disable=import-outside-toplevel
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
        except ImportError:
            _CRYPTO = None
        else:
            _CRYPTO = types.SimpleNamespace(ec=ec, x448=x448, x25519=x25519, unsupported=UnsupportedAlgorithm)
    return _CRYPTO


def _scapy_imports(group: 'int', key: 'bytes') -> 'bool':
    """Whether Scapy 2.8.0's ``_tls_named_groups_import`` imports ``key`` as a public key of ``group``.

    It imports a key of a curve :data:`~pcapkit.protocols.application.ssl.const._SCAPY_CURVE_NAMES`
    names through |cryptography|_, and of no other group a failure can come from
    (:file:`scapy/layers/tls/crypto/groups.py`). An X25519 or X448 key passes
    where the backend lacks the curve, as ``crypto_valid_advanced`` then skips
    its import. Every key passes where |cryptography|_ is missing, a
    conservative choice: Scapy then dissects no TLS record at all, failing on
    the ``HMAC`` it lacks (:file:`scapy/layers/tls/crypto/h_mac.py`), so there
    is no reading to follow.

    Args:
        group: ``NamedGroup`` of the key.
        key: Its ``key_exchange``.

    Returns:
        Whether the import passes, or is skipped.

    """
    name = _SCAPY_CURVE_NAMES.get(group)
    crypto = _load_cryptography()
    if name is None or crypto is None:
        return True
    try:
        if name == 'x25519':
            crypto.x25519.X25519PublicKey.from_public_bytes(key)
        elif name == 'x448':
            crypto.x448.X448PublicKey.from_public_bytes(key)
        else:
            curve = crypto.ec._CURVE_TYPES[name]  # pylint: disable=protected-access
            crypto.ec.EllipticCurvePublicKey.from_encoded_point(curve() if isinstance(curve, type) else curve, key)
    except crypto.unsupported:
        return name in ('x25519', 'x448')
    except Exception:  # pylint: disable=broad-except
        return False
    return True


def _scapy_unloaded(params: 'Data_ServerDHParams | Data_ServerECDHParams') -> 'bool':
    """Whether Scapy 2.8.0's ``register_pubkey`` loads no key from a ``ServerKeyExchange``'s
    ``params``, so that its ``post_dissection`` fails and Scapy keeps the message as ``Raw``
    (:file:`scapy/layers/tls/keyexchange.py`).

    ``ServerDHParams`` reads each vector as an integer with ``pkcs_os2ip``, which fails on
    an empty one, and builds the group with |cryptography|_'s ``DHParameterNumbers``,
    which refuses a ``dh_p`` under 512 bits or a ``dh_g`` under 2. The check OpenSSL then
    makes of the group is not followed, as it would run the finite-field Diffie-Hellman
    |cryptography|_ deprecates, which :mod:`pcapkit.foundation.engines.scapy` notes
    :mod:`pcapkit` never runs. ``ServerECDHNamedCurveParams`` imports its point as
    ``_tls_named_groups_import`` imports a ``key_share``'s (:func:`_scapy_imports`), an
    empty one of a curve :data:`~pcapkit.protocols.application.ssl.const._SCAPY_CURVES`
    holds failing as an empty ``key_exchange`` does.

    Args:
        params: Parameters of the ``ServerKeyExchange``.

    Returns:
        Whether the load fails.

    """
    if isinstance(params, Data_ServerDHParams):
        if not (params.dh_p and params.dh_g and params.dh_ys):
            return True
        return int.from_bytes(params.dh_p, 'big').bit_length() < 512 or int.from_bytes(params.dh_g, 'big') < 2
    curve = int(params.named_curve)
    if not params.public:
        return curve in _SCAPY_CURVES
    return not _scapy_imports(curve, params.public)


def _dtls(dtls: 'bool', *_: 'Any') -> 'bool':
    """Whether the record is DTLS's, which neither DPKT nor Scapy dissects."""
    return dtls


def _wireshark_refuses(dtls: 'bool', refused_by: 'tuple[str, ...]', *_: 'Any') -> 'bool':  # pylint: disable=unused-argument
    """Whether Wireshark refuses a value :meth:`SSL._conform` reports: where ``refused_by`` names it."""
    return 'wireshark' in refused_by


def _dpkt_refuses(dtls: 'bool', refused_by: 'tuple[str, ...]', *_: 'Any') -> 'bool':  # pylint: disable=unused-argument
    """Whether DPKT refuses a value :meth:`SSL._conform` reports: where ``refused_by`` names it."""
    return 'dpkt' in refused_by


def _scapy_refuses(dtls: 'bool', refused_by: 'tuple[str, ...]', *_: 'Any') -> 'bool':  # pylint: disable=unused-argument
    """Whether Scapy refuses a value :meth:`SSL._conform` reports: where ``refused_by`` names it."""
    return 'scapy' in refused_by


def _wireshark_flags(dtls: 'bool', refused_by: 'tuple[str, ...]',  # pylint: disable=unused-argument
                     flagged_by: 'tuple[str, ...]') -> 'bool':
    """Whether Wireshark flags a value :meth:`SSL._conform` reports: where ``flagged_by`` names it."""
    return 'wireshark' in flagged_by


def _dpkt_flags(dtls: 'bool', refused_by: 'tuple[str, ...]',  # pylint: disable=unused-argument
                flagged_by: 'tuple[str, ...]') -> 'bool':
    """Whether DPKT flags a value :meth:`SSL._conform` reports: where ``flagged_by`` names it."""
    return 'dpkt' in flagged_by


def _scapy_flags(dtls: 'bool', refused_by: 'tuple[str, ...]',  # pylint: disable=unused-argument
                 flagged_by: 'tuple[str, ...]') -> 'bool':
    """Whether Scapy flags a value :meth:`SSL._conform` reports: where ``flagged_by`` names it."""
    return 'scapy' in flagged_by


def _scapy_unloaded_params(dtls: 'bool',  # pylint: disable=unused-argument
                           params: 'Data_ServerDHParams | Data_ServerECDHParams') -> 'bool':
    """Whether Scapy refuses a ``ServerKeyExchange``'s ``params``: where
    :func:`_scapy_unloaded` finds it loads no key from them."""
    return _scapy_unloaded(params)


#: Each site's verdicts, as :class:`~pcapkit.utilities.conformance.Rule` records
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads (:ref:`mimic-mode-ssl`).
MIMIC_RULES = RuleSet(
    # A value SSL._conform reports, given the record's DTLS-ness and the site's refused_by
    # and flagged_by. Wireshark's dissectors, in packet-tls.c, packet-dtls.c and
    # packet-tls-utils.c, read every other value on silently, and so do DPKT's and Scapy's
    # TLS ones; neither dissects DTLS.
    Rule('ssl', ('dpkt', 'scapy'), None, when=_dtls),
    Rule('ssl', 'wireshark', 'refuse', when=_wireshark_refuses),
    Rule('ssl', 'dpkt', 'refuse', when=_dpkt_refuses),
    Rule('ssl', 'scapy', 'refuse', when=_scapy_refuses),
    Rule('ssl', 'wireshark', 'flag', when=_wireshark_flags),
    Rule('ssl', 'dpkt', 'flag', when=_dpkt_flags),
    Rule('ssl', 'scapy', 'flag', when=_scapy_flags),
    Rule('ssl', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # A TrustedAuthority of an IdentifierType RFC 6066 does not define, for which
    # ssl_dissect_hnd_hello_ext_trusted_ca_keys reads no identifier.
    Rule('identifier_type', 'wireshark', 'accept'),
    # A ServerKeyExchange's params Scapy's register_pubkey loads no key from, keeping the message Raw.
    Rule('server_key_exchange', 'scapy', None, when=_dtls),
    Rule('server_key_exchange', 'scapy', 'refuse', when=_scapy_unloaded_params),
    Rule('server_key_exchange', 'scapy', 'accept'),
)
