# -*- coding: utf-8 -*-
"""SSLv3 - Secure Sockets Layer version 3
============================================

.. module:: pcapkit.protocols.application.sslv3.protocol

:mod:`pcapkit.protocols.application.sslv3.protocol` holds
:class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3`, the extractor for
Secure Sockets Layer version 3 (SSLv3) [*]_, whose record is the one
:mod:`pcapkit.protocols.application.tls.protocol` describes.

Nothing dispatches to :class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3`:
an SSLv3 record parses as :class:`~pcapkit.protocols.application.tls.protocol.TLS`
with alias ``SSLv3``.

.. [*] https://datatracker.ietf.org/doc/html/rfc6101

.. versionadded:: 1.6.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.application.tls.data import TLS as Data_TLS
from pcapkit.protocols.application.tls.protocol import TLS
from pcapkit.protocols.application.tls.schema import TLS as Schema_TLS

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['SSLv3']


class SSLv3(TLS, schema=Schema_TLS, data=Data_TLS):
    """This class implements Secure Sockets Layer version 3.

    Dispatch never constructs it: an SSLv3 record parses as
    :class:`~pcapkit.protocols.application.tls.protocol.TLS` with
    :attr:`~pcapkit.protocols.application.tls.protocol.TLS.alias` ``'SSLv3'``. Like
    :class:`~pcapkit.protocols.link.inarp.protocol.InARP` to
    :class:`~pcapkit.protocols.link.arp.protocol.ARP`, it narrows :meth:`id`, and the
    alias it reads before :meth:`read` names a tier.

    .. versionchanged:: 1.12.0

       Its alias reads ``'SSLv3'`` before a record is read, where it read ``'TLS'``
       (:issue:`3719`).

    """

    #: ``'SSLv3'`` until :meth:`read` names the tier on the wire.
    _alias = 'SSLv3'  # type: Literal["TLS", "SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["SSLv3"]]:  # type: ignore[override]
        """Index ID of the protocol."""
        return ('SSLv3',)
