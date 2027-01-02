# -*- coding: utf-8 -*-
"""TALIv1 - Transport Adapter Layer Interface version 1.0
============================================================

.. module:: pcapkit.protocols.application.taliv1.protocol

:mod:`pcapkit.protocols.application.taliv1.protocol` holds
:class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1`, the extractor for
version 1.0 of the Transport Adapter Layer Interface (TALI) [:rfc:`3094`]. Its
layout, parsing and construction are those of
:class:`~pcapkit.protocols.application.tali.protocol.TALI`; it checks a message
against the LENGTH values of Table 3 (:rfc:`3094#section-3.1`), which hold no
``mgmt``, ``xsrv`` or ``spcl`` OPCODE.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.application.tali.data import TALI as Data_TALI
from pcapkit.protocols.application.tali.protocol import TALI
from pcapkit.protocols.application.tali.schema import TALI as Schema_TALI

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['TALIv1']


# NOTE: ``schema`` and ``data`` are restated: with no such modules in this package,
# ProtocolBase.__init_subclass__ would bind Raw's. C_Tag does the same.
class TALIv1(TALI, schema=Schema_TALI, data=Data_TALI):
    """This class implements Transport Adapter Layer Interface version 1.0.

    .. versionadded:: 1.12.0

    """

    _version = '1.0'  # type: Literal["1.0"]

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["TALIv1"]]:  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('TALIv1',)
