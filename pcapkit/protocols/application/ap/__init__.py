# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""AP - 3GPP Application Protocols
=====================================

.. module:: pcapkit.protocols.application.ap

:mod:`pcapkit.protocols.application.ap` holds the abstract base of the 3GPP
application protocol family,
:class:`~pcapkit.protocols.application.ap.protocol.AP`, in
:mod:`~pcapkit.protocols.application.ap.protocol`, and the header schema and
data models its members share in :mod:`~pcapkit.protocols.application.ap.schema`
and :mod:`~pcapkit.protocols.application.ap.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.ap.protocol import AP

# Header Schemas
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

# Data Models
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.data import IE as Data_IE
from pcapkit.protocols.application.ap.data import BitString as Data_BitString
from pcapkit.protocols.application.ap.data import Choice as Data_Choice
from pcapkit.protocols.application.ap.data import Sequence as Data_Sequence

__all__ = ['AP']
