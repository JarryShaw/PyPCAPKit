# -*- coding: utf-8 -*-
"""Mimic Mode Tables for HIP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for HIP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Literal, Optional

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES', 'parameter_length_mimic']


def parameter_length_mimic(engine: 'str', param: 'Schema',  # pylint: disable=unused-argument
                           mismatch: 'LengthMismatch',  # pylint: disable=unused-argument
                           ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with a HIP parameter whose ``Length`` disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        param: Parameter unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        ``'accept'`` under Wireshark, as ``dissect_hip_common`` steps over each
        parameter by its ``Length`` and ``dissect_hip_tlv`` checks the ``Length``
        of no parameter the list reports; otherwise :data:`None`, as unset, as
        :ref:`mimic-mode-hip` lists (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.internet.hip.schema` (:issue:`4338`).

    """
    return 'accept' if engine == 'wireshark' else None


#: Each site's verdicts, by engine, on a parameter breaking a rule. The sites are an ``ENCRYPTED``
#: cipher other than the ``HIP_CIPHER`` suite's (``'cipher'``), and an ID list past
#: :data:`~pcapkit.protocols.internet.hip.const.ID_LIST_LIMIT` (``'id_list'``), neither of which
#: Wireshark's ``dissect_hip_tlv`` (:file:`dissectors/packet-hip.c`) checks; ``'id_list_kept'`` lays such
#: a list out (:ref:`mimic-mode-hip`).
MIMIC_RULES = RuleSet(
    Rule('cipher', 'wireshark', 'accept'),
    Rule('id_list', 'wireshark', 'accept'),
    # The IDs of such a list past the limit, which ``dissect_hip_tlv`` lists among the rest.
    Rule('id_list_kept', 'wireshark', 'whole'),
)
