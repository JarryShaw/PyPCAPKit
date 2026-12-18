IPsec Algorithms
================

.. module:: pcapkit.corekit.ipsec

:mod:`pcapkit.corekit.ipsec` contains what
:class:`~pcapkit.protocols.internet.esp.protocol.ESP` and
:class:`~pcapkit.protocols.internet.ah.protocol.AH` share: the integrity
algorithms an ICV is computed with, and the helpers that resolve an IKEv2
transform and infer and split an Extended Sequence Number (:issue:`2965`).
Which algorithms are implemented, and why the rest are not, is on
:ref:`ESP's algorithm support <esp-algorithm-support>`.

.. versionadded:: 1.11.0

   Moved here from ``pcapkit.protocols.internet.esp.protocol``:
   :class:`IntegritySuite`, :data:`INTEGRITY_SUITES`, and
   :func:`resolve_transform`, there ``_resolve`` and now public.

.. autoclass:: pcapkit.corekit.ipsec.IntegritySuite
   :members:
   :undoc-members:
   :show-inheritance:

.. autodata:: pcapkit.corekit.ipsec.INTEGRITY_SUITES
   :no-value:

.. autofunction:: pcapkit.corekit.ipsec.resolve_transform

.. autofunction:: pcapkit.corekit.ipsec.extend_sequence

.. autofunction:: pcapkit.corekit.ipsec.split_sequence
