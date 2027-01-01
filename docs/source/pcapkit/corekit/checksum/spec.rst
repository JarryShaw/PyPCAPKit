Checksum Declarations
=====================

.. module:: pcapkit.corekit.checksum.spec

:mod:`pcapkit.corekit.checksum.spec` contains
:class:`~pcapkit.corekit.checksum.spec.Checksum`, which a protocol class
declares as its ``__checksum__`` to name its checksum field, the algorithm
computing it, whether it covers the enclosing IP layer's pseudo-header, and the
hooks giving the octets it covers from the
:class:`~pcapkit.corekit.checksum.spec.Context` the enclosing layer hands a
parse or a construction. :func:`~pcapkit.corekit.checksum.spec.verify_declared`
and :func:`~pcapkit.corekit.checksum.spec.compute_declared` read that
declaration (:issue:`3945`). They alone read
:data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` and
:data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` for the checksum a protocol
declares, so every declared checksum honours both flags alike. It imports nothing from
:mod:`pcapkit.protocols`, which builds on it (:issue:`2580`).

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.corekit.checksum.spec.Checksum
   :members:

.. autoclass:: pcapkit.corekit.checksum.spec.Context
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.checksum.spec.Cover
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.checksum.spec.Offload
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.checksum.spec.Algorithm
   :members:
   :show-inheritance:

.. autodata:: pcapkit.corekit.checksum.spec.INTERNET
   :no-value:

.. autodata:: pcapkit.corekit.checksum.spec.MESSAGE
   :no-value:

.. autofunction:: pcapkit.corekit.checksum.spec.verify_declared
.. autofunction:: pcapkit.corekit.checksum.spec.compute_declared
.. autofunction:: pcapkit.corekit.checksum.spec.no_ipv6_pseudo
