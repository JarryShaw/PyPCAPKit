Checksums
=========

.. module:: pcapkit.corekit.checksum

:mod:`pcapkit.corekit.checksum` holds one module per checksum family the
protocols compute and verify, so that a new family sits beside the others
(:issue:`2580`), and :mod:`~pcapkit.corekit.checksum.spec` the declaration
through which a protocol class names its checksum (:issue:`3945`).

.. versionadded:: 1.6.0

.. toctree::
   :maxdepth: 2

   internet
   crc
   spec
