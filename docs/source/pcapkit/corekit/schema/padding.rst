Padding Arithmetic
==================

.. module:: pcapkit.corekit.schema.padding

:mod:`pcapkit.corekit.schema.padding` counts the octets of padding that take a
length to a boundary, for the padding fields, the schemas' ``length`` callbacks, the
protocols' makers and the capture engines alike, and makes and checks the padding a
protocol aligns its options with (:issue:`3945`).

.. versionadded:: 1.6.0

.. autofunction:: pcapkit.corekit.schema.padding.pad_length
.. autofunction:: pcapkit.corekit.schema.padding.make_pad_options
.. autofunction:: pcapkit.corekit.schema.padding.pad_option_length
.. autofunction:: pcapkit.corekit.schema.padding.check_padding
