Configuration
=============

.. module:: pcapkit.utilities.config

:mod:`pcapkit.utilities.config` holds every tunable limit of :mod:`pcapkit`
(:issue:`1726`), the checksum `flags`_ and the engine `choices`_. Each is read
from a ``PCAPKIT_*`` environment variable once, when the module is imported. For
a limit:

* A value that is not an integer, or is below the variable's minimum, warns with
  a :exc:`~pcapkit.utilities.warnings.ConfigWarning` and falls back to the
  default.
* A limit takes ``-1`` for no limit. That, or a value above the default, is
  accepted and warns with a :exc:`~pcapkit.utilities.warnings.ConfigWarning`
  naming the risk below.

Each warning names the variable and the value it was given, e.g.
``PCAPKIT_FALLBACK_LIMIT='-7' is not an integer of at least 0, or -1 for no
limit; using the default, 10000``. It obeys the warning filters, so under
:option:`-W error <-W>` or ``PYTHONWARNINGS=error`` an out-of-range value makes
``import pcapkit`` raise :exc:`~pcapkit.utilities.warnings.ConfigWarning`.

Readers look each value up as ``config.<NAME>`` at call time, so patching a name
here reaches every engine and protocol that reads it.

The :mod:`pcapkit.vendor` crawlers' :envvar:`PCAPKIT_VENDOR_RETRY`,
:envvar:`PCAPKIT_CI_MODE`, :envvar:`PCAPKIT_HTTP_PROXY` and
:envvar:`PCAPKIT_HTTPS_PROXY` are documented under :ref:`vendor-variables`.
:mod:`pcapkit.vendor.default` reads them, the retry and CI ones with the
:ref:`readers <config-readers>` below.

:envvar:`PCAPKIT_DEVMODE`, :envvar:`PCAPKIT_VERBOSE` and :envvar:`PCAPKIT_SPHINX`
are read by :mod:`pcapkit.utilities.logging`, which needs them while it loads
and so cannot import this module. A bad value of one falls back to off, and is
reported with a :exc:`~pcapkit.utilities.warnings.ConfigWarning` once
:mod:`pcapkit.utilities.warnings` has loaded.

.. versionadded:: 1.5.0

Limits
------

.. list-table::
   :header-rows: 1

   * - Variable
     - Default
     - Accepted
     - Risk past the default, or at ``-1``
   * - :envvar:`PCAPKIT_FRAME_LAYER_LIMIT`
     - ``64``
     - ``>= 0``, or ``-1``
     - Python's recursion limit: a deep frame may raise :exc:`RecursionError`
       (:issue:`1610`)
   * - :envvar:`PCAPKIT_EXTENSION_HEADER_LIMIT`
     - ``32``
     - ``>= 0``, or ``-1``
     - as above, once :envvar:`PCAPKIT_FRAME_LAYER_LIMIT` is raised too
   * - :envvar:`PCAPKIT_IPV6_TCP_WARNED_LIMIT`
     - ``32``
     - ``>= 0``, or ``-1``
     - each capture remembered pins one packet in memory
   * - :envvar:`PCAPKIT_TCP_GAP_LIMIT`
     - ``16777216``
     - ``>= 0``, or ``-1``
     - a TCP gap that wide is zero-filled in memory, up to 2 GiB at ``-1``
       (:issue:`2546`)
   * - :envvar:`PCAPKIT_FALLBACK_LIMIT`
     - ``10000``
     - ``>= 0``, or ``-1``
     - a large or endless object graph is dumped without bound
   * - :envvar:`PCAPKIT_TRACE_OPEN_FILE_LIMIT`
     - ``64``
     - ``>= 0``, or ``-1``
     - each open flow file holds a file descriptor, so many flows at once can
       exhaust the process limit (:issue:`2815`)
   * - :envvar:`PCAPKIT_DETECT_CACHE_SIZE`
     - ``1024``
     - ``>= 0``, or ``-1``
     - the cache retains every bytestring it was asked about
   * - :envvar:`PCAPKIT_READ_CHUNK`
     - ``1048576``
     - ``>= 1``, or ``-1``
     - a bogus record length allocates that much in one read
   * - :envvar:`PCAPKIT_MAX_ZERO_PAD_LENGTH`
     - ``262144``
     - ``>= 0``, or ``-1`` to lift the ceiling and the running budget
     - a hostile capture's declared length is zero-filled in memory
       (:issue:`554`)
   * - :envvar:`PCAPKIT_MAX_ZERO_PAD_SHORTFALL`
     - ``65536``
     - ``>= 0``, or ``-1`` to disable the running budget
     - lying lengths amplify into memory without being charged (:issue:`573`)
   * - :envvar:`PCAPKIT_ZERO_PAD_BUDGET_RATIO`
     - ``16``
     - ``>= 0``, or ``-1`` to lift the running budget
     - as above, per octet actually read (:issue:`573`)

.. envvar:: PCAPKIT_FRAME_LAYER_LIMIT

   Sets :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`.

.. envvar:: PCAPKIT_EXTENSION_HEADER_LIMIT

   Sets :data:`~pcapkit.utilities.config.EXTENSION_HEADER_LIMIT`.

.. envvar:: PCAPKIT_IPV6_TCP_WARNED_LIMIT

   Sets :data:`~pcapkit.utilities.config.IPV6_TCP_WARNED_LIMIT`.

.. envvar:: PCAPKIT_TCP_GAP_LIMIT

   Sets :data:`~pcapkit.utilities.config.TCP_GAP_LIMIT`.

   .. versionadded:: 1.6.0

.. envvar:: PCAPKIT_FALLBACK_LIMIT

   Sets :data:`~pcapkit.utilities.config.FALLBACK_LIMIT`.

.. envvar:: PCAPKIT_TRACE_OPEN_FILE_LIMIT

   Sets :data:`~pcapkit.utilities.config.TRACE_OPEN_FILE_LIMIT`. ``0`` reopens a
   flow's file for each frame.

   .. versionadded:: 1.7.0

.. envvar:: PCAPKIT_DETECT_CACHE_SIZE

   Sets :data:`~pcapkit.utilities.config.DETECT_CACHE_SIZE`. Read once, when
   :mod:`pcapkit.utilities.chardet` is imported.

.. envvar:: PCAPKIT_READ_CHUNK

   Sets :data:`~pcapkit.utilities.config.READ_CHUNK`.

.. envvar:: PCAPKIT_MAX_ZERO_PAD_LENGTH

   Sets :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_LENGTH`.

.. envvar:: PCAPKIT_MAX_ZERO_PAD_SHORTFALL

   Sets :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_SHORTFALL`.

.. envvar:: PCAPKIT_ZERO_PAD_BUDGET_RATIO

   Sets :data:`~pcapkit.utilities.config.ZERO_PAD_BUDGET_RATIO`.

.. autodata:: pcapkit.utilities.config.FRAME_LAYER_LIMIT
.. autodata:: pcapkit.utilities.config.EXTENSION_HEADER_LIMIT
.. autodata:: pcapkit.utilities.config.IPV6_TCP_WARNED_LIMIT
.. autodata:: pcapkit.utilities.config.TCP_GAP_LIMIT
.. autodata:: pcapkit.utilities.config.FALLBACK_LIMIT
.. autodata:: pcapkit.utilities.config.TRACE_OPEN_FILE_LIMIT
.. autodata:: pcapkit.utilities.config.DETECT_CACHE_SIZE
.. autodata:: pcapkit.utilities.config.READ_CHUNK
.. autodata:: pcapkit.utilities.config.MAX_ZERO_PAD_LENGTH
.. autodata:: pcapkit.utilities.config.MAX_ZERO_PAD_SHORTFALL
.. autodata:: pcapkit.utilities.config.ZERO_PAD_BUDGET_RATIO

Flags
-----

The checksum flags (:issue:`2471`) and the OSPFv3 one (:issue:`4323`) take the values :func:`read_flag` accepts,
and a bad value warns and falls back to the default.

.. versionadded:: 1.6.0

.. list-table::
   :header-rows: 1

   * - Variable
     - Default
     - Effect
   * - :envvar:`PCAPKIT_CHECKSUM_VERIFY`
     - off
     - parsing verifies each checksum and records the outcome
   * - :envvar:`PCAPKIT_CHECKSUM_COMPUTE`
     - on
     - construction computes a checksum the caller leaves out
   * - :envvar:`PCAPKIT_OSPFV3_EXPECT_AT`
     - off
     - OSPFv3 reads the octets past an LSR, LSU or LSAck as an Authentication Trailer

.. envvar:: PCAPKIT_CHECKSUM_VERIFY

   Sets :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.

.. envvar:: PCAPKIT_CHECKSUM_COMPUTE

   Sets :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`.

.. envvar:: PCAPKIT_OSPFV3_EXPECT_AT

   Sets :data:`~pcapkit.utilities.config.OSPFV3_EXPECT_AT`.

   .. versionadded:: 1.13.0

.. autodata:: pcapkit.utilities.config.CHECKSUM_VERIFY
.. autodata:: pcapkit.utilities.config.CHECKSUM_COMPUTE
.. autodata:: pcapkit.utilities.config.OSPFV3_EXPECT_AT

Choices
-------

A choice is unset unless it names one of the values its row accepts, read as
:func:`read_choice` reads it, and an unknown value warns and leaves it unset.

.. versionadded:: 1.10.0

.. list-table::
   :header-rows: 1

   * - Variable
     - Default
     - Accepted
     - Effect
   * - :envvar:`PCAPKIT_MIMIC`
     - unset
     - ``wireshark``, ``dpkt``, ``scapy``
     - each site where that engine departs from an RFC follows the engine's
       behaviour, on read and on build (:ref:`mimic-mode`)

.. envvar:: PCAPKIT_MIMIC

   Sets :data:`~pcapkit.utilities.config.MIMIC`.

.. autodata:: pcapkit.utilities.config.MIMIC

.. autoclass:: pcapkit.utilities.config.MimicEngine
   :members: WIRESHARK, DPKT, SCAPY

.. _config-readers:

Readers
-------

Every variable above, and any a module keeps of its own, is read with these, so
a bad value is reported the same way.

.. autofunction:: pcapkit.utilities.config.read_limit
.. autofunction:: pcapkit.utilities.config.read_flag
.. autofunction:: pcapkit.utilities.config.read_choice
