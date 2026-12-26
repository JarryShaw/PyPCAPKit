================
Module Utilities
================

.. module:: pcapkit.utilities

:mod:`pcapkit.utilities` holds the cross-cutting services :mod:`pcapkit` is
built with, and imports nothing from :mod:`pcapkit` outside itself (see
:ref:`utilities-or-corekit`):

* user-refined exceptions and warnings, and logging;
* the tunable limits of :mod:`~pcapkit.utilities.config`;
* a :mod:`compatibility layer <pcapkit.utilities.compat>`, timestamp conversion,
  sequence-number arithmetic, the :mod:`lines <pcapkit.utilities.lines>` text
  protocols exchange, and pickle reductions;
* the :mod:`checks <pcapkit.utilities.conformance>` a reader makes of a value
  that breaks a format or value rule, or that no rule covers but is odd;
* the :mod:`context variables <pcapkit.utilities.contextvars>` its modules
  share, :mod:`lazy imports <pcapkit.utilities.importlib>` for a package's
  exports, an :mod:`abstract-class check <pcapkit.utilities.inspect>` that
  reads no interpreter flag, a :mod:`callback runner
  <pcapkit.utilities.callbacks>` that a raising callback does not stop, and
  :mod:`keyword aliases <pcapkit.utilities.functools>`;
* wrappers around third-party libraries.

.. toctree::
   :maxdepth: 2

   exceptions
   warnings
   logging
   config
   chardet
   compat
   datetime
   seqnum
   lines
   pickle
   conformance
   contextvars
   importlib
   inspect
   callbacks
   functools
