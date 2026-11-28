## 1.9.1 -- unreleased

A bug-fix release: on PyPy 3.12 and later the `crypto` and `all` extras leave out `cryptography`, where no release of it imports, and two aliases defined for type checking alone are spelled as Python 3.8 accepts them. Neither changes how `pcapkit` behaves, and neither is a breaking change.

- **Changed** -- On PyPy 3.12 and later, the `crypto` and `all` extras no longer install `cryptography` ([#3201](https://github.com/JarryShaw/PyPCAPKit/issues/3201), [#3203](https://github.com/JarryShaw/PyPCAPKit/pull/3203)). No release of it ships a `pp312` wheel, so pip built one from the sdist, compiling Rust, and it failed to import. PyPy 3.11 still installs it, and PyPy before 3.11 keeps the cap below 46 ([#2040](https://github.com/JarryShaw/PyPCAPKit/issues/2040)). On PyPy 3.12, as with that build, an encrypted ESP payload is not decrypted and a HIP signature is reported as `UNSUPPORTED`.

- **Fixed** -- `RDataConstructor` in `pcapkit.protocols.application.dns.protocol` and `ControlConstructor` in `pcapkit.protocols.link.ppp.protocol`, aliases defined only under `TYPE_CHECKING`, are quoted ([#3191](https://github.com/JarryShaw/PyPCAPKit/issues/3191), [#3192](https://github.com/JarryShaw/PyPCAPKit/pull/3192)). They subscripted `dict` and `collections.abc.Mapping` unquoted, which only Python 3.9 and later accept, so vermin put the minimum Python at 3.9, above the `requires-python` floor of 3.8. Nothing changes at run time, and a test sweeps `pcapkit` for the pattern.

---

Full changelog: <https://jarryshaw.github.io/PyPCAPKit/changelog.html>
