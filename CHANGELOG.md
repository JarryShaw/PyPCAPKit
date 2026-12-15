## 1.11.2 -- 2026-12-15

A bug-fix release: `dictdumper` is required below 1, since DictDumper 1.0 rejects the keywords pcapkit passes its writers. It is not a breaking change.

- **Changed** -- `dictdumper` is required below 1, as `>=0.8.5,<1`, where it had no upper bound ([#3698](https://github.com/JarryShaw/PyPCAPKit/issues/3698), [#3701](https://github.com/JarryShaw/PyPCAPKit/pull/3701)). DictDumper 1.0 rejects the keywords pcapkit passes its JSON, PLIST and Tree writers, so the cap holds until [#3699](https://github.com/JarryShaw/PyPCAPKit/issues/3699) ports to it.

---

Full changelog: <https://jarryshaw.github.io/PyPCAPKit/changelog.html>
