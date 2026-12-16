# Previous Versions

* [Version 2.1.0 to 2.2.0](./docs/changes/2.2.0.md)
* [Version 2.2.0 to 2.3.0](./docs/changes/2.3.0.md)
* [Version 2.3.0 to 2.4.0](./docs/changes/2.4.0.md)
* [Version 2.4.0 to 2.5.0](./docs/changes/2.5.0.md)
* [Version 2.5.0 to 2.5.1](./docs/changes/2.5.1.md)
* [Version 2.5.1 to 2.6.0](./docs/changes/2.6.0.md)
* [Version 2.6.0 to 2.7.0](./docs/changes/2.7.0.md)
* [Version 2.7.0 to 2.8.0](./docs/changes/2.8.0.md)
* [Version 2.8.0 to 2.9.0](./docs/changes/2.9.0.md)
* [Version 2.9.0 to 2.9.1](./docs/changes/2.9.1.md)
* [Version 2.9.1 to 2.9.2](./docs/changes/2.9.2.md)
* [Version 2.9.2 to 2.10.0](./docs/changes/2.10.0.md)
* [Version 2.10.0 to 2.11.0](./docs/changes/2.11.0.md)
* [Version 2.11.0 to 2.12.0](./docs/changes/2.12.0.md)
* [Version 2.12.0 to 2.12.1](./docs/changes/2.12.1.md)
* [Version 2.12.1 to 2.13.0](./docs/changes/2.13.0.md)
* [Version 2.13.0 to 2.13.1](./docs/changes/2.13.1.md)
* [Version 2.13.1 to 2.13.2](./docs/changes/2.13.2.md)
* [Version 2.13.2 to 2.14.0](./docs/changes/2.14.0.md)
* [Version 2.14.0 to 2.15.0](./docs/changes/2.15.0.md)
* [Version 2.15.0 to 2.16.0](./docs/changes/2.16.0.md)
* [Version 2.16.0 to 2.17.0](./docs/changes/2.17.0.md)
* [Version 2.17.0 to 2.17.1](./docs/changes/2.17.1.md)
* [Version 2.17.1 to 2.18.0](./docs/changes/2.18.0.md)
* [Version 2.18.0 to 2.19.0](./docs/changes/2.19.0.md)
* [Version 2.19.0 to 2.20.0](./docs/changes/2.20.0.md)

# Latest Version

* **[Version 2.20.0 to 2.20.1](./docs/changes/2.20.1.md)**

# Planned for Next Version

## Bug Fixes

* [GH-962](https://github.com/apache/mina-sshd/issues/962) `GitPackCommand` now enables JGit's connectivity check on `ReceivePack` by default, so a push referencing objects that are neither in the received pack nor reachable in the repository (e.g. a commit whose parent is missing) is rejected instead of updating the ref to an incomplete history. A `GitPackConfiguration` can still explicitly disable the check.

* [GH-929](https://github.com/apache/mina-sshd/issues/929) Load heartbeat properties when heartbeats are started in `ClientConnectionService.startHeartBeat()`
* [GH-935](https://github.com/apache/mina-sshd/issues/935) `SttySupport`: use `Locale.ROOT` when matching pty mode names, so that `stty -a` output is parsed correctly under Turkish and other locales with non-ASCII case mappings

## New Features


## Potential Compatibility Issues


## Major Code Re-factoring

