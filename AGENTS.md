# Working rules for this repository

This tool points an autonomous scanner at networks. Treat every change as a safety change.

1. **Branches and commits.** Work on a topic branch, never on `main`. Commit and push only when the owner asks.
2. **Tests.** Every behaviour change gets a test, and a defence gets a test that fails when the defence is removed (run the suite against a deliberately broken copy). `npm test` must pass. Say what you ran and what you did not.
3. **Secrets.** Never put a key, token or model output in code, tests, logs, docs or commit messages. The key must stay out of every command line and out of the scanner container.
4. **Targets.** Nothing outside private address space may ever be accepted as a target. Do not loosen `src/targets.js` without changing the design doc and the tests deliberately.
5. **Docker.** Touch only objects named `lanscan-*`. Live runs on a VM use their own `spk-*` names and are removed afterwards. Ask before anything destructive.
6. **Docs.** Write what was verified, what was only read, and what is assumed, with the environment. Diagrams are Mermaid.
7. **Licence.** ARTEX is AGPL-3.0. Do not copy its source into this repository or bundle its image in a release without an explicit decision.
