# Working on the agent

Read [README.md](README.md) for what the agent does and
[docs/development.md](docs/development.md) for the map of the code and its tests.

- `cargo xtask check` has to pass. A change of the kill switch also needs its
  [end-to-end test](docs/exit.md#verify).
- Tests live in the `tests/` directory of each crate, not in `src/`. A fixed bug gets a
  test that fails without the fix.
- No `unsafe` code, except for the macOS calls in `abyss-portmap` and the Windows calls in `abyss-win`. An error message holds no key, token, link or file
  content.
- `protocol/v1` is the contract with the panel, and older panels and agents stay in use:
  add fields, never change or remove them. The types are generated from its schemas.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org).
  Versions and the changelog are written by release-please.
