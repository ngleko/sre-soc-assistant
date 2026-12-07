# Contributing

```bash
make install   # dependencies + git hooks
make check     # must pass before any pull request
```

- **Commits** follow [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`, `refactor:`).
- **Tests** never need a live model: mock Ollama with `respx`. Tests that do need one are marked
  `@pytest.mark.live`.
- **Safety rules are code, not prompts**: any change that lets model output trigger an action must
  go through the policy engine and come with a test.
- Significant design changes get an [ADR](docs/adr/README.md).
