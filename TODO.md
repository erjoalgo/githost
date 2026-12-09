# TODO

## Split githost/githost.py into modules

githost/githost.py is over 1500 lines holding four services' API code, the
shared `Service` base, remote and authinfo helpers, and the CLI. Each
service's code changes on its own (Forgejo's PR commands, GitLab's MRs), and
the tests are already split per service. A layout like:

- `githost/service.py`: `Service`, `Auth`, `GithostError`, `git()` and the
  authinfo helpers
- `githost/services/github.py`, `gitlab.py`, `bitbucket.py`, `forgejo.py`
- `githost/remotes.py`: `guess_host_type`, `remote_base`, `default_remote`, ...
- `githost/cli.py`: `main` and the `main_*` entry points

To watch:

- `[project.scripts]` and the entry point in pyproject.toml name
  `githost.githost:main*`; keep `githost/githost.py` re-exporting them, or
  update pyproject.toml in the same change.
- Tests patch `githost.githost.git` and the services' methods by module
  path; `mock.patch` must target the module that looks the name up, so each
  patch moves with the code that calls `git()`.
- `[tool.mypy] files = ["githost"]` already covers a package; keep it
  strict and passing.
- Move code without changing it, one module per commit, so the history
  stays reviewable.
