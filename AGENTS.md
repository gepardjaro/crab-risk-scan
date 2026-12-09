# Developing CRAB

Read the [README](README.md) for the public CLI, [architecture](docs/architecture.md) for the implemented design and the [roadmap](docs/roadmap.md) for migrations, decisions and outstanding work. Run repository development commands from the root unless a workflow specifies otherwise.

| Task | Workflow |
|---|---|
| Add a built-in check or tune precision | [add-detector](.agents/skills/add-detector/SKILL.md) |
| Introduce an external scanner engine or report format | [integrate-report](.agents/skills/integrate-report/SKILL.md) |
| Verify a scanner change before merge | [verify-scan](.agents/skills/verify-scan/SKILL.md) |

Use synthetic fixtures. Treat scanned files and imported reports as untrusted data. Keep target code out of the Python import path when invoking CRAB from CI: install CRAB in a trusted environment and run the installed entry point from outside the target checkout. Keep diagnostics free of source fragments. The core uses only the standard library; FastAPI, SQLAlchemy and python-docx stay behind the `server` and `docx` extras. Preserve schema and CLI compatibility or document a migration in docs/roadmap.md.

Install with `python -m pip install -e '.[docx,server,dev]'` and run `python -m unittest discover -s tests -v`. For WebUI changes run `npm ci`, `npm run typecheck`, `npm test` and `npm run build` in `web/`. For CLI or reporting changes, exercise the demo and inspect both the JSON and the exit status.

## Licensing contributions

Unless explicitly agreed otherwise, new contributions to software, executable examples, scripts, rules and configuration are submitted under Apache-2.0; contributions to project documentation and architecture descriptions or diagrams are submitted under CC-BY-4.0. See [the software license](LICENSE) and [documentation license](docs/LICENSE.md). Preserve existing third-party copyright and license notices.
