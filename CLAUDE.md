# API Shield — Development Notes

This is the source repo for API Shield. When running `sudo api-shield start`,
a separate CLAUDE.md is injected into the working directory to inform Claude
about the active restrictions.

## Project Structure

- `api_shield/` — Core package (proxy addon, namespace/pf management, CA lifecycle, CLI)
- `tests/` — pytest test suite (`uv run pytest tests/ -v`)
- `templates/` — Reference configs for users
- `hooks/` — Claude Code hook scripts (Tier 3 defense)

## Running Tests

```bash
uv run pytest tests/ -v
```
