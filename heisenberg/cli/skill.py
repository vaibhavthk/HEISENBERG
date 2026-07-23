"""`heisenberg skill` (cli/skill.py) - install the agent SKILL.md."""

from __future__ import annotations

from pathlib import Path

import typer

skill_app = typer.Typer(help="Manage the agent skill (SKILL.md).")


def _default_skill_path() -> Path:
    """Locate the packaged SKILL.md (package data first, repo second)."""
    from importlib import resources

    try:
        pkg_root = resources.files("heisenberg")  # type: ignore[attr-defined]
        candidate = Path(str(pkg_root)) / "data" / "SKILL.md"
        if candidate.is_file():
            return candidate
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass
    repo_root = Path(__file__).resolve().parents[3]
    return repo_root / "skills" / "heisenberg-apk" / "SKILL.md"


@skill_app.command(name="install")
def install(
    dest: Path = typer.Option(
        None,
        "--dest",
        help="Skills root (default: ~/.claude/skills).",
    ),
) -> None:
    """Install skills/heisenberg-apk/SKILL.md for Claude Code / agents."""
    from heisenberg.cli import rendering

    source = _default_skill_path()
    if not source.is_file():
        rendering.fail_usage(f"SKILL.md not found next to the package ({source})")
        return

    root = dest or Path.home() / ".claude" / "skills"
    target_dir = root / "heisenberg-apk"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "SKILL.md"
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")

    rendering.stdout_console.print(f"installed [bold]{target}[/bold]")
    raise typer.Exit(0)


@skill_app.command(name="show")
def show() -> None:
    """Print the packaged SKILL.md."""
    from heisenberg.cli import rendering

    source = _default_skill_path()
    if not source.is_file():
        from heisenberg.cli.rendering import stderr_console

        stderr_console.print(f"[red]error:[/red] SKILL.md not found ({source})")
        raise typer.Exit(2)
    rendering.stdout_console.print(source.read_text(encoding="utf-8"))
    raise typer.Exit(0)
