from pathlib import Path
import os
import typer
from rich.console import Console
from rich.panel import Panel
from apiguard import __version__
from apiguard.scanner import scan_directory

app = typer.Typer(name="apiguard", help="Offline API security & IDOR static auditor.", add_completion=False)
console = Console()

SEVERITY_COLORS = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan"}

@app.command()
def scan(
    path: Path = typer.Argument(Path("."), help="Directory or Python file to audit"),
    fail_on_high: bool = typer.Option(True, "--fail/--no-fail", help="Exit with code 1 if High/Critical issues exist"),
):
    if not path.exists():
        console.print(f"[bold red]Error:[/bold red] Path '{path}' does not exist.")
        raise typer.Exit(code=2)

    files_scanned, findings = scan_directory(path)

    console.print(
        Panel.fit(
            f"[bold cyan]APIGuard v{__version__}[/bold cyan] | Scanned [bold]{files_scanned}[/bold] file(s) in [green]{path}[/green]",
            border_style="cyan",
        )
    )

    if not findings:
        console.print("\n[bold green]✔ Pass! No API security or IDOR issues detected.[/bold green]\n")
        raise typer.Exit(code=0)

    for f in findings:
        sev_style = SEVERITY_COLORS.get(f.severity, "white")
        location = os.path.relpath(f.file)
        console.print(
            f"\n[{sev_style}][{f.severity}][/{sev_style}] "
            f"[bold]{f.rule_id}[/bold] [cyan]{location}:{f.line}[/cyan]"
        )
        console.print(f"[bold]{f.endpoint}[/bold]: {f.message}")
        console.print(f"[dim]Fix: {f.fix_hint}[/dim]")

    console.print(f"\n[bold red]Found {len(findings)} potential security issue(s).[/bold red]\n")

    if fail_on_high and any(f.severity in {"CRITICAL", "HIGH"} for f in findings):
        raise typer.Exit(code=1)

if __name__ == "__main__":
    app()
