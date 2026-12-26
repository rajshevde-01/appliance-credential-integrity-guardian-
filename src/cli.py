import typer
import yaml
from rich.console import Console
from .core import ApplianceAuditor
from .reporter import AuditReporter

app = typer.Typer(help="CAIG: Appliance Credential & Artifact Integrity Guardian")
console = Console()

@app.command()
def scan(config: str = "config.yaml"):
    """Run full audit scan based on configuration file."""
    try:
        with open(config, 'r') as f:
            cfg = yaml.safe_load(f)
        
        auditor = ApplianceAuditor(cfg)
        results = auditor.run_all()
        
        reporter = AuditReporter(cfg.get('reporting', {}))
        reporter.save(results)
        console.print("[bold green]Scan complete. Report generated.[/bold green]")
    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {str(e)}")

@app.command()
def check_zyxel(host: str):
    """Targeted check for CVE-2020-29583 (Zyxel hardcoded credentials)."""
    auditor = ApplianceAuditor({})
    result = auditor.audit_zyxel_creds(host)
    console.print(result)

if __name__ == "__main__":
    app()