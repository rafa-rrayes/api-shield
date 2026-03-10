"""CLI entrypoint for API Shield."""

import logging
import sys
from pathlib import Path

import click

from api_shield import ca, namespace

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)


@click.group()
def cli():
    """API Shield: Network-level read-only enforcement for Claude Code."""
    pass


@cli.command()
def setup():
    """One-time setup: generate CA cert and trust it (requires sudo)."""
    ca.generate_ca()
    ca.trust_ca()
    click.echo("Setup complete. CA cert generated and trusted.")
    click.echo(f"Cert location: {ca.CA_CERT}")


@cli.command()
def init():
    """Create an api-shield.yaml config file interactively."""
    domains = []
    click.echo("Which domains should be read-only?")
    click.echo("(Enter domain patterns, e.g. 'api.example.com' or '*.myshopify.com')")
    click.echo("Press Enter on empty line when done.\n")

    while True:
        domain = click.prompt("Domain", default="", show_default=False)
        if not domain:
            break
        # Strip URL scheme if user pastes a full URL
        for prefix in ("https://", "http://"):
            if domain.startswith(prefix):
                domain = domain[len(prefix):]
                break
        domain = domain.rstrip("/")
        rate = click.prompt(
            f"  Rate limit for {domain} (e.g. '60/min', or blank for none)",
            default="",
            show_default=False,
        )
        entry = {
            "domain": domain,
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
        }
        if rate:
            entry["rate_limit"] = rate
        domains.append(entry)

    if not domains:
        click.echo("No domains specified. Aborting.")
        return

    config = {
        "protected_domains": domains,
        "proxy": {
            "port": 8080,
            "log_file": ".api-shield.log",
            "log_format": "jsonl",
        },
        "namespace": {
            "name": "apishield",
            "veth_host_ip": "10.200.1.1",
            "veth_ns_ip": "10.200.1.2",
        },
        "install_hooks": True,
        "install_claude_md": True,
    }

    import yaml

    with open("api-shield.yaml", "w") as f:
        yaml.dump(config, f, default_flow_style=False, sort_keys=False)

    click.echo("\nConfig written to api-shield.yaml")


@cli.command()
@click.option("--config", "-c", default="api-shield.yaml", help="Config file path")
@click.argument("claude_args", nargs=-1, type=click.UNPROCESSED)
def start(config, claude_args):
    """Launch Claude Code behind the API Shield proxy (requires sudo)."""
    import os

    if os.geteuid() != 0:
        click.echo("Error: 'api-shield start' requires root privileges.")
        click.echo("Run with: sudo api-shield start")
        sys.exit(1)

    if not Path(config).exists():
        click.echo(f"Config file '{config}' not found. Run 'api-shield init' first.")
        sys.exit(1)

    from api_shield.launcher import start as do_start

    do_start(config_path=config, claude_args=list(claude_args))


@cli.command()
@click.argument("url")
@click.option("--config", "-c", default="api-shield.yaml")
def test(url, config):
    """Test that the proxy blocks writes to a URL."""
    import httpx

    from api_shield.launcher import load_config

    cfg = load_config(config)
    port = cfg.get("proxy", {}).get("port", 8080)

    click.echo(f"Testing against proxy on :{port}...")
    for method in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
        try:
            resp = httpx.request(
                method,
                url,
                proxy=f"http://127.0.0.1:{port}",
                timeout=5.0,
            )
            status = (
                "BLOCKED"
                if resp.status_code == 403
                else f"ALLOWED ({resp.status_code})"
            )
        except Exception as e:
            status = f"ERROR ({e})"
        click.echo(f"  {method:7s} -> {status}")


@cli.command()
@click.option("--config", "-c", default="api-shield.yaml")
@click.option("--blocked-only", is_flag=True, help="Show only blocked requests")
@click.option("--tail", "-n", default=50, help="Number of recent entries")
def log(config, blocked_only, tail):
    """View the audit log."""
    from api_shield.launcher import load_config

    cfg = load_config(config)
    log_file = cfg.get("proxy", {}).get("log_file", ".api-shield.log")

    if not Path(log_file).exists():
        click.echo("No log file found. Has the proxy been started?")
        return

    with open(log_file) as f:
        lines = f.readlines()

    if blocked_only:
        lines = [line for line in lines if "BLOCKED" in line]

    for line in lines[-tail:]:
        click.echo(line.rstrip())


@cli.command()
@click.option("--config", "-c", default="api-shield.yaml")
def teardown(config):
    """Manually tear down the network namespace/pf rules and untrust the CA."""
    from api_shield.launcher import load_config

    cfg = load_config(config)
    namespace.destroy_namespace(cfg)
    ca.untrust_ca()
    click.echo("Network isolation removed and CA cert removed from trust store.")
