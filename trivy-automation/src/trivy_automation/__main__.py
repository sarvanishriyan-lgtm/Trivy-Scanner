"""Allow ``python -m trivy_automation`` to run the scanner CLI."""

from trivy_automation.cli_scan import cli

if __name__ == "__main__":
    cli()
