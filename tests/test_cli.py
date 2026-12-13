"""Offline tests for the command-line interface."""

from click.testing import CliRunner

from surface_mapper import __version__
from surface_mapper.cli import main


def test_version() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_selftest() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["selftest"])
    assert result.exit_code == 0


def test_scan_emails_offline() -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", "example.com", "--i-own-it", "--modules", "emails", "--email-name", "Jane Doe"],
    )
    assert result.exit_code == 0
    assert "permutations" in result.output


def test_scan_with_scope_file_example() -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            "example.com",
            "--scope-file",
            "examples/scope.example.yaml",
            "--modules",
            "emails",
            "--email-name",
            "Jane Doe",
        ],
    )
    assert result.exit_code == 0
    assert "permutations" in result.output


def test_scan_requires_authorization() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "example.com"])
    assert result.exit_code == 2
    assert "scope" in result.output.lower() or "own" in result.output.lower()


def test_unknown_option() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "example.com", "--nope"])
    assert result.exit_code == 2
    assert "no such option" in result.output.lower()


def test_missing_scope_file() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "example.com", "--scope-file", "does-not-exist.yaml"])
    assert result.exit_code == 2


def test_serve_without_web_extras(monkeypatch) -> None:
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "uvicorn":
            raise ImportError("missing")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    runner = CliRunner()
    result = runner.invoke(main, ["serve"])
    assert result.exit_code == 1
    assert "web extras" in result.output.lower()


def test_scan_all_modules_monkeypatched(monkeypatch) -> None:
    import surface_mapper.cli as cli_mod

    monkeypatch.setattr(
        cli_mod.dns_enum,
        "enumerate_subdomains",
        lambda *a, **k: {"subdomains": ["a.example.com"], "source": "test"},
    )
    monkeypatch.setattr(cli_mod, "dns_query", lambda *a, **k: [{"value": "93.184.216.34"}])
    monkeypatch.setattr(cli_mod.whois, "lookup", lambda *a, **k: {"registrar": "test"})
    monkeypatch.setattr(
        cli_mod.http_probe,
        "probe_hosts",
        lambda *a, **k: [{"host": "example.com", "technologies": ["nginx"], "status": 200}],
    )
    monkeypatch.setattr(cli_mod.shodan, "host_info", lambda *a, **k: {"ip": "93.184.216.34"})
    monkeypatch.setattr(cli_mod.shodan, "domain_info", lambda *a, **k: {"domain": "example.com"})
    monkeypatch.setattr(cli_mod.hibp, "breaches_for_domain", lambda *a, **k: [{"name": "TestBreach"}])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            "example.com",
            "--i-own-it",
            "--modules",
            "dns,whois,http,shodan,hibp,emails",
            "--shodan-key",
            "key",
            "--hibp-key",
            "key",
            "--email-name",
            "Jane Doe",
            "--output",
            "report.json",
            "--format",
            "json",
        ],
        env={"SHODAN_API_KEY": "key", "HIBP_API_KEY": "key"},
    )
    assert result.exit_code == 0, result.output
    assert "permutations" in result.output
