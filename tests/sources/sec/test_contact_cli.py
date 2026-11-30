from typer.testing import CliRunner

from spreading_bench.cli import app


def test_sec_contact_check_reports_only_valid_status() -> None:
    address = "operator@acme-finance.net"
    result = CliRunner().invoke(
        app,
        ["sec", "contact-check"],
        env={"SPREADING_BENCH_SEC_CONTACT": address},
    )

    assert result.exit_code == 0
    assert result.stdout == "valid\n"
    assert address not in result.stdout


def test_sec_contact_check_fails_without_echoing_invalid_value() -> None:
    invalid = "private-invalid-value"
    result = CliRunner().invoke(
        app,
        ["sec", "contact-check"],
        env={"SPREADING_BENCH_SEC_CONTACT": invalid},
    )

    assert result.exit_code == 2
    assert result.stdout == "invalid\n"
    assert invalid not in result.stdout
