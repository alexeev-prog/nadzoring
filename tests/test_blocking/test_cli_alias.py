"""Tests for CLI registration of the block group and its rkn alias."""

from click.testing import CliRunner

from nadzoring.cli import cli


def test_block_group_is_registered_under_two_names():
    assert "block" in cli.commands
    assert "rkn" in cli.commands
    assert cli.commands["block"] is cli.commands["rkn"]


def test_rkn_alias_help():
    result = CliRunner().invoke(cli, ["rkn", "--help"])
    assert result.exit_code == 0
    assert "RKN blocking diagnostics" in result.output
