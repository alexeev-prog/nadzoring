"""Command modules initialization."""

from nadzoring.commands.arp_commands import arp_group
from nadzoring.commands.asn_commands import asn_group
from nadzoring.commands.block_commands import block_group
from nadzoring.commands.completions_commands import completion_group
from nadzoring.commands.config_commands import config_group
from nadzoring.commands.core_commands import core_group
from nadzoring.commands.crypto_commands import crypto_group
from nadzoring.commands.dns_commands import dns_group
from nadzoring.commands.history_commands import history_group
from nadzoring.commands.http_commands import http_group
from nadzoring.commands.infosec_commands import infosec_group
from nadzoring.commands.isitup_commands import is_down_command, isitup_group
from nadzoring.commands.mcp_commands import mcp_group
from nadzoring.commands.monitor_commands import monitor_group
from nadzoring.commands.network_commands import network_group
from nadzoring.commands.networking_commands import networking_group
from nadzoring.commands.pentest_commands import pentest_group
from nadzoring.commands.pipeline_commands import pipeline_group
from nadzoring.commands.security_commands import security_group
from nadzoring.commands.thirdparty_commands import thirdparty_group
from nadzoring.commands.trace_commands import trace_group
from nadzoring.commands.web_commands import web_group

__all__: list[str] = [
    "arp_group",
    "asn_group",
    "block_group",
    "completion_group",
    "config_group",
    "core_group",
    "crypto_group",
    "dns_group",
    "history_group",
    "http_group",
    "infosec_group",
    "is_down_command",
    "isitup_group",
    "mcp_group",
    "monitor_group",
    "network_group",
    "networking_group",
    "pentest_group",
    "pipeline_group",
    "security_group",
    "thirdparty_group",
    "trace_group",
    "web_group",
]
