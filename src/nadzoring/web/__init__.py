"""Local web dashboard: catalog, runner, pipelines and aiohttp app."""

from nadzoring.web.catalog import build_catalog, catalog_groups, catalog_index
from nadzoring.web.server import (
    Dashboard,
    WebSettings,
    create_app,
    default_settings,
    run_server,
    settings_from_config,
)

__all__: list[str] = [
    "Dashboard",
    "WebSettings",
    "build_catalog",
    "catalog_groups",
    "catalog_index",
    "create_app",
    "default_settings",
    "run_server",
    "settings_from_config",
]
