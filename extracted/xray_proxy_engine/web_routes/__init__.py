"""Modular HTTP route handlers & static asset compression/caching for WebDashboardServer."""
from __future__ import annotations

from web_routes.core_scan_routes import (
    handle_core_and_scan_routes,
    handle_sub_discovery_and_cores_routes,
    handle_subs_and_discover_routes,
)
from web_routes.gateway_tools_routes import (
    handle_autopilot_and_hub_routes,
    handle_ecosystem_studios_routes,
    handle_gateway_and_tools_routes,
)
from web_routes.http_helpers import (
    WebDashboardAdapter,
    _BadRequestError,
    _WebConsoleProxy,
    _WebProgressProxy,
    _extract_web_advanced_overrides,
    _get_web_advanced_config_schema,
    _parse_json_dict,
    _safe_float,
    _safe_int,
    _settings_to_cli_namespace,
)
from web_routes.static_assets import StaticAssetServer, maybe_gzip_payload
from web_routes.tunnel_security_routes import (
    handle_aether_routes,
    handle_vpn_client_routes,
    handle_warp_and_security_routes,
    resolve_client_warp_context,
)
from web_routes.v86_routes import V86_MODULAR_API_ROUTES, handle_v86_routes
from web_routes.v87_routes import V87_MODULAR_API_ROUTES, handle_v87_routes
from web_routes.v89_routes import V89_MODULAR_API_ROUTES, handle_v89_routes
from web_routes.v97_routes import V97_EXACT_ROUTES, handle_v97_routes
from web_routes.v99_routes import V99_EXACT_ROUTES, handle_v99_routes
from web_routes.v108_routes import V108_EXACT_ROUTES, handle_v108_routes
from web_routes.v110_routes import V110_EXACT_ROUTES, handle_v110_routes

__all__ = [
    "StaticAssetServer",
    "V86_MODULAR_API_ROUTES",
    "V87_MODULAR_API_ROUTES",
    "V89_MODULAR_API_ROUTES",
    "V97_EXACT_ROUTES",
    "V99_EXACT_ROUTES",
    "V108_EXACT_ROUTES",
    "V110_EXACT_ROUTES",
    "WebDashboardAdapter",
    "handle_aether_routes",
    "handle_autopilot_and_hub_routes",
    "handle_core_and_scan_routes",
    "handle_ecosystem_studios_routes",
    "handle_gateway_and_tools_routes",
    "handle_sub_discovery_and_cores_routes",
    "handle_subs_and_discover_routes",
    "handle_v86_routes",
    "handle_v87_routes",
    "handle_v89_routes",
    "handle_v97_routes",
    "handle_v99_routes",
    "handle_v108_routes",
    "handle_v110_routes",
    "handle_vpn_client_routes",
    "handle_warp_and_security_routes",
    "maybe_gzip_payload",
    "resolve_client_warp_context",
]
