from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import time
from fastapi import Depends, Request
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.core.metrics import (
    http_request_duration_seconds,
    http_requests_total,
    render as render_metrics,
    update_db_gauges,
)
from app.core import modules
from app.core.config import settings
from app.pvp.guard import BodyLimitMiddleware
from app.core.security_headers import SecurityHeadersMiddleware
from app.core.trace_context import TraceContextMiddleware
from app.core.json_text import JSONTextMiddleware
from app.api import auth, signing, users, use_cases, incidents, policy_release
from app.api import providers
from app.api import audit
from app.api import agent_manifests as agent_manifests_api
from app.api import shadow_ai
from app.api import ingestion_sources
from app.api import export_keys
from app.api import otel_export as otel_export_api
from app.api import impact_assessments
from app.api import assurance
from app.api import domain_catalog
from app.api import discovery
from app.api import devices
from app.api import agents
from app.api import agent_signatures as agent_signatures_api
from app.api import task_mandates as task_mandates_api
from app.api import notification_channels
from app.api import dashboard
from app.api import inventory
from app.api import breaker
from app.api import tool_registry
from app.api import behavior
from app.api import enrollment as enrollment_api
from app.api import connect_script as connect_script_api
from app.api import teams as teams_api
from app.api import attestation as attestation_api
from app.api import policy_layers as policy_layers_api
from app.api import policy_packs as policy_packs_api
from app.api import kill_switch as kill_switch_api
from app.api import agent_identity
from app.api import gateway
from app.api import retention
from app.api import byok
from app.api import compliance
from app.api import observability
from app.api import prometheus as prometheus_api
from app.api import system
from app.api import pvp as pvp_api
from app.api import http_tools as http_tools_api
from app.api import scim as scim_api
from app.api import sso as sso_api
from app.api import egress_check as egress_check_api
from app.api import agent_network as agent_network_api
from app.api import search_files as search_files_api
from app.api import mcp as mcp_api
from app.api import a2a_gateway as a2a_gateway_api
from app.api import egress_proxy as egress_proxy_api
from app.api import egress_sensor as egress_sensor_api
from app.api import sensor_download as sensor_download_api
_is_prod = settings.ENVIRONMENT == "production"

app = FastAPI(
    title=settings.PROJECT_NAME,
    # OpenAPI schema and the interactive /docs are disabled in production
    # so the API surface is not publicly enumerable.
    openapi_url=None if _is_prod else f"{settings.API_V1_STR}/openapi.json",
    docs_url=None if _is_prod else "/docs",
    redoc_url=None if _is_prod else "/redoc",
)

# CORS - origins come from settings so production can lock this down
# without a code change. Wildcard + credentials is intentionally avoided:
# browsers reject that combination, and it would let any site issue
# authenticated requests as the logged-in user.
_origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]

# The caller's W3C trace context (traceparent), kept with the checks, actions
# and LLM calls of the request for the OpenTelemetry export (app/core/trace_context.py)
app.add_middleware(TraceContextMiddleware)

# A JSON body whose text is not text (a lone UTF-16 surrogate) is refused with
# 422 before a route reads it (app/core/json_text.py)
app.add_middleware(JSONTextMiddleware)

# PVP Input Guard, step 1: oversized bodies on the PVP routes are refused
# before anything reads them (app/pvp/guard.py)
app.add_middleware(BodyLimitMiddleware)

# Security headers on every response (app/core/security_headers.py)
app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Include routers
def _route_template(request: Request) -> str:
    """The matched route as a template with its full prefix. route.path alone
    is relative to the router that holds it ("/config", "/heartbeat"), which
    tells nothing about which API it is; the URL with each path parameter put
    back as {name} is the full template."""
    route = request.scope.get("route")
    if route is None:
        return "__unmatched__"
    params = request.scope.get("path_params") or {}
    values = {str(v): k for k, v in params.items()}
    if any("/" in v for v in values):
        return getattr(route, "path", "__unmatched__")  # a {x:path} parameter
    return "/".join("{%s}" % values[s] if s in values else s for s in request.url.path.split("/"))


@app.middleware("http")
async def http_metrics_middleware(request: Request, call_next):
    # Scrape endpoint excluded: its own latency is not interesting to graph
    # and it would double every scrape into a metric increment.
    if request.url.path == "/metrics":
        return await call_next(request)

    method = request.method
    start = time.monotonic()
    try:
        response = await call_next(request)
    except Exception:
        # Unhandled exceptions become 500s at the ASGI layer; count them so
        # an alert on 5xx catches even errors the framework does not turn
        # into a response.
        http_requests_total.labels(method=method, path="__error__", status="500").inc()
        raise

    # After call_next, the router has matched the request and put the
    # APIRoute on the scope. The label is the full template
    # (/api/v1/egress-sensor/sensors/{sensor_id}/violations), which keeps
    # cardinality bounded and says which router a path belongs to.
    path = _route_template(request)
    # Static noise (favicons, robots) is not a route and will not be
    # acted on; keeping it out of the counter avoids a rising cardinality
    # series that no one queries.
    if path == "__unmatched__" and request.url.path in ("/favicon.ico", "/robots.txt"):
        return response
    status = str(response.status_code)
    http_requests_total.labels(method=method, path=path, status=status).inc()
    http_request_duration_seconds.labels(method=method, path=path).observe(
        time.monotonic() - start
    )
    return response


@app.get("/metrics", include_in_schema=False)
async def metrics_endpoint(db: AsyncSession = Depends(get_db)) -> Response:
    # Refresh the gauges that describe the database, then serialize them with
    # the counters of every API process (app/core/metrics.py). Prometheus
    # scrapes backend:8000 on the container network; Caddy does not route
    # /metrics, so it is not reachable from outside.
    await update_db_gauges(db)
    return Response(content=render_metrics(), media_type=CONTENT_TYPE_LATEST)


app.include_router(auth.router, prefix=f"{settings.API_V1_STR}/auth", tags=["auth"])
app.include_router(signing.session_router, prefix=f"{settings.API_V1_STR}/auth/session", tags=["auth"])
app.include_router(signing.passkey_router, prefix=f"{settings.API_V1_STR}/users/me/passkeys", tags=["users"])
app.include_router(policy_release.router, prefix=f"{settings.API_V1_STR}/policy-releases", tags=["policy"])
app.include_router(users.router, prefix=f"{settings.API_V1_STR}/users", tags=["users"])
app.include_router(use_cases.router, prefix=f"{settings.API_V1_STR}/use-cases", tags=["use-cases"])
app.include_router(incidents.router, prefix=f"{settings.API_V1_STR}/incidents", tags=["incidents"])
app.include_router(providers.router, prefix=f"{settings.API_V1_STR}/providers", tags=["providers"])
app.include_router(audit.router, prefix=f"{settings.API_V1_STR}/audit-logs", tags=["audit"])
app.include_router(shadow_ai.router, prefix=f"{settings.API_V1_STR}/shadow-ai", tags=["shadow-ai"])
app.include_router(ingestion_sources.router, prefix=f"{settings.API_V1_STR}/ingestion-sources", tags=["shadow-ai"])
app.include_router(export_keys.router, prefix=f"{settings.API_V1_STR}/export-keys", tags=["export"])
app.include_router(otel_export_api.router, prefix=f"{settings.API_V1_STR}/otel-export", tags=["export"])
app.include_router(impact_assessments.router, prefix=f"{settings.API_V1_STR}/impact-assessments", tags=["compliance"])
app.include_router(assurance.router, prefix=f"{settings.API_V1_STR}/assurance", tags=["compliance"])
app.include_router(domain_catalog.router, prefix=f"{settings.API_V1_STR}/domain-catalog", tags=["shadow-ai"])
app.include_router(discovery.router, prefix=f"{settings.API_V1_STR}/discovery", tags=["discovery"])
app.include_router(devices.devices_router, prefix=f"{settings.API_V1_STR}/devices", tags=["discovery"])
app.include_router(devices.found_router, prefix=f"{settings.API_V1_STR}/agents-found", tags=["discovery"])
app.include_router(agents.router, prefix=f"{settings.API_V1_STR}/agents", tags=["agent-governance"])
app.include_router(agent_manifests_api.router, prefix=f"{settings.API_V1_STR}/agent-manifests", tags=["agent-governance"])
app.include_router(agent_signatures_api.agents, prefix=f"{settings.API_V1_STR}/agents", tags=["agent-governance"])
app.include_router(agent_signatures_api.enrollments, prefix=f"{settings.API_V1_STR}/agent-enrollment",
                   tags=["agent-governance"])
app.include_router(task_mandates_api.router, prefix=f"{settings.API_V1_STR}/agents", tags=["agent-governance"])
app.include_router(notification_channels.router, prefix=f"{settings.API_V1_STR}/notification-channels", tags=["notifications"])
app.include_router(dashboard.router, prefix=f"{settings.API_V1_STR}/dashboard", tags=["dashboard"])
app.include_router(inventory.router, prefix=f"{settings.API_V1_STR}/inventory", tags=["inventory"])
app.include_router(breaker.router, prefix=f"{settings.API_V1_STR}/agent-breaker", tags=["agent-governance"])
app.include_router(tool_registry.router, prefix=f"{settings.API_V1_STR}/tool-registry", tags=["agent-governance"])
app.include_router(behavior.router, prefix=f"{settings.API_V1_STR}/agent-behavior", tags=["agent-governance"])
app.include_router(agent_identity.router, prefix=f"{settings.API_V1_STR}/agent-identity", tags=["agent-governance"])
app.include_router(enrollment_api.router, prefix=f"{settings.API_V1_STR}/agent-enrollment", tags=["agent-governance"])
app.include_router(connect_script_api.router, prefix=f"{settings.API_V1_STR}/agent-enrollment", tags=["agent-governance"])
app.include_router(teams_api.router, prefix=f"{settings.API_V1_STR}/teams", tags=["agent-governance"])
app.include_router(attestation_api.router, prefix=f"{settings.API_V1_STR}/attestation", tags=["agent-governance"])
app.include_router(policy_layers_api.router, prefix=f"{settings.API_V1_STR}/policy-layers", tags=["policies"])
app.include_router(policy_packs_api.router, prefix=f"{settings.API_V1_STR}/policy-packs", tags=["policies"])
app.include_router(kill_switch_api.router, prefix=f"{settings.API_V1_STR}/kill-switch", tags=["agent-governance"])
app.include_router(gateway.router, prefix=f"{settings.API_V1_STR}/gateway", tags=["gateway"])
app.include_router(retention.router, prefix=f"{settings.API_V1_STR}/retention", tags=["retention"])
app.include_router(byok.router, prefix=f"{settings.API_V1_STR}/byok", tags=["security"])
app.include_router(compliance.router, prefix=f"{settings.API_V1_STR}/compliance", tags=["compliance"])
app.include_router(observability.router, prefix=f"{settings.API_V1_STR}/observability", tags=["agents"])
app.include_router(prometheus_api.router, prefix=f"{settings.API_V1_STR}/metrics", tags=["observability"])
app.include_router(system.router, prefix=f"{settings.API_V1_STR}/system", tags=["system"])
app.include_router(pvp_api.router, prefix=f"{settings.API_V1_STR}/pvp", tags=["agent-governance"])
app.include_router(mcp_api.agent_router, prefix=f"{settings.API_V1_STR}/mcp", tags=["mcp"])
app.include_router(mcp_api.admin_router, prefix=f"{settings.API_V1_STR}/mcp-servers", tags=["mcp"])
app.include_router(http_tools_api.router, prefix=f"{settings.API_V1_STR}/http-tools", tags=["http-tools"])
app.include_router(scim_api.scim_router, prefix=f"{settings.API_V1_STR}/scim/v2", tags=["scim"])
app.include_router(scim_api.admin_router, prefix=f"{settings.API_V1_STR}/scim", tags=["scim"])
app.include_router(sso_api.public_router, prefix=f"{settings.API_V1_STR}/auth/sso", tags=["sso"])
app.include_router(sso_api.admin_router, prefix=f"{settings.API_V1_STR}/sso", tags=["sso"])
app.add_exception_handler(scim_api.ScimError, lambda request, exc: scim_api.error_response(exc))


async def _lost_race(request, exc):
    """Two requests made the same thing at the same moment (a second click on
    Save, two administrators at once) and the database let one in. The other
    is told so - 409, try again - instead of an unexplained 500. Only for a
    unique violation: any other integrity error is a fault and stays one."""
    import logging

    from fastapi.responses import JSONResponse

    orig = getattr(exc, "orig", None)
    if (getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)) != "23505":
        raise exc
    logging.getLogger("provenza.race").warning("lost a race on %s %s: %s", request.method, request.url.path,
                                               str(orig)[:300])
    return JSONResponse(status_code=409, content={"detail": "conflict.try_again"})


from sqlalchemy.exc import IntegrityError as _IntegrityError  # noqa: E402

app.add_exception_handler(_IntegrityError, _lost_race)


async def _no_signature(request, exc):
    """The audit key is held outside the server and did not sign: 503, try again."""
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=503, content={"detail": "audit.signer_unavailable"})


from app.services.audit_signer import SignerUnavailable as _SignerUnavailable  # noqa: E402

app.add_exception_handler(_SignerUnavailable, _no_signature)
app.include_router(egress_check_api.agent_router, prefix=f"{settings.API_V1_STR}/agents", tags=["egress"])
app.include_router(agent_network_api.router, prefix=f"{settings.API_V1_STR}/agents", tags=["egress"])
app.include_router(egress_check_api.admin_router, prefix=f"{settings.API_V1_STR}/agent-identity", tags=["egress"])
app.include_router(egress_check_api.lockdown_router, prefix=f"{settings.API_V1_STR}/egress-lockdown", tags=["egress"])
# outside /api/v1 on purpose: the egress proxy's relay passes /api/v1 only (app/services/egress_check.py)
app.include_router(egress_check_api.beacon_router, tags=["egress"])
app.include_router(a2a_gateway_api.agent_router, prefix=f"{settings.API_V1_STR}/a2a-gateway", tags=["a2a"])
app.include_router(a2a_gateway_api.admin_router, prefix=f"{settings.API_V1_STR}/a2a-peers", tags=["a2a"])
app.include_router(egress_proxy_api.admin_router, prefix=f"{settings.API_V1_STR}/egress", tags=["egress"])
app.include_router(egress_proxy_api.proxy_router, prefix=f"{settings.API_V1_STR}/egress-proxy", tags=["egress"])
app.include_router(sensor_download_api.router, prefix=f"{settings.API_V1_STR}/egress-sensor/download", tags=["egress"])
app.include_router(egress_sensor_api.admin_router, prefix=f"{settings.API_V1_STR}/egress-sensor", tags=["egress"])
app.include_router(egress_sensor_api.sensor_router, prefix=f"{settings.API_V1_STR}/egress-sensor", tags=["egress"])



app.include_router(search_files_api.router)

# Modules switched on with PROVENZA_MODULES, under /api/v1/modules/<name> (app/core/modules.py)
modules.include_routers(app)


@app.get("/health")
async def health_check():
    return {"status": "ok"}


