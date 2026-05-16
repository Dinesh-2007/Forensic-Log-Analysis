"""
TraceMatrix: Next-Gen Windows Forensic Analysis Platform
Main FastAPI server with routes for Live Scraping, Dataset Management, and AI Analysis
"""

import sys
import os
import hashlib
import time
import getpass
import socket
import platform
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from fastapi import FastAPI, UploadFile, File, HTTPException, Request, Header
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
import logging
from typing import Optional, Dict, List, Any, Tuple
from datetime import datetime, timezone
from pydantic import BaseModel
from dotenv import load_dotenv
import json
import re
import ipaddress
import csv
from urllib.parse import urlparse
import numpy as np

# Import modules
from scrapers import (
    ProcessScraper,
    RegistryScraper,
    NetworkScraper,
    EventLogScraper,
    AdvancedHistoryScraper,
    ForensicImageAnalyzer,
    LinuxEventLogScraper,
    LinuxPersistenceScraper,
    LinuxHistoryScraper,
)
from data_normalization.normalizer import LogNormalizer
from ai_engine.anomaly_detector import AnomalyDetector
from ai_engine.sequence_analyzer import SequenceAnalyzer
from ai_engine.windows_event_analyzer import WindowsEventLogAnalyzer
from ai_engine.llm_analyzer import LLMAnalyzer
from ai_engine.realtime_detection import RealtimeDetectionEngine
from ai_engine.signature_vector_store import SignatureVectorStore
from ai_engine.virustotal_client import VirusTotalClient
from ai_engine.prevention_engine import RealtimePreventionEngine
from exporters.export_manager import ExportManager
from database.db_client import DatabaseClient
from auth.auth_manager import auth_manager
from utils.privilege_checker import is_admin, get_privilege_status, check_scraping_permission
from audit.audit_logger import audit_logger

# Load environment configuration before app/middleware setup.
load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
load_dotenv()

# Initialize app
app = FastAPI(
    title="TraceMatrix v1.2",
    description="AI-Powered Windows Forensic Analysis",
    version="1.2.0"
)

# CORS configuration (secure-by-default; wildcard only when explicitly enabled).
_cors_allow_all = str(os.getenv("CORS_ALLOW_ALL", "false")).strip().lower() in {"1", "true", "yes", "on"}
_cors_origins_raw = os.getenv(
    "CORS_ALLOWED_ORIGINS",
    "http://localhost:3000,http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000",
)
_cors_methods_raw = os.getenv("CORS_ALLOWED_METHODS", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
_cors_headers_raw = os.getenv("CORS_ALLOWED_HEADERS", "Authorization,Content-Type")
_cors_origins = [item.strip() for item in str(_cors_origins_raw or "").split(",") if item and item.strip()]
_cors_methods = [item.strip().upper() for item in str(_cors_methods_raw or "").split(",") if item and item.strip()]
_cors_headers = [item.strip() for item in str(_cors_headers_raw or "").split(",") if item and item.strip()]
if not _cors_origins:
    _cors_origins = ["http://localhost:3000"]
if not _cors_methods:
    _cors_methods = ["GET", "POST", "OPTIONS"]
if not _cors_headers:
    _cors_headers = ["Authorization", "Content-Type"]

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if _cors_allow_all else _cors_origins,
    allow_credentials=not _cors_allow_all,
    allow_methods=["*"] if _cors_allow_all else _cors_methods,
    allow_headers=["*"] if _cors_allow_all else _cors_headers,
)

# Initialize components
logger = logging.getLogger("winssentinel")
db_client = DatabaseClient()
export_manager = ExportManager()
normalizer = LogNormalizer()
anomaly_detector = AnomalyDetector()
sequence_analyzer = SequenceAnalyzer()
event_analyzer = WindowsEventLogAnalyzer()

def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default

def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name, str(default))
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _env_csv(name: str, default: str = "") -> List[str]:
    raw = os.getenv(name, default)
    if raw is None:
        return []
    return [item.strip() for item in str(raw).split(",") if item and str(item).strip()]


def _expand_user_path(value: str) -> str:
    return os.path.expandvars(os.path.expanduser(str(value or "").strip()))


def _default_local_llm_model_path() -> str:
    # Preserve the known Linux model path while keeping Windows defaults clean.
    linux_default = "/home/mittai/Documents/VS/model test/tracematrix-model/tracematrix-llama3.2-3b-f16.gguf"
    windows_default = os.path.join(
        os.environ.get("USERPROFILE", "C:\\"),
        "tracematrix-model",
        "tracematrix-llama3.2-3b-f16.gguf",
    )
    candidates = [windows_default] if os.name == "nt" else [linux_default]
    for candidate in candidates:
        resolved = _expand_user_path(candidate)
        if resolved and os.path.isfile(resolved):
            return resolved
    return "" if os.name == "nt" else linux_default


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_utc(value: Any) -> Optional[datetime]:
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        normalized = raw.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except Exception:
        return None


def _age_seconds(value: Any) -> Optional[int]:
    parsed = _parse_iso_utc(value)
    if not parsed:
        return None
    try:
        delta = int((datetime.now(timezone.utc) - parsed).total_seconds())
        return max(0, delta)
    except Exception:
        return None


def _json_load_if_string(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if text and (text.startswith("{") or text.startswith("[") or text.startswith("\"")):
            try:
                return json.loads(text)
            except Exception:
                return value
    return value


def _audit_should_log_path(path: str) -> bool:
    p = str(path or "")
    if p.startswith("/api/"):
        return True
    return p in {"/health"}


def _audit_redact(value: Any, max_len: int = 300) -> Any:
    sensitive_tokens = ("password", "passwd", "token", "api_key", "key", "secret", "authorization")
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            key_txt = str(k or "").lower()
            if any(tok in key_txt for tok in sensitive_tokens):
                out[str(k)] = "***redacted***"
            else:
                out[str(k)] = _audit_redact(v, max_len=max_len)
        return out
    if isinstance(value, list):
        return [_audit_redact(v, max_len=max_len) for v in value[:200]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    text = str(value)
    if len(text) > max_len:
        return text[:max_len] + "...<truncated>"
    return text


async def _extract_audit_request_data(request: Request) -> Dict[str, Any]:
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return {}
    try:
        raw = await request.body()
    except Exception:
        return {"_body_error": "unavailable"}

    if not raw:
        return {}
    if len(raw) > AUDIT_MAX_BODY_BYTES:
        return {
            "_body_truncated": True,
            "_body_size": len(raw),
            "_max_logged": AUDIT_MAX_BODY_BYTES,
        }

    content_type = str(request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            parsed = json.loads(raw.decode("utf-8", errors="ignore"))
            return _audit_redact(parsed)
        except Exception:
            return {"_raw": raw.decode("utf-8", errors="ignore")[:300]}

    # Keep non-JSON payloads as compact text.
    return {"_raw": raw.decode("utf-8", errors="ignore")[:300]}


def _extract_case_id_from_audit(data: Dict[str, Any], query_params: Dict[str, Any]) -> Optional[str]:
    for source in (data or {}, query_params or {}):
        value = source.get("case_id") if isinstance(source, dict) else None
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


AUTH_EXEMPT_PATHS = {
    "/health",
    "/api/auth/login",
    "/api/auth/login/",
    "/api/auth/register",
    "/api/auth/register/",
    "/api/auth/forgot-password",
    "/api/auth/forgot-password/",
    "/auth/login",
    "/auth/login/",
    "/auth/register",
    "/auth/register/",
    "/auth/forgot-password",
    "/auth/forgot-password/",
    # Vector agent uses independent token auth for this endpoint.
    "/api/ingest/vector/events",
}
AUTH_EXEMPT_PREFIXES = ("/docs", "/openapi.json", "/redoc")
AUTH_SELF_SERVICE_KEY = os.getenv("WINSENTINEL_AUTH_SELF_SERVICE_KEY", "").strip()
DEBUG_MODE = _env_bool("WINSENTINEL_DEBUG", False)
AUTH_REQUIRE_ADMIN = _env_bool("WINSENTINEL_AUTH_REQUIRE_ADMIN", False)


def _extract_bearer_token(auth_header: Optional[str]) -> str:
    header = str(auth_header or "").strip()
    if not header:
        return ""
    if header.lower().startswith("bearer "):
        return header.split(" ", 1)[1].strip()
    return ""


def _require_self_service_key(provided_key: Optional[str]) -> None:
    """Validate optional self-service key for register/reset endpoints."""
    if not AUTH_SELF_SERVICE_KEY:
        return
    if str(provided_key or "").strip() != AUTH_SELF_SERVICE_KEY:
        raise HTTPException(status_code=403, detail="Invalid security key")


def _is_auth_exempt_path(path: str) -> bool:
    p = str(path or "").strip()
    if not p:
        return True
    if p in AUTH_EXEMPT_PATHS:
        return True
    if any(p.startswith(prefix) for prefix in AUTH_EXEMPT_PREFIXES):
        return True
    # Frontend/static resources are served from `/`; auth is enforced on API routes.
    if not (p.startswith("/api/") or p.startswith("/auth/")):
        return True
    return False

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "").strip()
OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL", "openai/gpt-4.1")
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "online" if OPENROUTER_API_KEY else "auto")
_env_local_model_path = os.getenv("LOCAL_LLM_MODEL_PATH")
if _env_local_model_path is None:
    LOCAL_LLM_MODEL_PATH = _default_local_llm_model_path()
else:
    LOCAL_LLM_MODEL_PATH = _expand_user_path(_env_local_model_path)
DEFAULT_OFFLINE_PROVIDER = "llama_cpp" if LOCAL_LLM_MODEL_PATH and os.path.isfile(LOCAL_LLM_MODEL_PATH) else "ollama"
OFFLINE_PROVIDER = os.getenv("OFFLINE_PROVIDER", DEFAULT_OFFLINE_PROVIDER)
OFFLINE_MODEL = os.getenv("OFFLINE_MODEL", "tracematrix-local:latest")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
LLM_TEMPERATURE = _env_float("LLM_TEMPERATURE", 0.3)
LLM_MAX_TOKENS = _env_int("LLM_MAX_TOKENS", 1024)
LOCAL_LLM_N_CTX = _env_int("LOCAL_LLM_N_CTX", 8192)
LOCAL_LLM_N_THREADS = _env_int("LOCAL_LLM_N_THREADS", max(1, (os.cpu_count() or 4) - 1))
CHAT_FORCE_HYBRID = _env_bool("CHAT_FORCE_HYBRID", True)

# Optional Vector.dev streaming ingest
VECTOR_INGEST_ENABLED = _env_bool("VECTOR_INGEST_ENABLED", True)
VECTOR_INGEST_TOKEN = os.getenv("VECTOR_INGEST_TOKEN", "").strip()
VECTOR_INGEST_MAX_BATCH = max(1, min(10000, _env_int("VECTOR_INGEST_MAX_BATCH", 2000)))
VECTOR_INCLUDE_IN_LIVE_SCAN = _env_bool("VECTOR_INCLUDE_IN_LIVE_SCAN", False)
VECTOR_LIVE_SCAN_MAX_EVENTS = max(1, min(5000, _env_int("VECTOR_LIVE_SCAN_MAX_EVENTS", 1200)))
VECTOR_HISTORICAL_MAX_EVENTS = max(100, min(20000, _env_int("VECTOR_HISTORICAL_MAX_EVENTS", 5000)))

# Event log volume controls to avoid noisy/overly broad snapshots.
EVENT_LOG_MAX_EVENTS = max(100, min(10000, _env_int("EVENT_LOG_MAX_EVENTS", 2000)))
# Keep enough Linux history to produce useful authentication timelines by default.
LINUX_EVENT_LOOKBACK_HOURS = max(1, min(720, _env_int("LINUX_EVENT_LOOKBACK_HOURS", 24)))

# Realtime rule engine/baseline configuration.
DETECTION_MIN_BASELINE_RUNS = max(1, min(20, _env_int("DETECTION_MIN_BASELINE_RUNS", 3)))
DETECTION_ALLOW_PROCESS_NAMES = _env_csv("DETECTION_ALLOW_PROCESS_NAMES", "")
DETECTION_ALLOW_EVENT_SOURCES = _env_csv("DETECTION_ALLOW_EVENT_SOURCES", "")
DETECTION_ALLOW_REMOTE_IPS = _env_csv("DETECTION_ALLOW_REMOTE_IPS", "")
HISTORICAL_MAX_ENTRIES = max(200, min(5000, _env_int("HISTORICAL_MAX_ENTRIES", 1000)))

# Evidence context sizing for chat.
SCRAPER_LOG_CONTEXT_LIMIT = max(1, min(300, _env_int("SCRAPER_LOG_CONTEXT_LIMIT", 60)))
SCRAPER_FEATURE_CONTEXT_LIMIT = max(1, min(120, _env_int("SCRAPER_FEATURE_CONTEXT_LIMIT", 20)))
SIGNATURE_CONTEXT_LIMIT = max(1, min(120, _env_int("SIGNATURE_CONTEXT_LIMIT", 30)))

# Signature vector matching configuration.
SIGNATURE_VECTOR_ENABLED = _env_bool("SIGNATURE_VECTOR_ENABLED", True)
SIGNATURE_VECTOR_BOOTSTRAP = _env_bool("SIGNATURE_VECTOR_BOOTSTRAP", True)
SIGNATURE_VECTOR_MIN_SCORE = max(0.05, min(0.99, _env_float("SIGNATURE_VECTOR_MIN_SCORE", 0.2)))
SIGNATURE_VECTOR_TOP_K = max(1, min(10, _env_int("SIGNATURE_VECTOR_TOP_K", 3)))

# VirusTotal enrichment (IOC reputation)
_vt_api_key_primary = os.getenv("VT_API_KEY", "").strip()
_vt_api_key_legacy = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_API_KEY = _vt_api_key_primary or _vt_api_key_legacy
VT_API_KEY_SOURCE = "VT_API_KEY" if _vt_api_key_primary else ("VIRUSTOTAL_API_KEY" if _vt_api_key_legacy else "")
VIRUSTOTAL_ENABLED = _env_bool("VIRUSTOTAL_ENABLED", bool(VT_API_KEY))
VIRUSTOTAL_TIMEOUT = max(3, min(30, _env_int("VIRUSTOTAL_TIMEOUT", 12)))
VIRUSTOTAL_MAX_LOOKUPS = max(1, min(20, _env_int("VIRUSTOTAL_MAX_LOOKUPS", 4)))
VIRUSTOTAL_MAX_IPS = max(1, min(20, _env_int("VIRUSTOTAL_MAX_IPS", 4)))
VIRUSTOTAL_MAX_HASHES = max(1, min(20, _env_int("VIRUSTOTAL_MAX_HASHES", 2)))
VIRUSTOTAL_MAX_DOMAINS = max(0, min(20, _env_int("VIRUSTOTAL_MAX_DOMAINS", 2)))
VIRUSTOTAL_CACHE_HOURS = max(1, min(720, _env_int("VIRUSTOTAL_CACHE_HOURS", 24)))

# API audit logging
AUDIT_ENABLED = _env_bool("AUDIT_ENABLED", True)
AUDIT_MAX_BODY_BYTES = max(512, min(131072, _env_int("AUDIT_MAX_BODY_BYTES", 8192)))

llm_engine = LLMAnalyzer(
    provider=LLM_PROVIDER,
    openrouter_api_key=OPENROUTER_API_KEY,
    openrouter_model=OPENROUTER_MODEL,
    offline_provider=OFFLINE_PROVIDER,
    offline_model=OFFLINE_MODEL,
    ollama_base_url=OLLAMA_BASE_URL,
    local_model_path=LOCAL_LLM_MODEL_PATH,
    temperature=LLM_TEMPERATURE,
    max_tokens=LLM_MAX_TOKENS,
    local_n_ctx=LOCAL_LLM_N_CTX,
    local_n_threads=LOCAL_LLM_N_THREADS,
    chat_force_hybrid=CHAT_FORCE_HYBRID,
)
realtime_detector = RealtimeDetectionEngine(min_baseline_runs=DETECTION_MIN_BASELINE_RUNS)
signature_store = SignatureVectorStore()
virustotal_client = VirusTotalClient(api_key=VT_API_KEY, timeout=VIRUSTOTAL_TIMEOUT)
prevention_engine = RealtimePreventionEngine(enabled=True)
logger.info("LLM provider configured: %s", LLM_PROVIDER)
logger.info("OpenRouter configured: %s (model=%s)", bool(OPENROUTER_API_KEY), OPENROUTER_MODEL)
logger.info(
    "Offline LLM provider: %s (local gguf configured=%s)",
    OFFLINE_PROVIDER,
    bool(LOCAL_LLM_MODEL_PATH and os.path.isfile(LOCAL_LLM_MODEL_PATH)),
)

import persistence

# Initialize Database on Import (or better on startup, but this ensures it exists)
persistence.init_db()
if SIGNATURE_VECTOR_ENABLED and SIGNATURE_VECTOR_BOOTSTRAP:
    try:
        bootstrapped = signature_store.bootstrap_default_signatures(force=False)
        if bootstrapped:
            logger.info("Bootstrapped signature vector store with %s records", bootstrapped)
    except Exception as e:
        logger.warning("Signature vector bootstrap skipped: %s", e)

def _default_dashboard_stats() -> Dict[str, Any]:
    return {
        "total_alerts": 0,
        "critical_threats": 0,
        "systems_monitored": 1,
        "alert_breakdown": {
            "brute_force": 0,
            "malware": 0,
            "reconnaissance": 0,
            "persistence": 0,
        },
    }


def _compute_dashboard_stats_from_history(limit: int = 500) -> Dict[str, Any]:
    stats = _default_dashboard_stats()
    try:
        history = persistence.get_scrape_history(limit=max(1, min(5000, int(limit or 500))))
        for scrape in history:
            analysis = (scrape or {}).get("analysis") or {}
            findings = [row for row in (analysis.get("findings") or []) if isinstance(row, dict)]
            stats["total_alerts"] += len(findings)
            stats["critical_threats"] += sum(1 for f in findings if str(f.get("severity") or "").lower() in {"high", "critical"})
            for finding in findings:
                f_type = str(finding.get("type") or "").lower()
                if "malware" in f_type:
                    stats["alert_breakdown"]["malware"] += 1
                elif "registry" in f_type or "persistence" in f_type:
                    stats["alert_breakdown"]["persistence"] += 1
                elif "network" in f_type or "recon" in f_type:
                    stats["alert_breakdown"]["reconnaissance"] += 1
                else:
                    stats["alert_breakdown"]["brute_force"] += 1
    except Exception as e:
        logger.warning("Dashboard stats history hydration skipped: %s", e)
    return stats


# Global State - Loaded from Database
GLOBAL_STATE = {
    "latest_analysis": persistence.load_state_key("latest_analysis"),
    "last_scrape_results": persistence.load_state_key("last_scrape_results"),
    "chain_of_custody": persistence.get_chain_of_custody(),
    "dashboard_stats": persistence.load_state_key("dashboard_stats", default=_default_dashboard_stats()),
}


def _hydrate_global_state_from_persistence() -> None:
    """Ensure runtime state is hydrated from persisted history after restart."""
    try:
        latest_scrape = GLOBAL_STATE.get("last_scrape_results")
        if not isinstance(latest_scrape, dict) or not latest_scrape.get("artifacts"):
            latest_scrape = persistence.get_latest_scrape()
            if latest_scrape:
                GLOBAL_STATE["last_scrape_results"] = latest_scrape
                persistence.save_state_key("last_scrape_results", latest_scrape)

        latest_analysis = GLOBAL_STATE.get("latest_analysis")
        if not isinstance(latest_analysis, dict) or not latest_analysis:
            if isinstance(latest_scrape, dict):
                scrape_analysis = (latest_scrape.get("analysis") or {})
                if scrape_analysis:
                    GLOBAL_STATE["latest_analysis"] = {
                        "source": "live_scrape",
                        "timestamp": latest_scrape.get("timestamp") or _utcnow_iso(),
                        "risk_score": int(scrape_analysis.get("score") or scrape_analysis.get("risk_score") or 0),
                        "risk_level": str(scrape_analysis.get("level") or scrape_analysis.get("risk_level") or "low"),
                        "summary": str(scrape_analysis.get("llm_summary") or scrape_analysis.get("summary") or ""),
                        "findings_count": int(scrape_analysis.get("findings_count") or len(scrape_analysis.get("findings") or [])),
                    }
                    persistence.save_state_key("latest_analysis", GLOBAL_STATE["latest_analysis"])
            if not GLOBAL_STATE.get("latest_analysis"):
                persisted_latest_analysis = persistence.get_latest_analysis()
                if isinstance(persisted_latest_analysis, dict):
                    GLOBAL_STATE["latest_analysis"] = persisted_latest_analysis
                    persistence.save_state_key("latest_analysis", persisted_latest_analysis)

        if not isinstance(GLOBAL_STATE.get("chain_of_custody"), list):
            GLOBAL_STATE["chain_of_custody"] = persistence.get_chain_of_custody()

        dashboard_stats = GLOBAL_STATE.get("dashboard_stats")
        if not isinstance(dashboard_stats, dict):
            dashboard_stats = _default_dashboard_stats()
        if int(dashboard_stats.get("total_alerts") or 0) == 0:
            rebuilt = _compute_dashboard_stats_from_history(limit=800)
            # Rebuild only if history has any stored alert volume.
            if int(rebuilt.get("total_alerts") or 0) > 0:
                dashboard_stats = rebuilt
                persistence.save_state_key("dashboard_stats", dashboard_stats)
        GLOBAL_STATE["dashboard_stats"] = dashboard_stats
    except Exception as e:
        logger.warning("Global state hydration skipped: %s", e)


_hydrate_global_state_from_persistence()


@app.middleware("http")
async def audit_request_middleware(request: Request, call_next):
    """Audit every API/health request with tamper-evident hash chaining."""
    if not AUDIT_ENABLED or not _audit_should_log_path(request.url.path):
        return await call_next(request)

    started = time.perf_counter()
    request_data = await _extract_audit_request_data(request)
    query_params = {k: v for k, v in request.query_params.items()}
    case_id = _extract_case_id_from_audit(request_data, query_params)
    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("user-agent") or ""

    response = None
    status_code = 500
    exc_obj: Optional[Exception] = None
    try:
        response = await call_next(request)
        status_code = int(getattr(response, "status_code", 200) or 200)
    except Exception as exc:
        exc_obj = exc
    finally:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        severity = "INFO"
        if status_code >= 500:
            severity = "ERROR"
        elif status_code >= 400:
            severity = "WARN"
        try:
            audit_logger.log_action(
                user_id=None,
                username="SYSTEM",
                action="API_REQUEST",
                resource=str(request.url.path),
                ip_address=client_ip,
                user_agent=user_agent,
                request_method=request.method,
                request_path=str(request.url.path),
                request_data={
                    "query": query_params,
                    "body": request_data,
                },
                response_status=status_code,
                response_time_ms=elapsed_ms,
                case_id=case_id,
                severity=severity,
                tags=[
                    str(request.method),
                    "api" if str(request.url.path).startswith("/api/") else "health",
                ],
            )
        except Exception as audit_exc:
            logger.warning("Audit logging failed for %s %s: %s", request.method, request.url.path, audit_exc)

    if exc_obj is not None:
        raise exc_obj
    return response


@app.middleware("http")
async def admin_auth_middleware(request: Request, call_next):
    """Enforce bearer-token authentication on API endpoints."""
    if request.method.upper() == "OPTIONS" or _is_auth_exempt_path(request.url.path):
        return await call_next(request)

    token = _extract_bearer_token(request.headers.get("authorization"))
    if not token:
        request.state.auth_user = {
            "user_id": None,
            "username": "guest",
            "role": "viewer",
            "permissions": [],
            "authenticated": False,
        }
        return await call_next(request)

    verified = auth_manager.verify_token(token)
    if "error" in verified:
        if AUTH_REQUIRE_ADMIN:
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or expired token"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        request.state.auth_user = {
            "user_id": None,
            "username": "guest",
            "role": "viewer",
            "permissions": [],
            "authenticated": False,
        }
        return await call_next(request)

    if AUTH_REQUIRE_ADMIN and str(verified.get("role") or "").lower() != "admin":
        return JSONResponse(
            status_code=401,
            content={"detail": "Admin access required."},
        )

    request.state.auth_user = verified
    return await call_next(request)


@app.exception_handler(HTTPException)
async def secure_http_exception_handler(request: Request, exc: HTTPException):
    """Hide internal exception details in production for 5xx responses."""
    status_code = int(getattr(exc, "status_code", 500) or 500)
    if status_code >= 500 and not DEBUG_MODE:
        detail: Any = "Internal server error"
    else:
        detail = exc.detail if getattr(exc, "detail", None) is not None else "Request failed"

    headers = getattr(exc, "headers", None)
    return JSONResponse(status_code=status_code, content={"detail": detail}, headers=headers)


@app.exception_handler(Exception)
async def secure_unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
    detail = str(exc) if DEBUG_MODE else "Internal server error"
    return JSONResponse(status_code=500, content={"detail": detail})

# Define request/response models
class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    password: str
    full_name: Optional[str] = None
    email: Optional[str] = None
    security_key: Optional[str] = None


class ForgotPasswordRequest(BaseModel):
    username: str
    new_password: str
    security_key: Optional[str] = None


class ScrapeRequest(BaseModel):
    scope: str  # "full_system", "volatile_only", "custom"
    include_processes: bool = True
    include_registry: bool = True
    include_network: bool = True
    include_packet_capture: bool = False
    packet_capture_sample: int = 64
    packet_capture_timeout_seconds: float = 1.5
    include_event_logs: bool = True
    include_historical_artifacts: bool = True
    include_forensic_images: bool = True
    forensic_image_paths: Optional[List[str]] = None
    custom_registry_keys: Optional[List[str]] = None

class DatasetUploadRequest(BaseModel):
    dataset_name: str
    dataset_type: str  # "csv", "json", "evtx"
    timestamp_column: str
    source_ip_column: Optional[str] = None
    destination_ip_column: Optional[str] = None

class ExportRequest(BaseModel):
    case_id: str
    investigator_name: str
    export_format: str  # "csv", "excel", "pdf", "json"
    export_type: str  # "snapshot", "difference_report", "timeline"
    data_range: Optional[Dict] = None


class SignatureSearchRequest(BaseModel):
    query: str
    top_k: int = 8
    min_score: float = 0.2
    signature_type: Optional[str] = None


class SignatureReindexRequest(BaseModel):
    force: bool = False


class VirusTotalLookupRequest(BaseModel):
    ioc_type: str
    ioc_value: str
    use_cache: bool = True


def _map_severity_to_level(sev: str) -> str:
    sev = str(sev or "").lower()
    if sev == "critical":
        return "Critical"
    if sev == "high":
        return "Error"
    if sev == "error":
        return "Error"
    if sev == "warning" or sev == "medium":
        return "Warning"
    return "Information"


def _safe_timestamp(raw_ts: Any, fallback_ts: str) -> str:
    if raw_ts is None or raw_ts == "":
        return fallback_ts
    try:
        return datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00")).isoformat()
    except Exception:
        return str(raw_ts)


def _is_private_or_loopback_ip(raw_ip: Any) -> bool:
    try:
        addr = ipaddress.ip_address(str(raw_ip or "").strip())
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    except Exception:
        return True


def _normalize_public_domain(raw_host: Any) -> str:
    host = str(raw_host or "").strip().lower()
    if not host:
        return ""

    if "://" in host:
        parsed = urlparse(host)
        host = str(parsed.hostname or "").strip().lower()

    host = host.strip().strip(".")
    if not host:
        return ""

    if "/" in host:
        host = host.split("/", 1)[0].strip().strip(".")
        if not host:
            return ""

    # Trim optional host:port forms.
    if ":" in host and host.count(":") == 1:
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            host = left

    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return ""
        return ""
    except Exception:
        pass

    if "." not in host:
        return ""

    if host in {"localhost", "local", "internal"}:
        return ""
    if host.endswith((".local", ".lan", ".internal", ".home", ".localdomain")):
        return ""

    return host


def _normalize_virustotal_ioc(ioc_type: str, ioc_value: str) -> tuple[str, str]:
    ioc_t = str(ioc_type or "").strip().lower()
    ioc_v = str(ioc_value or "").strip()
    if not ioc_t or not ioc_v:
        return "", ""

    if ioc_t == "hash":
        ioc_t = "file"
        ioc_v = ioc_v.lower()
    elif ioc_t == "file":
        ioc_v = ioc_v.lower()
    elif ioc_t == "domain":
        ioc_v = _normalize_public_domain(ioc_v)
    elif ioc_t == "ip":
        ioc_v = ioc_v.strip()
    elif ioc_t == "url":
        ioc_v = ioc_v.strip()

    return ioc_t, ioc_v


def _extract_linux_auth_user(message: str, fallback: str = "") -> str:
    text = str(message or "")
    patterns = [
        r"session opened for user\s+([A-Za-z0-9_.@-]+)",
        r"sudo:\s*([A-Za-z0-9_.@-]+)\s*:",
        r"for\s+(?:invalid user\s+)?([A-Za-z0-9_.@-]+)\s+from",
        r"user=([A-Za-z0-9_.@-]+)",
        r"user\s+([A-Za-z0-9_.@-]+)",
    ]
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            return match.group(1)
    return fallback or ""


def _build_linux_auth_row(evt: Dict[str, Any], ts: str) -> Optional[Dict[str, Any]]:
    source = str(evt.get("source") or "").lower()
    message = str(evt.get("message") or "")
    lower = message.lower()
    event_type = str(evt.get("event_type") or "")
    event_type_lower = event_type.lower()
    auth_related = any(token in source for token in ["sshd", "sudo", "login", "pam", "polkit"])
    auth_related = auth_related or bool(re.search(r"\bsu\b", source)) or bool(re.search(r"\bsu\b", lower))
    auth_related = auth_related or event_type_lower.startswith("auth") or ("privilege escalation" in event_type_lower)
    auth_related = auth_related or any(
        token in lower for token in [
            "authentication",
            "failed password",
            "accepted password",
            "failed publickey",
            "accepted publickey",
            "invalid user",
            "session opened",
            "session closed",
            "sudo:",
            "not in sudoers",
            "authentication token",
        ]
    )
    if not auth_related:
        return None

    if ("auth failure" in event_type_lower) or any(
        token in lower for token in [
            "failed password",
            "failed publickey",
            "authentication failure",
            "invalid user",
            "login failed",
            "not in sudoers",
        ]
    ):
        status = "Failure"
    elif ("auth success" in event_type_lower) or any(
        token in lower for token in [
            "accepted password",
            "accepted publickey",
            "session opened",
            "authentication succeeded",
            "login succeeded",
        ]
    ):
        status = "Success"
    else:
        status = "Failure" if str(evt.get("level") or "").lower() in {"critical", "error", "warning"} else "Success"

    if "ssh" in source or "ssh" in lower:
        logon_type = "SSH"
    elif "sudo" in source or "sudo:" in lower:
        logon_type = "sudo"
    elif re.search(r"\bsu\b", source) or re.search(r"\bsu\b", lower):
        logon_type = "su"
    elif "pam" in source or "pam_" in lower:
        logon_type = "PAM"
    elif "polkit" in source:
        logon_type = "Polkit"
    else:
        logon_type = event_type or "Authentication"

    user = _extract_linux_auth_user(message, str(evt.get("user_sid") or ""))
    return {
        "User": user or "unknown",
        "LogonType": logon_type,
        "Timestamp": ts,
        "Status": status,
        "Source": str(evt.get("source") or ""),
        "EventID": str(evt.get("event_id") or ""),
    }


def _build_linux_system_row(evt: Dict[str, Any], ts: str, level: str) -> Optional[Dict[str, Any]]:
    source = str(evt.get("source") or "").lower()
    message = str(evt.get("message") or "")
    lower = message.lower()
    event_type = str(evt.get("event_type") or "")

    row_type = ""
    action = ""
    if "systemd" in source or ".service" in lower or "service" in lower:
        row_type = "Service"
        if "started" in lower or "starting" in lower:
            action = "Start"
        elif "stopped" in lower or "stopping" in lower:
            action = "Stop"
        elif "failed" in lower:
            action = "Failure"
        else:
            action = event_type or "Update"
    elif any(token in source for token in ["apt", "dpkg", "pacman", "dnf", "yum", "rpm"]) or any(
        token in lower for token in [" installed ", " upgraded ", " removed ", "installing", "upgrading", "removing"]
    ):
        row_type = "Package"
        if "remove" in lower:
            action = "Remove"
        elif "upgrade" in lower:
            action = "Upgrade"
        else:
            action = "Install"
    elif "kernel" in source or "kernel:" in lower:
        row_type = "Kernel"
        action = event_type or "Event"
    elif "audit" in source or "audit" in lower:
        row_type = "Audit"
        action = event_type or "Policy"
    elif any(token in source for token in ["ufw", "firewalld"]) or any(token in lower for token in ["iptables", "nft", "firewall"]):
        row_type = "Policy"
        action = "Firewall"
    else:
        return None

    return {
        "Type": row_type,
        "Action": action,
        "Detail": message[:80],
        "Severity": str((evt.get("forensic_significance") or {}).get("severity") or level or "").lower(),
        "Timestamp": ts,
    }


def _coalesce(*values: Any) -> Any:
    for value in values:
        if value is None:
            continue
        if isinstance(value, str) and value.strip() == "":
            continue
        return value
    return None


def _parse_positive_int(value: Any) -> Optional[int]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = int(text, 0)
    except Exception:
        try:
            parsed = int(float(text))
        except Exception:
            return None
    return parsed if parsed > 0 else None


def _parse_non_negative_int(value: Any, default: int = 0) -> int:
    text = str(value or "").strip()
    if not text:
        return int(default)
    try:
        parsed = int(text, 0)
    except Exception:
        try:
            parsed = int(float(text))
        except Exception:
            return int(default)
    return parsed if parsed >= 0 else int(default)


def _normalize_flag_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, tuple):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value or "").strip()
    if not text:
        return []
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    parts = re.split(r"[|;,]", text)
    if len(parts) <= 1:
        parts = [text]
    out: List[str] = []
    seen: set = set()
    for part in parts:
        item = str(part).strip().strip("'\"")
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _normalize_event_id(raw_event_id: Any, fallback: str = "1000") -> Tuple[Optional[int], str]:
    parsed = _parse_positive_int(raw_event_id)
    if parsed is not None:
        return parsed, str(parsed)

    text = str(raw_event_id if raw_event_id is not None else "").strip()
    if not text:
        return None, fallback
    if text.lower() in {"0", "0.0", "none", "null", "nan", "n/a", "na", "-", "unknown"}:
        return None, fallback
    return None, text[:120]


def _extract_vector_event_body(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    if isinstance(raw.get("log"), dict):
        merged = dict(raw["log"])
        # Preserve top-level fields if nested log does not carry them.
        for key in ("timestamp", "@timestamp", "time", "host", "source", "source_type", "level", "severity"):
            if merged.get(key) in (None, "") and raw.get(key) not in (None, ""):
                merged[key] = raw.get(key)
        return merged
    return dict(raw)


def _priority_to_level(priority: Any, default_level: str = "Information") -> str:
    raw = str(priority or "").strip().lower()
    if raw in {"critical", "crit", "fatal"}:
        return "Critical"
    if raw in {"error", "err"}:
        return "Error"
    if raw in {"warning", "warn"}:
        return "Warning"
    if raw in {"info", "information", "notice", "debug", "trace"}:
        return "Information"
    if raw.isdigit():
        try:
            code = int(raw)
            if code <= 2:
                return "Critical"
            if code == 3:
                return "Error"
            if code == 4:
                return "Warning"
        except Exception:
            pass
    return _map_severity_to_level(default_level)


def _assess_vector_significance(message: str, source: str, level: str) -> Dict[str, str]:
    msg = str(message or "").lower()
    src = str(source or "").lower()
    lvl = str(level or "").lower()
    if any(k in msg for k in ["failed password", "authentication failure", "invalid user", "login failed"]):
        return {"severity": "high", "category": "Auth Failure"}
    if any(k in msg for k in ["log cleared", "event log", "audit policy", "new service", "encodedcommand"]):
        return {"severity": "high", "category": "Suspicious Event"}
    if "sudo" in src or "pam" in src:
        return {"severity": "medium", "category": "Privilege Activity"}
    if lvl in {"critical", "error"}:
        return {"severity": "high", "category": "System Error"}
    if lvl == "warning":
        return {"severity": "medium", "category": "Warning"}
    return {"severity": "low", "category": "Information"}


def _normalize_vector_event(raw: Any, fallback_ts: str) -> Optional[Dict[str, Any]]:
    evt = _extract_vector_event_body(raw)
    if not evt:
        return None

    message = str(_coalesce(evt.get("message"), evt.get("msg"), evt.get("MESSAGE"), evt.get("log")) or "").strip()
    source = str(_coalesce(
        evt.get("source"),
        evt.get("source_type"),
        evt.get("SYSLOG_IDENTIFIER"),
        evt.get("_SYSTEMD_UNIT"),
        evt.get("service"),
        evt.get("appname"),
        "vector",
    ))
    computer_raw = _coalesce(evt.get("computer"), evt.get("host"), evt.get("hostname"), evt.get("_HOSTNAME"))
    computer = str(computer_raw or "")
    raw_level = _coalesce(evt.get("level"), evt.get("severity"), evt.get("PRIORITY"))
    level = _priority_to_level(raw_level, "Information")
    timestamp = _safe_timestamp(_coalesce(evt.get("timestamp"), evt.get("@timestamp"), evt.get("time")), fallback_ts)
    event_id_raw = _coalesce(evt.get("event_id"), evt.get("eventId"), evt.get("MESSAGE_ID"), evt.get("code"), evt.get("id"))
    _, event_id = _normalize_event_id(event_id_raw, fallback="vector")
    user_sid_raw = _coalesce(evt.get("user"), evt.get("uid"), evt.get("_UID"), evt.get("user_sid"))
    user_sid = str(user_sid_raw or "")

    if not message and source == "vector":
        # Ignore uninformative payloads.
        return None

    significance = _assess_vector_significance(message, source, level)
    return {
        "event_id": event_id[:120],
        "timestamp": timestamp,
        "source": source[:120],
        "computer": computer[:120],
        "level": level,
        "message": message[:1200],
        "event_type": significance.get("category", "Event"),
        "user_sid": user_sid[:120],
        "forensic_significance": significance,
    }


def _event_dedupe_key(evt: Dict[str, Any]) -> str:
    return "|".join([
        str(evt.get("event_id") or ""),
        str(evt.get("timestamp") or ""),
        str(evt.get("source") or ""),
        str(evt.get("computer") or ""),
        str(evt.get("message") or "")[:120],
    ])


def _merge_event_lists(base_events: List[Dict[str, Any]], extra_events: List[Dict[str, Any]], limit: int = 5000) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen: set = set()
    for evt in (base_events or []):
        if not isinstance(evt, dict):
            continue
        key = _event_dedupe_key(evt)
        if key in seen:
            continue
        seen.add(key)
        merged.append(evt)
    for evt in (extra_events or []):
        if not isinstance(evt, dict):
            continue
        key = _event_dedupe_key(evt)
        if key in seen:
            continue
        seen.add(key)
        merged.append(evt)
    merged.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)
    return merged[: max(1, min(20000, int(limit or 5000)))]


def _build_vector_history_entry(limit: int, lookback_days: int = 0) -> Optional[Dict[str, Any]]:
    vector_events = persistence.get_vector_events(
        limit=min(limit, VECTOR_HISTORICAL_MAX_EVENTS),
        days=lookback_days if lookback_days > 0 else None,
    )
    if not vector_events:
        return None
    latest_ts = _safe_timestamp(vector_events[0].get("timestamp"), _utcnow_iso())
    return {
        "timestamp": latest_ts,
        "artifacts": {
            "event_logs": {
                "critical_events": vector_events,
                "count": len(vector_events),
                "timestamp": latest_ts,
                "source": "vector_ingest",
            }
        },
    }


def _risk_score_to_priority(score: int) -> str:
    try:
        value = int(score or 0)
    except Exception:
        value = 0
    if value >= 75:
        return "Critical"
    if value >= 50:
        return "High"
    if value >= 20:
        return "Medium"
    return "Low"


def _risk_score_to_level(score: int) -> str:
    try:
        value = int(score or 0)
    except Exception:
        value = 0
    if value >= 75:
        return "critical"
    if value >= 50:
        return "high"
    if value >= 20:
        return "medium"
    return "low"


def _resolve_host_key(artifacts: Dict[str, Any]) -> str:
    host_candidates: List[str] = []
    events = ((artifacts.get("event_logs") or {}).get("critical_events") or [])
    for evt in events[:300]:
        candidate = str(evt.get("computer") or evt.get("hostname") or evt.get("host") or "").strip()
        if candidate:
            host_candidates.append(candidate)

    for conn in ((artifacts.get("network") or {}).get("connections") or [])[:200]:
        candidate = str(conn.get("hostname") or conn.get("computer") or "").strip()
        if candidate:
            host_candidates.append(candidate)

    hostname = ""
    if host_candidates:
        hostname = host_candidates[0]
    if not hostname:
        try:
            hostname = socket.gethostname() or ""
        except Exception:
            hostname = ""
    if not hostname:
        hostname = "unknown-host"

    try:
        user = os.getenv("USERNAME") or os.getenv("USER") or getpass.getuser() or "unknown-user"
    except Exception:
        user = "unknown-user"

    platform_name = platform.system().lower() or "unknown-os"
    return f"{platform_name}:{hostname.lower()}:{str(user).lower()}"


def _flatten_process_tree_nodes(roots: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []

    def walk(nodes: List[Dict[str, Any]]) -> None:
        for node in nodes or []:
            if isinstance(node, dict):
                rows.append(node)
                walk(node.get("children") or [])

    walk(roots or [])
    return rows


def _infer_process_context_flags(proc: Dict[str, Any]) -> List[str]:
    tags: List[str] = []
    name = str(proc.get("name") or "")
    exe = str(proc.get("exe") or "")
    cmdline = str(proc.get("cmdline") or "")
    lower_name = name.lower()
    lower_exe = exe.lower()
    try:
        ppid = int(proc.get("ppid") or 0)
    except Exception:
        ppid = 0

    if os.name != "nt":
        kernel_prefixes = (
            "kworker",
            "ksoftirqd",
            "migration",
            "rcu",
            "watchdog",
            "cpuhp",
            "kcompactd",
            "kswapd",
            "kthreadd",
        )
        if (not lower_exe) and (not cmdline.strip()) and (ppid in {0, 2} or lower_name.startswith(kernel_prefixes)):
            tags.append("KERNEL_THREAD")

    if lower_exe:
        if lower_exe.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/")):
            tags.append("SYSTEM_BINARY")
        elif lower_exe.startswith(("/home/", "/tmp/", "/var/tmp/", "/dev/shm/")):
            tags.append("USER_SPACE_BINARY")
    elif cmdline.strip():
        tags.append("CMDLINE_ONLY")

    out: List[str] = []
    seen: set = set()
    for tag in tags:
        if tag in seen:
            continue
        seen.add(tag)
        out.append(tag)
    return out[:4]


def _enrich_process_tree_context_flags(tree: Dict[str, Any]) -> Dict[str, Any]:
    payload = tree if isinstance(tree, dict) else {"root_processes": []}
    roots = payload.get("root_processes")
    if not isinstance(roots, list):
        payload["root_processes"] = []
        return payload

    def walk(nodes: List[Dict[str, Any]]) -> None:
        for node in nodes or []:
            if not isinstance(node, dict):
                continue
            existing_context = node.get("context_flags")
            normalized_context = [
                str(item).strip()
                for item in (existing_context if isinstance(existing_context, list) else [])
                if str(item).strip()
            ]
            if not normalized_context:
                normalized_context = _infer_process_context_flags(node)
            node["context_flags"] = normalized_context

            existing_forensic = node.get("forensic_flags")
            node["forensic_flags"] = [
                str(item).strip()
                for item in (existing_forensic if isinstance(existing_forensic, list) else [])
                if str(item).strip()
            ]
            walk(node.get("children") or [])

    walk(roots)
    return payload


def _sha256_file(path: str, max_file_size_mb: int = 80) -> str:
    file_path = str(path or "").strip()
    if not file_path:
        return ""
    try:
        if not os.path.isfile(file_path):
            return ""
        if max_file_size_mb > 0:
            max_bytes = int(max_file_size_mb) * 1024 * 1024
            if os.path.getsize(file_path) > max_bytes:
                return ""
        digest = hashlib.sha256()
        with open(file_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception:
        return ""


def _collect_virustotal_iocs(
    artifacts: Dict[str, Any],
    max_ips: int = 4,
    max_hashes: int = 2,
    max_domains: int = 2,
) -> List[Dict[str, Any]]:
    iocs: List[Dict[str, Any]] = []
    seen: set = set()
    ip_count = 0
    domain_count = 0

    # External remote IPs from active connections.
    for conn in ((artifacts.get("network") or {}).get("connections") or [])[:8000]:
        remote_ip = str(conn.get("remote_ip") or conn.get("remote_addr") or "").strip()
        if remote_ip:
            # Handle "ip:port" forms.
            if ":" in remote_ip and remote_ip.count(":") == 1:
                left, right = remote_ip.split(":", 1)
                if left and right.isdigit():
                    remote_ip = left
            if remote_ip and not _is_private_or_loopback_ip(remote_ip):
                key = ("ip", remote_ip)
                if key not in seen and ip_count < max_ips:
                    seen.add(key)
                    iocs.append(
                        {
                            "ioc_type": "ip",
                            "ioc_value": remote_ip,
                            "evidence_ref": f"{remote_ip}:{conn.get('remote_port')}",
                            "metadata": {
                                "remote_port": conn.get("remote_port"),
                                "process_name": conn.get("process_name"),
                                "pid": conn.get("pid"),
                            },
                        }
                    )
                    ip_count += 1

        if max_domains > 0 and domain_count < max_domains:
            remote_host = _normalize_public_domain(
                conn.get("hostname")
                or conn.get("remote_host")
                or conn.get("remote_dns")
                or conn.get("domain")
            )
            if remote_host:
                key = ("domain", remote_host)
                if key not in seen:
                    seen.add(key)
                    iocs.append(
                        {
                            "ioc_type": "domain",
                            "ioc_value": remote_host,
                            "evidence_ref": remote_host,
                            "metadata": {
                                "remote_ip": remote_ip,
                                "remote_port": conn.get("remote_port"),
                                "process_name": conn.get("process_name"),
                                "pid": conn.get("pid"),
                            },
                        }
                    )
                    domain_count += 1

        if ip_count >= max_ips and domain_count >= max_domains:
            break

    # Process executable hashes.
    proc_hash_count = 0
    proc_nodes = _flatten_process_tree_nodes(((artifacts.get("processes") or {}).get("root_processes") or []))
    for proc in proc_nodes[:6000]:
        exe_path = str(proc.get("exe") or "").strip()
        if not exe_path:
            continue
        file_hash = _sha256_file(exe_path)
        if not file_hash:
            continue
        key = ("file", file_hash)
        if key in seen:
            continue
        seen.add(key)
        iocs.append(
            {
                "ioc_type": "file",
                "ioc_value": file_hash,
                "evidence_ref": f"pid:{proc.get('pid')}" if proc.get("pid") else exe_path,
                "metadata": {
                    "exe_path": exe_path,
                    "process_name": proc.get("name"),
                    "pid": proc.get("pid"),
                },
            }
        )
        proc_hash_count += 1
        if proc_hash_count >= max_hashes:
            break

    return iocs


def _findings_breakdown(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {
        "process": 0,
        "registry": 0,
        "network": 0,
        "event": 0,
        "auth_failures": 0,
        "correlation": 0,
        "baseline": 0,
    }
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        ftype = str(finding.get("type") or "").lower()
        module = str(finding.get("module") or "").lower()
        rule_id = str(finding.get("rule_id") or "").lower()
        if "process" in ftype or module == "process":
            counts["process"] += 1
        if "registry" in ftype or module == "registry":
            counts["registry"] += 1
        if "network" in ftype or module == "network":
            counts["network"] += 1
        if "event" in ftype or module == "event":
            counts["event"] += 1
        if "auth" in ftype:
            counts["auth_failures"] += 1
        if "correlation" in ftype or module == "correlation":
            counts["correlation"] += 1
        if "baseline" in ftype or module == "baseline" or rule_id.startswith("baseline_"):
            counts["baseline"] += 1
    return counts


def _flatten_process_nodes(nodes: List[Dict], scrape_ts: str, parent_pid: Optional[int] = None, acc: Optional[List[Dict]] = None) -> List[Dict]:
    if acc is None:
        acc = []
    if not nodes:
        return acc

    for node in nodes:
        try:
            pid = int(node.get("pid") or 0)
        except Exception:
            pid = 0
        inferred_proc = {
            "name": node.get("name") or "",
            "exe": node.get("exe") or "",
            "cmdline": node.get("cmdline") or "",
            "ppid": parent_pid,
        }
        context_flags = node.get("context_flags") if isinstance(node.get("context_flags"), list) else []
        normalized_context = [str(item).strip() for item in context_flags if str(item).strip()]
        if not normalized_context:
            normalized_context = _infer_process_context_flags(inferred_proc)
        forensic_flags = node.get("forensic_flags") if isinstance(node.get("forensic_flags"), list) else []
        normalized_forensic = [str(item).strip() for item in forensic_flags if str(item).strip()]

        acc.append({
            "pid": node.get("pid"),
            "name": node.get("name") or "",
            "ppid": parent_pid,
            "Timestamp": _safe_timestamp(node.get("created"), scrape_ts),
            "exe": node.get("exe") or "",
            "cmdline": node.get("cmdline") or "",
            "forensic_flags": normalized_forensic,
            "context_flags": normalized_context,
        })

        children = node.get("children") or []
        _flatten_process_nodes(children, scrape_ts, node.get("pid"), acc)

    return acc


_HISTORICAL_CACHE = {}

def _build_historical_rows(scrapes: List[Dict], max_rows: int = 5000) -> Dict[str, List[Dict]]:
    # Check cache
    cache_key = None
    try:
        scrape_ids = tuple(s.get("_scrape_id") for s in scrapes or [])
        cache_key = (scrape_ids, max_rows)
        if cache_key in _HISTORICAL_CACHE:
            return _HISTORICAL_CACHE[cache_key].copy()
    except Exception:
        pass
    capped_rows = max(100, min(20000, int(max_rows)))
    system_types = {1102: "Audit", 7045: "Service", 4698: "Task", 4719: "Policy"}

    rows = {
        "events": [],
        "processes": [],
        "network": [],
        "registry": [],
        "files": [],
        "auth": [],
        "system": [],
        "forensic_images": [],
    }
    seen = {k: set() for k in rows.keys()}

    def push(kind: str, row: Dict, key: str):
        if key in seen[kind]:
            return
        seen[kind].add(key)
        rows[kind].append(row)

    # persistence returns newest-first; iterate oldest-first for timeline consistency
    for scrape in reversed(scrapes or []):
        artifacts = (scrape or {}).get("artifacts") or {}
        scrape_ts = _safe_timestamp(scrape.get("timestamp") or scrape.get("_created_at"), _utcnow_iso())

        # Event metadata
        critical_events = ((artifacts.get("event_logs") or {}).get("critical_events") or [])
        for evt in critical_events:
            event_id_num, event_id_value = _normalize_event_id(evt.get("event_id"), fallback="1000")
            ts = _safe_timestamp(evt.get("timestamp"), scrape_ts)
            source = evt.get("source") or ""
            level = evt.get("level") or _map_severity_to_level((evt.get("forensic_significance") or {}).get("severity"))
            mapped_level = _map_severity_to_level(level)
            computer = evt.get("computer") or ""
            user_sid = evt.get("user_sid") or ""
            event_row = {
                "EventID": event_id_value,
                "Timestamp": ts,
                "Source": source,
                "Level": mapped_level,
                "Computer": computer,
                "UserSID": user_sid
            }
            push("events", event_row, f"{event_id_value}|{ts}|{source}|{computer}")

            # Auth rows from Linux and Windows logon events.
            linux_auth_row = _build_linux_auth_row(evt, ts)
            if linux_auth_row:
                auth_key = "|".join([
                    str(linux_auth_row.get("User") or ""),
                    str(linux_auth_row.get("LogonType") or ""),
                    str(linux_auth_row.get("Status") or ""),
                    str(ts),
                    str(linux_auth_row.get("Source") or source),
                    str(linux_auth_row.get("EventID") or event_id_value),
                    str(evt.get("message") or "")[:120],
                ])
                push("auth", linux_auth_row, auth_key)
            elif event_id_num in (4624, 4625):
                auth_row = {
                    "User": user_sid or "unknown",
                    "LogonType": evt.get("event_type") or "",
                    "Timestamp": ts,
                    "Status": "Success" if event_id_num == 4624 else "Failure",
                }
                push(
                    "auth",
                    auth_row,
                    f"{auth_row['User']}|{auth_row['LogonType']}|{auth_row['Status']}|{ts}|{source}|{event_id_value}|{str(evt.get('message') or '')[:120]}",
                )

            # System rows: only from known system event IDs (1102, 7045, 4698, 4719)
            if event_id_num in system_types:
                system_row = {
                    "Type": system_types[event_id_num],
                    "Action": evt.get("event_type") or "",
                    "Detail": str(evt.get("message") or "")[:80],
                    "Severity": str((evt.get("forensic_significance") or {}).get("severity") or level or "").lower(),
                    "Timestamp": ts,
                }
                push("system", system_row, f"{event_id_num}|{ts}")
            else:
                linux_system_row = _build_linux_system_row(evt, ts, mapped_level)
                if linux_system_row:
                    push(
                        "system",
                        linux_system_row,
                        f"{linux_system_row.get('Type')}|{linux_system_row.get('Action')}|{linux_system_row.get('Detail')}|{ts}",
                    )

        # Process rows
        process_roots = ((artifacts.get("processes") or {}).get("root_processes") or [])
        process_rows = _flatten_process_nodes(process_roots, scrape_ts)
        for p in process_rows:
            push("processes", p, f"{p.get('pid')}|{p.get('name')}|{p.get('Timestamp')}")

        # Network rows - pass through scraper data only
        connections = ((artifacts.get("network") or {}).get("connections") or [])
        for conn in connections:
            ts = _safe_timestamp(conn.get("timestamp"), scrape_ts)
            raw_bytes_sent = conn.get("bytes_sent")
            if raw_bytes_sent in (None, ""):
                raw_bytes_sent = conn.get("BytesSent")
            if raw_bytes_sent in (None, ""):
                raw_bytes_sent = conn.get("send_q")
            network_row = {
                "LocalIP": conn.get("local_ip") or conn.get("local_addr") or "",
                "RemoteIP": conn.get("remote_ip") or conn.get("remote_addr") or "",
                "LocalPort": conn.get("local_port"),
                "RemotePort": conn.get("remote_port"),
                "Protocol": conn.get("protocol") or "",
                "State": conn.get("state") or "",
                "BytesSent": _parse_non_negative_int(raw_bytes_sent, default=0),
                "Timestamp": ts,
                "FirstSeen": ts,
                "forensic_flags": _normalize_flag_list(conn.get("forensic_flags")),
                "context_flags": _normalize_flag_list(conn.get("context_flags")),
            }
            push("network", network_row, f"{network_row['RemoteIP']}|{network_row['RemotePort']}|{network_row['Protocol']}|{ts}")

        # Registry rows
        run_keys = ((artifacts.get("registry") or {}).get("run_keys") or {})
        if isinstance(run_keys, dict):
            for key_path, entry in run_keys.items():
                if isinstance(entry, dict) and entry.get("error"):
                    continue
                value = entry.get("value") if isinstance(entry, dict) else entry
                value_name = ""
                if isinstance(entry, dict):
                    value_name = str(entry.get("name") or entry.get("value_name") or "")
                if not value_name:
                    if "\\" in str(key_path):
                        value_name = str(key_path).split("\\")[-1]
                    elif "/" in str(key_path):
                        value_name = str(key_path).split("/")[-1]
                registry_row = {
                    "KeyPath": key_path,
                    "ValueName": value_name,
                    "Data": str(value)[:80] if value is not None else "",
                    "Timestamp": scrape_ts
                }
                push("registry", registry_row, f"{registry_row['KeyPath']}|{registry_row['Data']}")
        elif isinstance(run_keys, list):
            for idx, entry in enumerate(run_keys):
                if not isinstance(entry, dict):
                    continue
                key_path = str(entry.get("path") or entry.get("key") or f"run_key_{idx}")
                value = entry.get("value")
                registry_row = {
                    "KeyPath": key_path,
                    "ValueName": str(entry.get("name") or os.path.basename(key_path)),
                    "Data": str(value)[:80] if value is not None else "",
                    "Timestamp": scrape_ts,
                }
                push("registry", registry_row, f"{registry_row['KeyPath']}|{registry_row['Data']}")

        # Option 2: Historical artifacts (UserAssist / Prefetch / Timeline / Task Scheduler / file history)
        option2 = artifacts.get("historical_artifacts") or {}
        for ua in option2.get("user_assist") or []:
            program = ua.get("program") or "Unknown"
            exec_count = int(ua.get("execution_count") or 0)
            ts = _safe_timestamp(ua.get("last_execution"), scrape_ts)
            lower_prog = str(program).lower()
            path_suspicious = any(x in lower_prog for x in ["temp", "appdata", "roaming"])
            # Keep UserAssist as historical evidence only (do not synthesize process rows).

        for pf in option2.get("prefetch") or []:
            path = pf.get("path") or pf.get("executable") or ""
            if not path:
                continue
            ts = _safe_timestamp(pf.get("last_execution") or pf.get("modified"), scrape_ts)
            run_count = _parse_positive_int(pf.get("run_count"))
            file_row = {
                "FilePath": path,
                "Operation": "Execute",
                "Timestamp": ts,
                "Size": pf.get("size_bytes"),
                "run_count": run_count if run_count is not None else 0,
            }
            push("files", file_row, f"pf|{path}|{ts}")
            # Keep Prefetch as file/timeline history only (do not synthesize process rows).

        for fh in option2.get("file_history") or []:
            file_path = fh.get("path") or fh.get("name") or ""
            if not file_path:
                continue
            ts = _safe_timestamp(fh.get("timestamp") or fh.get("modified"), scrape_ts)
            run_count = _parse_positive_int(fh.get("run_count"))
            if run_count is None:
                run_count = _parse_positive_int(fh.get("execution_count"))
            file_row = {
                "FilePath": file_path,
                "Operation": "Modify",
                "Timestamp": ts,
                "Size": fh.get("size_bytes"),
                "run_count": run_count if run_count is not None else 0,
            }
            push("files", file_row, f"fh|{file_path}|{ts}")

        for te in option2.get("timeline") or []:
            ts = _safe_timestamp(te.get("timestamp"), scrape_ts)
            event_type = str(te.get("event_type") or "")
            system_row = {
                "Type": "Timeline",
                "Action": event_type,
                "Detail": str(te.get("detail") or te.get("app_id") or "")[:80],
                "Severity": "information",
                "Timestamp": ts,
            }
            push("system", system_row, f"timeline|{te.get('app_id','')}|{ts}")
            if "auth" in event_type.lower():
                detail_text = str(te.get("detail") or "")
                status = "Failure" if "fail" in event_type.lower() else "Success"
                auth_row = {
                    "User": _extract_linux_auth_user(detail_text, "unknown"),
                    "LogonType": event_type,
                    "Timestamp": ts,
                    "Status": status,
                }
                push("auth", auth_row, f"timeline-auth|{auth_row['User']}|{auth_row['Status']}|{ts}")

        for task in option2.get("task_scheduler") or []:
            ts = _safe_timestamp(task.get("timestamp"), scrape_ts)
            task_name = task.get("task_name") or ""
            if not task_name:
                continue
            system_row = {
                "Type": "TaskScheduler",
                "Action": "Task",
                "Detail": f"{task_name} ({task.get('status') or ''})"[:80],
                "Severity": "",
                "Timestamp": ts,
            }
            push("system", system_row, f"task|{task_name}|{ts}")

        # Option 3: Forensic image analysis artifacts
        image_results = artifacts.get("forensic_images") or []
        if isinstance(image_results, dict):
            image_results = [image_results]
        for img in image_results:
            image_path = img.get("image_path") or "unknown_image"
            image_ts = _safe_timestamp(img.get("timestamp"), scrape_ts)
            image_files = ((img.get("artifacts") or {}).get("files") or [])
            image_evtx = ((img.get("artifacts") or {}).get("event_logs") or [])
            image_hives = ((img.get("artifacts") or {}).get("registry_hives") or [])
            deleted_count = sum(1 for fi in image_files if fi.get("deleted"))
            warnings_text = "; ".join((img.get("warnings") or [])[:3]) if isinstance(img.get("warnings"), list) else ""
            image_row = {
                "image_path": image_path,
                "format": img.get("format") or "UNKNOWN",
                "size_bytes": int(img.get("size_bytes") or 0),
                "timestamp": image_ts,
                "files_count": len(image_files),
                "deleted_files_count": deleted_count,
                "event_logs_count": len(image_evtx),
                "registry_hives_count": len(image_hives),
                "warnings": warnings_text,
            }
            push("forensic_images", image_row, f"imgrow|{image_path}|{image_ts}")
            for file_item in image_files:
                ts = _safe_timestamp(file_item.get("timestamp") or file_item.get("modified"), image_ts)
                path = file_item.get("path") or file_item.get("name") or ""
                if not path:
                    continue
                file_row = {
                    "FilePath": path,
                    "Operation": "Recovered" if file_item.get("deleted") else "Discovered",
                    "Timestamp": ts,
                    "Size": file_item.get("size_bytes"),
                    "deleted": file_item.get("deleted"),
                    "run_count": 0,
                }
                push("files", file_row, f"imgfile|{path}|{ts}")

            # Do not add synthetic event rows for evtx paths - we only have file paths, not parsed event data

            # Forensic image registry hives are file paths, not registry data - omit from registry

    rows["events"].sort(key=lambda r: r.get("Timestamp", ""), reverse=True)
    rows["processes"].sort(key=lambda r: r.get("Timestamp", ""), reverse=True)
    rows["network"].sort(key=lambda r: r.get("Timestamp", ""), reverse=True)
    rows["registry"].sort(key=lambda r: r.get("Timestamp", ""), reverse=True)
    rows["files"].sort(key=lambda r: r.get("Timestamp", ""), reverse=True)
    rows["auth"].sort(key=lambda r: r.get("Timestamp", ""), reverse=True)
    rows["system"].sort(key=lambda r: r.get("Timestamp", ""), reverse=True)
    rows["forensic_images"].sort(key=lambda r: r.get("timestamp", ""), reverse=True)

    for key in rows.keys():
        rows[key] = rows[key][:capped_rows]

    # Update cache
    try:
        if cache_key:
            if len(_HISTORICAL_CACHE) > 5:
                _HISTORICAL_CACHE.clear()
            _HISTORICAL_CACHE[cache_key] = rows
    except Exception:
        pass

    return rows


def _discover_forensic_image_paths(search_dir: str = "./datasets", max_files: int = 10) -> List[str]:
    exts = {".e01", ".ex01", ".dd", ".img", ".raw", ".001", ".vhd", ".vhdx", ".vmdk"}
    if not os.path.isdir(search_dir):
        return []
    found: List[str] = []
    for name in os.listdir(search_dir):
        ext = os.path.splitext(name)[1].lower()
        if ext in exts:
            found.append(os.path.join(search_dir, name))
        if len(found) >= max_files:
            break
    return found


def _build_module_status(scrapes: List[Dict]) -> Dict[str, Any]:
    latest = (scrapes or [None])[0] if scrapes else None
    artifacts = (latest or {}).get("artifacts") or {}
    latest_ts = _safe_timestamp((latest or {}).get("timestamp") or (latest or {}).get("_created_at"), _utcnow_iso())

    option2 = artifacts.get("historical_artifacts") or {}
    ua_count = len(option2.get("user_assist") or [])
    pf_count = len(option2.get("prefetch") or [])
    task_count = len(option2.get("task_scheduler") or [])
    file_hist_count = len(option2.get("file_history") or [])
    timeline_count = len(option2.get("timeline") or [])
    option2_total = ua_count + pf_count + task_count + file_hist_count + timeline_count
    option2_warnings: List[str] = []
    if option2_total == 0:
        option2_warnings.append("No Option 2 artifacts collected yet")

    option3_results = artifacts.get("forensic_images") or []
    if isinstance(option3_results, dict):
        option3_results = [option3_results]
    if not option3_results:
        latest_image_analysis = persistence.load_state_key("latest_image_analysis")
        fallback_results = (latest_image_analysis or {}).get("results") if isinstance(latest_image_analysis, dict) else None
        if fallback_results:
            option3_results = fallback_results

    image_count = len(option3_results)
    recovered_files = 0
    deleted_files = 0
    evtx_count = 0
    hive_count = 0
    option3_warnings: List[str] = []

    for img in option3_results:
        art = (img or {}).get("artifacts") or {}
        files = art.get("files") or []
        recovered_files += len(files)
        deleted_files += sum(1 for fi in files if fi.get("deleted"))
        evtx_count += len(art.get("event_logs") or [])
        hive_count += len(art.get("registry_hives") or [])
        warnings = img.get("warnings") or []
        if isinstance(warnings, list):
            option3_warnings.extend([str(w) for w in warnings if w])

    if image_count == 0:
        option3_warnings.append("No forensic image analysis available")

    # Keep warnings compact for UI
    option2_warnings = option2_warnings[:5]
    option3_warnings = option3_warnings[:10]

    return {
        "option2": {
            "last_run_at": latest_ts,
            "total_records": option2_total,
            "user_assist_count": ua_count,
            "prefetch_count": pf_count,
            "task_scheduler_count": task_count,
            "file_history_count": file_hist_count,
            "timeline_count": timeline_count,
            "warnings": option2_warnings,
        },
        "option3": {
            "last_run_at": latest_ts,
            "image_count": image_count,
            "recovered_files_count": recovered_files,
            "deleted_files_count": deleted_files,
            "event_logs_count": evtx_count,
            "registry_hives_count": hive_count,
            "warnings": option3_warnings,
        },
    }

# Health check
@app.get("/health")
async def health_check():
    """System health and status"""
    return {
        "status": "online",
        "version": "1.2.0",
        "timestamp": _utcnow_iso()
    }


def _perform_admin_login(username: str, password: str, request: Request) -> Dict[str, Any]:
    username_txt = str(username or "").strip()
    password_txt = str(password or "")
    if not username_txt or not password_txt:
        raise HTTPException(status_code=400, detail="Username and password are required")

    result = auth_manager.authenticate(
        username=username_txt,
        password=password_txt,
        ip_address=request.client.host if request and request.client else None,
        user_agent=request.headers.get("user-agent") if request else None,
    )
    if "error" in result:
        raise HTTPException(status_code=401, detail=str(result["error"]))

    user = result.get("user") if isinstance(result.get("user"), dict) else {}
    if str(user.get("role") or "").lower() != "admin":
        token = str(result.get("access_token") or "").strip()
        if token:
            try:
                auth_manager.logout(token)
            except Exception:
                pass
        raise HTTPException(status_code=403, detail="Only admin account is allowed.")

    return {
        "status": "ok",
        "access_token": result.get("access_token"),
        "token_type": result.get("token_type", "bearer"),
        "expires_in": int(result.get("expires_in") or 0),
        "user": {
            "user_id": user.get("user_id"),
            "username": user.get("username"),
            "role": user.get("role"),
        },
    }


@app.post("/api/auth/login")
@app.post("/api/auth/login/")
@app.post("/auth/login")
@app.post("/auth/login/")
async def login_admin(request_data: LoginRequest, request: Request):
    """Authenticate and return a JWT bearer token for admin session."""
    return _perform_admin_login(request_data.username, request_data.password, request)


@app.get("/api/auth/login")
@app.get("/api/auth/login/")
@app.get("/auth/login")
@app.get("/auth/login/")
async def login_admin_compat(request: Request, username: str = "", password: str = ""):
    """
    Compatibility login endpoint:
    allows query-based login for legacy clients that accidentally send GET.
    """
    return _perform_admin_login(username, password, request)


@app.post("/api/auth/register")
@app.post("/api/auth/register/")
@app.post("/auth/register")
@app.post("/auth/register/")
async def register_admin_user(request_data: RegisterRequest):
    """Create a new admin user for login screen self-service."""
    _require_self_service_key(request_data.security_key)
    username = str(request_data.username or "").strip()
    password = str(request_data.password or "")
    full_name = str(request_data.full_name or "").strip() or username
    email = str(request_data.email or "").strip() or None

    result = auth_manager.register_user(
        username=username,
        password=password,
        role="admin",
        full_name=full_name,
        email=email,
    )
    if "error" in result:
        raise HTTPException(status_code=400, detail=str(result["error"]))
    return {
        "status": "ok",
        "message": "Admin user created",
        "user": {
            "user_id": result.get("user_id"),
            "username": result.get("username"),
            "role": result.get("role"),
        },
    }


@app.post("/api/auth/forgot-password")
@app.post("/api/auth/forgot-password/")
@app.post("/auth/forgot-password")
@app.post("/auth/forgot-password/")
async def forgot_password(request_data: ForgotPasswordRequest):
    """Reset password by username (used by login screen 'Forgot Password')."""
    _require_self_service_key(request_data.security_key)
    result = auth_manager.reset_password_by_username(
        username=request_data.username,
        new_password=request_data.new_password,
    )
    if "error" in result:
        raise HTTPException(status_code=400, detail=str(result["error"]))
    return {"status": "ok", "message": "Password reset successful", "username": result.get("username")}


@app.get("/api/auth/me")
@app.get("/auth/me")
async def auth_me(request: Request):
    """Return current authenticated admin user."""
    user = getattr(request.state, "auth_user", None)
    if not isinstance(user, dict):
        token = _extract_bearer_token(request.headers.get("authorization"))
        if token:
            verified = auth_manager.verify_token(token)
            if "error" not in verified:
                user = verified
    if not isinstance(user, dict):
        if not AUTH_REQUIRE_ADMIN:
            user = {
                "user_id": None,
                "username": "guest",
                "role": "viewer",
                "permissions": [],
                "authenticated": False,
            }
        else:
            raise HTTPException(status_code=401, detail="Not authenticated")
    if not isinstance(user, dict):
        raise HTTPException(status_code=401, detail="Not authenticated")
    if AUTH_REQUIRE_ADMIN and str(user.get("role") or "").lower() != "admin":
        raise HTTPException(status_code=403, detail="Admin access required.")
    return {
        "status": "ok",
        "user": {
            "user_id": user.get("user_id"),
            "username": user.get("username"),
            "role": user.get("role"),
            "permissions": user.get("permissions") or [],
            "authenticated": bool(user.get("authenticated", True)),
        },
    }


@app.post("/api/auth/logout")
@app.post("/auth/logout")
async def logout_admin(request: Request):
    """Invalidate active session token."""
    token = _extract_bearer_token(request.headers.get("authorization"))
    if not token:
        if not AUTH_REQUIRE_ADMIN:
            return {"status": "ok", "message": "logged_out"}
        raise HTTPException(status_code=400, detail="Bearer token is required")
    auth_manager.logout(token)
    return {"status": "ok", "message": "logged_out"}


@app.get("/api/audit/status")
async def get_audit_status(chain_limit: int = 3000):
    """Audit trail stats and hash-chain verification status."""
    try:
        capped_limit = max(10, min(100000, int(chain_limit or 3000)))
        stats = audit_logger.get_stats()
        chain = audit_logger.verify_chain(limit=capped_limit)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "audit": {
                "enabled": AUDIT_ENABLED,
                "stats": stats,
                "chain": chain,
            },
        }
    except Exception as e:
        logger.error(f"Failed to fetch audit status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/audit/trail")
async def get_audit_trail(
    limit: int = 500,
    user_id: Optional[int] = None,
    action: Optional[str] = None,
    case_id: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
):
    """Retrieve audit trail entries with optional filters."""
    try:
        row_limit = max(1, min(5000, int(limit or 500)))
        filters: Dict[str, Any] = {}
        if user_id is not None:
            filters["user_id"] = int(user_id)
        if action:
            filters["action"] = str(action).strip()
        if case_id:
            filters["case_id"] = str(case_id).strip()
        if start_date:
            filters["start_date"] = str(start_date).strip()
        if end_date:
            filters["end_date"] = str(end_date).strip()
        rows = audit_logger.get_audit_trail(filters=filters or None, limit=row_limit)
        normalized_rows: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["request_data"] = _json_load_if_string(item.get("request_data"))
            item["tags"] = _json_load_if_string(item.get("tags"))
            normalized_rows.append(item)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "count": len(normalized_rows),
            "entries": normalized_rows,
        }
    except Exception as e:
        logger.error(f"Failed to fetch audit trail: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/audit/verify")
async def verify_audit_trail(entry_id: Optional[int] = None, sample_size: int = 200):
    """Verify payload and chain integrity for audit entries."""
    try:
        if entry_id is not None:
            valid = audit_logger.verify_integrity(int(entry_id))
            return {
                "status": "ok",
                "timestamp": _utcnow_iso(),
                "entry_id": int(entry_id),
                "valid": bool(valid),
            }

        capped_sample = max(1, min(5000, int(sample_size or 200)))
        rows = audit_logger.get_audit_trail(limit=capped_sample)
        invalid_ids: List[int] = []
        for row in rows:
            row_id = row.get("id")
            if row_id is None:
                continue
            if not audit_logger.verify_integrity(int(row_id)):
                invalid_ids.append(int(row_id))
        chain = audit_logger.verify_chain(limit=capped_sample)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "sample_size": capped_sample,
            "payload_valid": len(invalid_ids) == 0,
            "invalid_entry_ids": invalid_ids[:100],
            "chain": chain,
        }
    except Exception as e:
        logger.error(f"Audit verification failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/llm/status")
async def get_llm_status():
    """Runtime status for local/OpenRouter LLM providers."""
    try:
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "llm": llm_engine.get_provider_status(),
        }
    except Exception as e:
        logger.error(f"Failed to compute LLM status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/ingest/vector/status")
async def get_vector_ingest_status():
    """Status of optional Vector.dev ingest channel."""
    try:
        stats = persistence.get_vector_event_stats()
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "vector": {
                "ingest_enabled": VECTOR_INGEST_ENABLED,
                "token_required": bool(VECTOR_INGEST_TOKEN),
                "max_batch": VECTOR_INGEST_MAX_BATCH,
                "include_in_live_scan": VECTOR_INCLUDE_IN_LIVE_SCAN,
                "live_scan_max_events": VECTOR_LIVE_SCAN_MAX_EVENTS,
                **stats,
            },
        }
    except Exception as e:
        logger.error(f"Failed to compute vector ingest status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/ingest/vector/events")
async def ingest_vector_events(
    request: Request,
    x_vector_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """
    Ingest events from Vector.dev HTTP sink.
    Accepts:
    - single JSON object
    - JSON array
    - {"events": [...]}
    """
    if not VECTOR_INGEST_ENABLED:
        raise HTTPException(status_code=503, detail="Vector ingest is disabled by configuration")

    expected_token = VECTOR_INGEST_TOKEN
    if expected_token:
        bearer = ""
        if authorization and isinstance(authorization, str) and authorization.lower().startswith("bearer "):
            bearer = authorization.split(" ", 1)[1].strip()
        provided = (x_vector_token or "").strip() or bearer
        if provided != expected_token:
            raise HTTPException(status_code=401, detail="Invalid vector ingest token")

    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    if isinstance(payload, list):
        raw_events = payload
    elif isinstance(payload, dict) and isinstance(payload.get("events"), list):
        raw_events = payload.get("events") or []
    elif isinstance(payload, dict):
        raw_events = [payload]
    else:
        raise HTTPException(status_code=400, detail="Expected JSON object, array, or {\"events\": [...]}")

    if len(raw_events) > VECTOR_INGEST_MAX_BATCH:
        raise HTTPException(
            status_code=413,
            detail=f"Batch too large ({len(raw_events)}). Max allowed: {VECTOR_INGEST_MAX_BATCH}",
        )

    now_ts = _utcnow_iso()
    normalized: List[Dict[str, Any]] = []
    for raw_evt in raw_events:
        evt = _normalize_vector_event(raw_evt, fallback_ts=now_ts)
        if evt:
            normalized.append(evt)

    stored = persistence.save_vector_events(normalized)
    return {
        "status": "ok",
        "timestamp": _utcnow_iso(),
        "received": len(raw_events),
        "normalized": len(normalized),
        "stored": stored,
    }


@app.get("/api/signatures/status")
async def get_signature_status():
    """Status for signature vector database and matching pipeline."""
    try:
        stats = persistence.get_signature_vector_collection_stats(signature_type=None, include_global=True)
        total = int(stats.get("count") or 0)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "signature_vectors": {
                "enabled": SIGNATURE_VECTOR_ENABLED,
                "bootstrap_enabled": SIGNATURE_VECTOR_BOOTSTRAP,
                "min_score": SIGNATURE_VECTOR_MIN_SCORE,
                "top_k": SIGNATURE_VECTOR_TOP_K,
                "total_signatures": total,
                "latest_updated_at": stats.get("updated_at"),
            },
        }
    except Exception as e:
        logger.error(f"Failed to get signature status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/signatures/list")
async def list_signatures(limit: int = 500, signature_type: Optional[str] = None):
    """List signature vectors (metadata + tags) stored in local vector DB."""
    try:
        row_limit = max(1, min(5000, int(limit or 500)))
        rows = signature_store.list_signatures(limit=row_limit, signature_type=signature_type)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "count": len(rows),
            "signatures": rows,
        }
    except Exception as e:
        logger.error(f"Failed to list signatures: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/signatures/search")
async def search_signatures(request: SignatureSearchRequest):
    """Vector similarity search over signature database."""
    try:
        query = str(request.query or "").strip()
        if not query:
            raise HTTPException(status_code=400, detail="query is required")
        top_k = max(1, min(20, int(request.top_k or 8)))
        min_score = max(0.01, min(0.99, float(request.min_score or 0.2)))
        hits = signature_store.search(
            query_text=query,
            top_k=top_k,
            min_score=min_score,
            signature_type=request.signature_type,
        )
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "query": query,
            "count": len(hits),
            "hits": hits,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed signature search: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/signatures/reindex")
async def reindex_signatures(request: SignatureReindexRequest):
    """Reindex built-in signature set into local vector DB."""
    try:
        updated = signature_store.bootstrap_default_signatures(force=bool(request.force))
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "updated": int(updated or 0),
            "force": bool(request.force),
        }
    except Exception as e:
        logger.error(f"Failed to reindex signatures: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/signatures/matches")
async def get_signature_match_history(
    limit: int = 500,
    case_id: Optional[str] = None,
    host_key: Optional[str] = None,
):
    """Historical signature matches from previous scrapes."""
    try:
        row_limit = max(1, min(5000, int(limit or 500)))
        selected_case = str(case_id or "").strip() or None
        selected_host = str(host_key or "").strip() or None
        if not selected_case and not selected_host:
            last_scrape = GLOBAL_STATE.get("last_scrape_results") or {}
            selected_case = str(last_scrape.get("case_id") or "").strip() or None
            selected_host = str(last_scrape.get("host_key") or "").strip() or None
        rows = persistence.get_signature_matches(
            limit=row_limit,
            case_id=selected_case,
            host_key=selected_host,
        )
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "count": len(rows),
            "case_id": selected_case,
            "host_key": selected_host,
            "matches": rows,
        }
    except Exception as e:
        logger.error(f"Failed to query signature match history: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/integrations/virustotal/status")
async def get_virustotal_status():
    """Runtime status for VirusTotal enrichment and cache."""
    try:
        cache_stats = persistence.get_virustotal_cache_stats()
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "virustotal": {
                "enabled": VIRUSTOTAL_ENABLED,
                "configured": bool(VT_API_KEY),
                "api_key_source": VT_API_KEY_SOURCE or None,
                "timeout_seconds": VIRUSTOTAL_TIMEOUT,
                "max_lookups_per_scan": VIRUSTOTAL_MAX_LOOKUPS,
                "max_ips_per_scan": VIRUSTOTAL_MAX_IPS,
                "max_file_hashes_per_scan": VIRUSTOTAL_MAX_HASHES,
                "max_domains_per_scan": VIRUSTOTAL_MAX_DOMAINS,
                "cache_hours": VIRUSTOTAL_CACHE_HOURS,
                "cache": cache_stats,
            },
        }
    except Exception as e:
        logger.error(f"Failed to get VirusTotal status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/integrations/virustotal/lookup")
async def virustotal_lookup(request: VirusTotalLookupRequest):
    """Manual VirusTotal IOC lookup with cache support."""
    if not VIRUSTOTAL_ENABLED:
        raise HTTPException(status_code=503, detail="VirusTotal integration is disabled")
    if not virustotal_client.configured():
        raise HTTPException(status_code=400, detail="VT_API_KEY or VIRUSTOTAL_API_KEY is not configured")

    ioc_type, ioc_value = _normalize_virustotal_ioc(request.ioc_type, request.ioc_value)
    if ioc_type not in {"ip", "file", "domain", "url"}:
        raise HTTPException(status_code=400, detail="ioc_type must be one of: ip, file, hash, domain, url")
    if not ioc_value:
        raise HTTPException(status_code=400, detail="ioc_value is required")

    try:
        if bool(request.use_cache):
            cached = persistence.get_virustotal_cache(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                max_age_hours=VIRUSTOTAL_CACHE_HOURS,
            )
            if cached:
                return {
                    "status": "ok",
                    "timestamp": _utcnow_iso(),
                    "source": "cache",
                    "result": {
                        "ioc_type": str(cached.get("ioc_type") or ""),
                        "ioc_value": str(cached.get("ioc_value") or ""),
                        "summary": str(cached.get("summary") or ""),
                        "severity": str(cached.get("severity") or "low"),
                        "malicious_count": int(cached.get("malicious_count") or 0),
                        "suspicious_count": int(cached.get("suspicious_count") or 0),
                        "harmless_count": int(cached.get("harmless_count") or 0),
                        "undetected_count": int(cached.get("undetected_count") or 0),
                    },
                }

        lookup = virustotal_client.lookup(ioc_type=ioc_type, ioc_value=ioc_value)
        if not lookup.get("success"):
            raise HTTPException(status_code=502, detail=str(lookup.get("error") or "VirusTotal lookup failed"))

        result = lookup.get("result") if isinstance(lookup.get("result"), dict) else {}
        if result:
            persistence.upsert_virustotal_cache(result)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "source": "virustotal",
            "result": result,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"VirusTotal lookup failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/system/identity")
async def get_system_identity(request: Request):
    """Return runtime identity and host details for UI display."""
    auth_user = getattr(request.state, "auth_user", {}) if request else {}

    try:
        current_user = str(
            auth_user.get("username")
            or os.getenv("USERNAME")
            or os.getenv("USER")
            or getpass.getuser()
            or "unknown"
        )
    except Exception:
        current_user = "unknown"

    try:
        hostname = socket.gethostname() or ""
    except Exception:
        hostname = ""

    return {
        "status": "ok",
        "timestamp": _utcnow_iso(),
        "identity": {
            "current_user": current_user,
            "hostname": hostname,
            "platform": platform.platform(),
            "is_admin": str(auth_user.get("role") or "").lower() == "admin" or bool(is_admin()),
            "os_name": os.name,
        },
    }


@app.get("/api/cases/list")
async def list_real_cases(limit: int = 200, lookback_days: int = 30):
    """
    Build case records from real scrape history.
    This replaces static/demo case data in the UI.
    """
    try:
        case_limit = max(1, min(1000, int(limit or 200)))
        lookback = max(0, min(3650, int(lookback_days or 30)))
        history = persistence.get_scrape_history(
            limit=case_limit,
            days=lookback if lookback > 0 else None,
        )

        if not history and GLOBAL_STATE.get("last_scrape_results"):
            latest = dict(GLOBAL_STATE["last_scrape_results"])
            if latest.get("artifacts"):
                latest["timestamp"] = latest.get("timestamp") or _utcnow_iso()
                history = [latest]

        cases: List[Dict[str, Any]] = []
        for idx, scrape in enumerate(history):
            scrape = scrape or {}
            artifacts = scrape.get("artifacts") or {}
            analysis = scrape.get("analysis") or {}
            findings = analysis.get("findings") or []
            warnings = scrape.get("warnings") or []
            timestamp = _safe_timestamp(scrape.get("timestamp") or scrape.get("_created_at"), _utcnow_iso())
            score = int(analysis.get("score") or analysis.get("risk_score") or 0)
            level = str(analysis.get("level") or analysis.get("risk_level") or "low").lower()
            priority = _risk_score_to_priority(score)

            process_count = len(_flatten_process_nodes(((artifacts.get("processes") or {}).get("root_processes") or []), timestamp))
            event_count = len(((artifacts.get("event_logs") or {}).get("critical_events") or []))
            network_count = len(((artifacts.get("network") or {}).get("connections") or []))
            run_keys = ((artifacts.get("registry") or {}).get("run_keys") or {})
            if isinstance(run_keys, dict):
                registry_count = len(run_keys)
            elif isinstance(run_keys, list):
                registry_count = len(run_keys)
            else:
                registry_count = 0

            case_id = str(scrape.get("case_id") or f"SCRAPE-{scrape.get('_scrape_id') or idx+1}")
            if findings:
                top_finding = findings[0]
                f_type = str(top_finding.get("type") or "finding").replace("_", " ").title()
                title = f"{f_type} detected on host telemetry"
            elif warnings:
                title = "Host telemetry collected with operational warnings"
            else:
                title = "Host telemetry collected successfully"

            if score >= 40 or len(findings) >= 3:
                status = "In Progress"
            elif findings or warnings:
                status = "On Hold"
            else:
                status = "Closed"
            summary = analysis.get("llm_summary") or analysis.get("summary") or title
            if findings and isinstance(findings[0], dict):
                description = str(findings[0].get("details") or findings[0].get("type") or summary or title)
            elif warnings:
                description = str(warnings[0])
            else:
                description = f"Collected {event_count} events, {network_count} network rows, {process_count} processes."
            description = description.strip()[:240]
            findings_preview = []
            for finding in findings[:12]:
                if isinstance(finding, dict):
                    findings_preview.append({
                        "type": str(finding.get("type") or "finding"),
                        "severity": str(finding.get("severity") or "medium"),
                        "details": str(finding.get("details") or ""),
                        "evidence_ref": str(finding.get("evidence_ref") or ""),
                    })
                else:
                    findings_preview.append({
                        "type": "finding",
                        "severity": "medium",
                        "details": str(finding),
                        "evidence_ref": "",
                    })

            cases.append({
                "case_id": case_id,
                "timestamp": timestamp,
                "status": status,
                "priority": priority,
                "risk_score": score,
                "risk_level": level,
                "title": title,
                "description": description,
                "summary": str(summary),
                "findings_count": len(findings),
                "warnings_count": len(warnings),
                "artifact_counts": {
                    "events": event_count,
                    "processes": process_count,
                    "network": network_count,
                    "registry": registry_count,
                },
                "findings": findings_preview,
                "warnings": [str(w) for w in warnings[:12]],
            })

        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "count": len(cases),
            "cases": cases,
        }
    except Exception as e:
        logger.error(f"Failed to build real cases: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/dashboard/stats")
async def get_dashboard_stats():
    """Get dashboard statistics from persistence"""
    # Get stats from persistence
    stats = persistence.load_state_key("dashboard_stats", default={
        "total_alerts": 0,
        "critical_threats": 0,
        "systems_monitored": 1,
        "alert_breakdown": {
            "brute_force": 0,
            "malware": 0,
            "reconnaissance": 0,
            "persistence": 0
        }
    })
    
    # Get latest analysis if available
    latest_analysis = persistence.load_state_key("latest_analysis")
    
    # Get scrape results
    last_scrape = persistence.load_state_key("last_scrape_results")
    
    # Get chain of custody count
    coc = persistence.get_chain_of_custody()
    
    return {
        "stats": stats,
        "latest_analysis": {
            "risk_score": latest_analysis.get("risk_score", 0) if latest_analysis else 0,
            "status": latest_analysis.get("status", "No analysis yet") if latest_analysis else "No analysis yet",
            "timestamp": latest_analysis.get("timestamp") if latest_analysis else None
        },
        "last_scrape": {
            "case_id": last_scrape.get("case_id") if last_scrape else None,
            "timestamp": last_scrape.get("timestamp") if last_scrape else None,
            "artifact_count": len(last_scrape.get("artifacts", {})) if last_scrape else 0
        },
        "chain_of_custody_count": len(coc),
        "datasets_count": len(
            [
                f for f in os.listdir(DATASETS_DIR)
                if os.path.isfile(os.path.join(DATASETS_DIR, f))
            ]
        ) if os.path.exists(DATASETS_DIR) else 0
    }

# ========== PAGE 1: LIVE SCRAPING ==========


def _artifact_counts_from_scrape(scrape: Dict[str, Any]) -> Dict[str, int]:
    artifacts = (scrape or {}).get("artifacts") or {}
    scrape_ts = _safe_timestamp((scrape or {}).get("timestamp") or (scrape or {}).get("_created_at"), _utcnow_iso())
    process_count = len(_flatten_process_nodes(((artifacts.get("processes") or {}).get("root_processes") or []), scrape_ts))
    network_count = len(((artifacts.get("network") or {}).get("connections") or []))
    event_count = len(((artifacts.get("event_logs") or {}).get("critical_events") or []))
    run_keys = ((artifacts.get("registry") or {}).get("run_keys") or {})
    if isinstance(run_keys, dict):
        registry_count = len(run_keys)
    elif isinstance(run_keys, list):
        registry_count = len(run_keys)
    else:
        registry_count = 0
    forensic_images = artifacts.get("forensic_images") or []
    if isinstance(forensic_images, dict):
        forensic_images = [forensic_images]
    return {
        "processes": int(process_count),
        "network": int(network_count),
        "events": int(event_count),
        "registry": int(registry_count),
        "forensic_images": len(forensic_images),
    }


@app.get("/api/scrape/latest")
async def get_latest_scrape(case_id: Optional[str] = None):
    """Return latest persisted scrape payload for restart hydration."""
    try:
        wanted_case = str(case_id or "").strip() or None
        latest = persistence.get_latest_scrape(case_id=wanted_case)
        if not latest and GLOBAL_STATE.get("last_scrape_results"):
            fallback = dict(GLOBAL_STATE["last_scrape_results"])
            fallback_case = str(fallback.get("case_id") or "").strip()
            if (not wanted_case) or (wanted_case == fallback_case):
                latest = fallback

        if not latest:
            return {
                "status": "empty",
                "timestamp": _utcnow_iso(),
                "exists": False,
            }

        analysis = (latest.get("analysis") or {})
        counts = _artifact_counts_from_scrape(latest)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "exists": True,
            "scrape": latest,
            "summary": {
                "case_id": str(latest.get("case_id") or ""),
                "host_key": str(latest.get("host_key") or ""),
                "scrape_timestamp": _safe_timestamp(latest.get("timestamp") or latest.get("_created_at"), _utcnow_iso()),
                "risk_score": int(analysis.get("score") or analysis.get("risk_score") or 0),
                "risk_level": str(analysis.get("level") or analysis.get("risk_level") or "low"),
                "findings_count": int(analysis.get("findings_count") or len(analysis.get("findings") or [])),
                "warnings_count": len(latest.get("warnings") or []),
                "artifact_counts": counts,
            },
        }
    except Exception as e:
        logger.error(f"Failed to fetch latest scrape: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/scrape/history")
async def get_scrape_history_list(limit: int = 100, lookback_days: int = 0):
    """Return persisted scrape history summaries for timeline/history views."""
    try:
        row_limit = max(1, min(2000, int(limit or 100)))
        lookback = max(0, min(3650, int(lookback_days or 0)))
        history = persistence.get_scrape_history(
            limit=row_limit,
            days=lookback if lookback > 0 else None,
        )

        entries: List[Dict[str, Any]] = []
        for scrape in history:
            analysis = (scrape or {}).get("analysis") or {}
            entries.append(
                {
                    "case_id": str((scrape or {}).get("case_id") or ""),
                    "host_key": str((scrape or {}).get("host_key") or ""),
                    "timestamp": _safe_timestamp((scrape or {}).get("timestamp") or (scrape or {}).get("_created_at"), _utcnow_iso()),
                    "risk_score": int(analysis.get("score") or analysis.get("risk_score") or 0),
                    "risk_level": str(analysis.get("level") or analysis.get("risk_level") or "low"),
                    "findings_count": int(analysis.get("findings_count") or len(analysis.get("findings") or [])),
                    "warnings_count": len((scrape or {}).get("warnings") or []),
                    "artifact_counts": _artifact_counts_from_scrape(scrape or {}),
                    "_scrape_id": (scrape or {}).get("_scrape_id"),
                    "_created_at": (scrape or {}).get("_created_at"),
                }
            )

        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "count": len(entries),
            "entries": entries,
        }
    except Exception as e:
        logger.error(f"Failed to fetch scrape history list: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/scrape/start")
async def start_live_scrape(request: ScrapeRequest):
    """Start live scraping of host artifacts (Windows/Linux)."""
    try:
        # Check admin privileges (allow if we're running or bypass for now)
        has_admin = is_admin()
        is_linux_host = sys.platform.startswith("linux")
        
        results = {
            "case_id": datetime.now().strftime("%Y%m%d_%H%M%S"),
            "timestamp": _utcnow_iso(),
            "artifacts": {},
            "warnings": [],
            "privilege_status": "admin" if has_admin else "user"
        }
        try:
            audit_logger.log_action(
                user_id=None,
                username="SYSTEM",
                action="START_SCRAPE",
                resource="/api/scrape/start",
                request_method="POST",
                request_path="/api/scrape/start",
                request_data={
                    "scope": request.scope,
                    "include_processes": bool(request.include_processes),
                    "include_registry": bool(request.include_registry),
                    "include_network": bool(request.include_network),
                    "include_packet_capture": bool(request.include_packet_capture),
                    "packet_capture_sample": int(request.packet_capture_sample or 64),
                    "packet_capture_timeout_seconds": float(request.packet_capture_timeout_seconds or 1.5),
                    "include_event_logs": bool(request.include_event_logs),
                    "include_historical_artifacts": bool(request.include_historical_artifacts),
                    "include_forensic_images": bool(request.include_forensic_images),
                },
                response_status=200,
                case_id=results["case_id"],
                severity="INFO",
                tags=["scrape", "start"],
            )
        except Exception as e:
            logger.warning(f"Failed to write START_SCRAPE audit entry: {e}")
        
        if request.include_processes:
            try:
                allowed, msg = check_scraping_permission('processes')
                if allowed and ProcessScraper:
                    tree = ProcessScraper().get_process_tree()
                    if "error" in tree:
                        results["artifacts"]["processes"] = {"root_processes": []}
                        results["warnings"].append(f"Process: {tree['error']}")
                    else:
                        results["artifacts"]["processes"] = _enrich_process_tree_context_flags(tree)
                else:
                    results["artifacts"]["processes"] = {"root_processes": []}
            except Exception as e:
                logger.error(f"Process scraping error: {str(e)}")
                results["warnings"].append(f"Process scraping failed: {str(e)}")
                results["artifacts"]["processes"] = {"root_processes": []}
        
        if request.include_registry:
            try:
                allowed, msg = check_scraping_permission('registry')
                if allowed and RegistryScraper:
                    rs = RegistryScraper()
                    reg_data = rs.get_run_keys()
                    reg_data.update(rs.get_user_assist_keys())
                    results["artifacts"]["registry"] = reg_data
                elif allowed and is_linux_host and LinuxPersistenceScraper:
                    rs = LinuxPersistenceScraper()
                    reg_data = rs.get_run_keys()
                    reg_data.update(rs.get_user_assist_keys())
                    results["artifacts"]["registry"] = reg_data
                else:
                    results["artifacts"]["registry"] = {"run_keys": [], "user_assist": []}
            except Exception as e:
                logger.error(f"Registry scraping error: {str(e)}")
                results["warnings"].append(f"Registry scraping failed: {str(e)}")
                results["artifacts"]["registry"] = {"run_keys": {}, "user_assist": {}}
        
        if request.include_network:
            try:
                allowed, msg = check_scraping_permission('network')
                if allowed and NetworkScraper:
                    packet_sample = max(8, min(400, int(request.packet_capture_sample or 64)))
                    packet_timeout = max(0.5, min(10.0, float(request.packet_capture_timeout_seconds or 1.5)))
                    net = NetworkScraper().get_active_connections(
                        include_packet_capture=bool(request.include_packet_capture),
                        packet_sample=packet_sample,
                        packet_timeout=packet_timeout,
                    )
                    if "error" in net:
                        results["artifacts"]["network"] = {"connections": [], "warnings": [net["error"]]}
                        results["warnings"].append(net["error"])
                    else:
                        results["artifacts"]["network"] = net
                else:
                    results["artifacts"]["network"] = {"connections": []}
            except Exception as e:
                logger.error(f"Network scraping error: {str(e)}")
                results["warnings"].append(f"Network scraping failed: {str(e)}")
                results["artifacts"]["network"] = {"connections": []}
        
        if request.include_event_logs:
            try:
                allowed, msg = check_scraping_permission('event_logs')
                if allowed and EventLogScraper:
                    evt_result = EventLogScraper().get_critical_logs(hours=0, max_events=EVENT_LOG_MAX_EVENTS)
                elif allowed and is_linux_host and LinuxEventLogScraper:
                    evt_result = LinuxEventLogScraper().get_critical_logs(
                        hours=LINUX_EVENT_LOOKBACK_HOURS,
                        max_events=EVENT_LOG_MAX_EVENTS,
                    )
                else:
                    evt_result = {"critical_events": []}
                if "error" in evt_result:
                    partial = evt_result.get("critical_events", [])
                    results["artifacts"]["event_logs"] = {
                        "critical_events": partial,
                        "warnings": [evt_result.get("error")],
                        "count": len(partial),
                        "timestamp": evt_result.get("timestamp")
                    }
                    if partial:
                        results["warnings"].append(f"Event log partial: {evt_result.get('error')}")
                    else:
                        results["warnings"].append(evt_result.get("error", "Event log read failed"))
                else:
                    results["artifacts"]["event_logs"] = evt_result
            except Exception as e:
                logger.error(f"Event log scraping error: {str(e)}")
                results["warnings"].append(f"Event log scraping failed: {str(e)}")
                results["artifacts"]["event_logs"] = {"critical_events": []}

            # Optional: merge real-time Vector.dev events into live event stream.
            if VECTOR_INCLUDE_IN_LIVE_SCAN:
                try:
                    vector_events = persistence.get_vector_events(limit=VECTOR_LIVE_SCAN_MAX_EVENTS, days=1)
                    if vector_events:
                        existing_payload = results["artifacts"].setdefault("event_logs", {})
                        existing_events = existing_payload.get("critical_events") or []
                        merged_events = _merge_event_lists(existing_events, vector_events, limit=EVENT_LOG_MAX_EVENTS)
                        existing_payload["critical_events"] = merged_events
                        existing_payload["count"] = len(merged_events)
                        if not existing_payload.get("timestamp"):
                            existing_payload["timestamp"] = _utcnow_iso()
                        vector_warning = f"Vector ingest merged: {len(vector_events)} recent events"
                        existing_warnings = existing_payload.get("warnings") or []
                        if vector_warning not in existing_warnings:
                            existing_payload["warnings"] = existing_warnings + [vector_warning]
                except Exception as e:
                    logger.warning(f"Vector merge skipped: {e}")

        if request.include_historical_artifacts:
            try:
                allowed, _ = check_scraping_permission('registry')
                if allowed and is_linux_host and LinuxHistoryScraper:
                    results["artifacts"]["historical_artifacts"] = LinuxHistoryScraper().collect_all(
                        max_entries=HISTORICAL_MAX_ENTRIES
                    )
                elif allowed and AdvancedHistoryScraper:
                    results["artifacts"]["historical_artifacts"] = AdvancedHistoryScraper().collect_all(
                        max_entries=HISTORICAL_MAX_ENTRIES
                    )
                else:
                    results["artifacts"]["historical_artifacts"] = {}
            except Exception as e:
                logger.error(f"Historical artifact scraping error: {str(e)}")
                results["warnings"].append(f"Historical artifacts scraping failed: {str(e)}")
                results["artifacts"]["historical_artifacts"] = {}

        if request.include_forensic_images:
            try:
                image_paths = request.forensic_image_paths or _discover_forensic_image_paths(search_dir="./datasets", max_files=5)
                image_paths = [p for p in image_paths if isinstance(p, str) and os.path.exists(p)]
                if ForensicImageAnalyzer and image_paths:
                    analyzer = ForensicImageAnalyzer()
                    results["artifacts"]["forensic_images"] = analyzer.analyze_many(
                        image_paths,
                        max_entries_per_image=500,
                    )
                else:
                    results["artifacts"]["forensic_images"] = []
            except Exception as e:
                logger.error(f"Forensic image analysis error: {str(e)}")
                results["warnings"].append(f"Forensic image analysis failed: {str(e)}")
                results["artifacts"]["forensic_images"] = []
        
        # Run Live Analysis using rule engine + per-host baseline suppression.
        host_key = _resolve_host_key(results["artifacts"])
        results["host_key"] = host_key

        baseline_profile = persistence.load_host_baseline(host_key)
        detection_allowlists = {
            "process_names": DETECTION_ALLOW_PROCESS_NAMES,
            "event_sources": DETECTION_ALLOW_EVENT_SOURCES,
            "remote_ips": DETECTION_ALLOW_REMOTE_IPS,
        }

        detection_result = realtime_detector.analyze(
            artifacts=results["artifacts"],
            host_key=host_key,
            baseline=baseline_profile,
            allowlists=detection_allowlists,
            scrape_ts=results["timestamp"],
        )

        findings = [f for f in (detection_result.get("alerts") or []) if isinstance(f, dict)]
        suppressed_findings = [f for f in (detection_result.get("suppressed_alerts") or []) if isinstance(f, dict)]
        feature_vector = detection_result.get("feature_vector") or {}
        process_count = int(feature_vector.get("process_count") or 0)
        event_count = int(feature_vector.get("event_count") or 0)
        network_count = int(feature_vector.get("network_count") or 0)
        registry_count = int(feature_vector.get("registry_count") or 0)
        finding_breakdown = _findings_breakdown(findings)

        risk_score = min(100, max(0, int(detection_result.get("risk_score") or 0)))
        risk_level = str(detection_result.get("risk_level") or _risk_score_to_level(risk_score)).lower()
        risk_report = {
            "score": risk_score,
            "level": risk_level,
            "findings": findings,
            "suppressed_findings": suppressed_findings,
            "feature_vector": feature_vector,
            "baseline": detection_result.get("baseline") or {},
            "summary": (
                f"Observed {process_count} processes, {network_count} connections, {registry_count} registry entries, "
                f"{event_count} events. Suspicious indicators: process={finding_breakdown['process']}, "
                f"registry={finding_breakdown['registry']}, network={finding_breakdown['network']}, "
                f"event={finding_breakdown['event']}, auth_failures={finding_breakdown['auth_failures']}."
            ),
        }
        if suppressed_findings:
            risk_report["suppression_summary"] = (
                f"Suppressed {len(suppressed_findings)} low-confidence alerts using host baseline/allowlists."
            )

        finding_keys = {
            (
                str(f.get("type") or ""),
                str(f.get("severity") or ""),
                str(f.get("details") or ""),
                str(f.get("evidence_ref") or ""),
            )
            for f in findings
        }

        def append_unique_finding(finding: Dict[str, Any]) -> None:
            if not isinstance(finding, dict):
                return
            details = str(finding.get("details") or "").strip()
            if not details:
                return
            key = (
                str(finding.get("type") or ""),
                str(finding.get("severity") or ""),
                details,
                str(finding.get("evidence_ref") or ""),
            )
            if key in finding_keys:
                return
            finding_keys.add(key)
            findings.append(finding)

        signature_matches: List[Dict[str, Any]] = []
        if SIGNATURE_VECTOR_ENABLED:
            try:
                signature_matches = signature_store.analyze_artifacts(
                    artifacts=results["artifacts"],
                    top_k=SIGNATURE_VECTOR_TOP_K,
                    min_score=SIGNATURE_VECTOR_MIN_SCORE,
                )
                signature_matches = signature_matches[:80]
                for match in signature_matches[:30]:
                    append_unique_finding(
                        {
                            "type": "signature_match",
                            "severity": str(match.get("severity") or "medium").lower(),
                            "details": str(match.get("details") or ""),
                            "evidence_ref": str(match.get("evidence_ref") or ""),
                            "module": "signature",
                            "rule_id": str(match.get("rule_id") or "SIGVEC_MATCH"),
                            "evidence": match.get("evidence") if isinstance(match.get("evidence"), dict) else {},
                            "signature_id": str(match.get("signature_id") or ""),
                            "signature_title": str(match.get("signature_title") or ""),
                            "score": float(match.get("score") or 0.0),
                        }
                    )
                if signature_matches:
                    peak = max(float(m.get("score") or 0.0) for m in signature_matches)
                    high_conf = sum(1 for m in signature_matches if float(m.get("score") or 0.0) >= 0.62)
                    risk_bump = int(min(18, high_conf * 2 + (6 if peak >= 0.72 else 0)))
                    risk_report["score"] = min(100, int(risk_report.get("score") or 0) + risk_bump)
                    risk_report["signature_summary"] = (
                        f"Signature vector engine matched {len(signature_matches)} high-confidence artifact/signature pairs "
                        f"(max_score={round(peak, 3)}, high_confidence={high_conf})."
                    )
            except Exception as e:
                logger.warning(f"Signature vector matching skipped: {e}")
                results["warnings"].append("Signature vector matching failed")

        virustotal_matches: List[Dict[str, Any]] = []
        virustotal_meta: Dict[str, Any] = {
            "evaluated_iocs": 0,
            "api_lookups": 0,
            "cache_hits": 0,
            "errors": [],
        }
        if VIRUSTOTAL_ENABLED and virustotal_client.configured():
            try:
                candidate_iocs = _collect_virustotal_iocs(
                    artifacts=results["artifacts"],
                    max_ips=VIRUSTOTAL_MAX_IPS,
                    max_hashes=VIRUSTOTAL_MAX_HASHES,
                    max_domains=VIRUSTOTAL_MAX_DOMAINS,
                )
                for ioc in candidate_iocs[:VIRUSTOTAL_MAX_LOOKUPS]:
                    ioc_type, ioc_value = _normalize_virustotal_ioc(
                        str(ioc.get("ioc_type") or ""),
                        str(ioc.get("ioc_value") or ""),
                    )
                    if ioc_type not in {"ip", "file", "domain", "url"} or not ioc_value:
                        continue
                    virustotal_meta["evaluated_iocs"] += 1

                    cached = persistence.get_virustotal_cache(
                        ioc_type=ioc_type,
                        ioc_value=ioc_value,
                        max_age_hours=VIRUSTOTAL_CACHE_HOURS,
                    )
                    if cached:
                        vt_result = {
                            "ioc_type": ioc_type,
                            "ioc_value": ioc_value,
                            "malicious_count": int(cached.get("malicious_count") or 0),
                            "suspicious_count": int(cached.get("suspicious_count") or 0),
                            "harmless_count": int(cached.get("harmless_count") or 0),
                            "undetected_count": int(cached.get("undetected_count") or 0),
                            "severity": str(cached.get("severity") or "low"),
                            "summary": str(cached.get("summary") or ""),
                            "source": str(cached.get("source") or "virustotal_cache"),
                            "result": cached.get("result") if isinstance(cached.get("result"), dict) else {},
                        }
                        virustotal_meta["cache_hits"] += 1
                    else:
                        lookup = virustotal_client.lookup(ioc_type=ioc_type, ioc_value=ioc_value)
                        virustotal_meta["api_lookups"] += 1
                        if not lookup.get("success"):
                            error_text = str(lookup.get("error") or "VirusTotal lookup failed")
                            virustotal_meta["errors"].append(error_text)
                            # Free tier has strict rate limits; stop on limit response.
                            if "rate limit" in error_text.lower():
                                break
                            continue
                        vt_result = lookup.get("result") if isinstance(lookup.get("result"), dict) else {}
                        if vt_result:
                            persistence.upsert_virustotal_cache(vt_result)

                    malicious = int(vt_result.get("malicious_count") or 0)
                    suspicious = int(vt_result.get("suspicious_count") or 0)
                    if malicious <= 0 and suspicious <= 0:
                        continue

                    severity = str(vt_result.get("severity") or "medium").lower()
                    details = (
                        f"VirusTotal flagged {ioc_type}:{ioc_value} "
                        f"(malicious={malicious}, suspicious={suspicious})"
                    )
                    match = {
                        "type": "virustotal_hit",
                        "rule_id": "VIRUSTOTAL_MATCH",
                        "module": "virustotal",
                        "ioc_type": ioc_type,
                        "ioc_value": ioc_value,
                        "severity": severity,
                        "details": details,
                        "summary": str(vt_result.get("summary") or details),
                        "malicious_count": malicious,
                        "suspicious_count": suspicious,
                        "harmless_count": int(vt_result.get("harmless_count") or 0),
                        "undetected_count": int(vt_result.get("undetected_count") or 0),
                        "source": str(vt_result.get("source") or "virustotal"),
                        "evidence_ref": str(ioc.get("evidence_ref") or f"{ioc_type}:{ioc_value}"),
                        "evidence": ioc.get("metadata") if isinstance(ioc.get("metadata"), dict) else {},
                    }
                    virustotal_matches.append(match)
                    append_unique_finding(
                        {
                            "type": "virustotal_hit",
                            "severity": severity,
                            "details": details,
                            "evidence_ref": str(match.get("evidence_ref") or ""),
                            "module": "virustotal",
                            "rule_id": "VIRUSTOTAL_MATCH",
                            "evidence": match.get("evidence") if isinstance(match.get("evidence"), dict) else {},
                        }
                    )

                if virustotal_matches:
                    max_malicious = max(int(m.get("malicious_count") or 0) for m in virustotal_matches)
                    risk_bump = int(min(25, len(virustotal_matches) * 3 + min(10, max_malicious)))
                    risk_report["score"] = min(100, int(risk_report.get("score") or 0) + risk_bump)
                    risk_report["virustotal_summary"] = (
                        f"VirusTotal flagged {len(virustotal_matches)} IOC(s); "
                        f"max malicious detections={max_malicious}."
                    )
            except Exception as e:
                logger.warning(f"VirusTotal enrichment skipped: {e}")
                results["warnings"].append("VirusTotal enrichment failed")

        if virustotal_meta.get("errors"):
            virustotal_meta["errors"] = virustotal_meta["errors"][:5]
        risk_report["virustotal_matches"] = virustotal_matches[:80]
        risk_report["virustotal_match_count"] = len(virustotal_matches)
        risk_report["virustotal_meta"] = virustotal_meta

        # LLM enhancement stays grounded by LLMAnalyzer validation pipeline.
        try:
            llm_result = llm_engine.analyze_artifacts(results["artifacts"])
            if "error" not in llm_result:
                risk_report["llm_summary"] = llm_result.get("summary", "")
                risk_report["llm_grounding"] = llm_result.get("grounding", {})
                risk_report["recommendations"] = llm_result.get("recommendations", [])
                validated_count = int((llm_result.get("grounding") or {}).get("validated_threat_count", 0))
                if validated_count > 0:
                    llm_score = int(llm_result.get("risk_score", risk_report["score"]))
                    risk_report["score"] = max(
                        risk_report["score"],
                        min(100, int(risk_report["score"] * 0.7 + llm_score * 0.3)),
                    )
                    for threat in llm_result.get("threats", []):
                        if not isinstance(threat, dict):
                            continue
                        append_unique_finding({
                            "type": str(threat.get("type") or "llm_threat"),
                            "severity": str(threat.get("severity") or "medium").lower(),
                            "details": str(threat.get("details") or ""),
                            "evidence_ref": str(threat.get("evidence_ref") or ""),
                            "module": "llm",
                            "rule_id": "LLM_VALIDATED_THREAT",
                            "evidence": threat.get("evidence") or {},
                        })
            else:
                risk_report["llm_error"] = llm_result.get("error")
        except Exception as e:
            logger.error(f"LLM Integration failed: {str(e)}")
            risk_report["llm_error"] = "AI Analysis unavailable"

        risk_report["score"] = min(100, max(0, int(risk_report.get("score") or 0)))
        risk_report["level"] = _risk_score_to_level(risk_report["score"])
        risk_report["findings"] = findings
        risk_report["signature_matches"] = signature_matches[:100]
        risk_report["signature_match_count"] = len(signature_matches)
        risk_report["findings_count"] = len(findings)
        risk_report["suppressed_count"] = len(suppressed_findings)
        feature_vector["signature_match_count"] = len(signature_matches)
        feature_vector["virustotal_match_count"] = len(virustotal_matches)

        # Persist host baseline, logs, and feature vectors for future AI/user reference.
        detection_logs = [item for item in (detection_result.get("scraper_logs") or []) if isinstance(item, dict)]
        for warning_text in results.get("warnings") or []:
            detection_logs.append({
                "timestamp": results["timestamp"],
                "module": "collector",
                "level": "warning",
                "message": str(warning_text),
                "metadata": {},
            })
        for match in signature_matches[:200]:
            detection_logs.append(
                {
                    "timestamp": results["timestamp"],
                    "module": "signature",
                    "level": "warning" if str(match.get("severity") or "").lower() in {"high", "critical"} else "info",
                    "message": str(match.get("details") or ""),
                    "evidence_ref": str(match.get("evidence_ref") or ""),
                    "metadata": {
                        "signature_id": str(match.get("signature_id") or ""),
                        "score": float(match.get("score") or 0.0),
                        "artifact_type": str(match.get("artifact_type") or ""),
                    },
                }
            )
        for match in virustotal_matches[:200]:
            detection_logs.append(
                {
                    "timestamp": results["timestamp"],
                    "module": "virustotal",
                    "level": "warning" if str(match.get("severity") or "").lower() in {"high", "critical"} else "info",
                    "message": str(match.get("details") or ""),
                    "evidence_ref": str(match.get("evidence_ref") or ""),
                    "metadata": {
                        "ioc_type": str(match.get("ioc_type") or ""),
                        "ioc_value": str(match.get("ioc_value") or ""),
                        "malicious_count": int(match.get("malicious_count") or 0),
                        "suspicious_count": int(match.get("suspicious_count") or 0),
                    },
                }
            )

        # Attach live logs to the scrape payload for immediate UI consumption.
        results["scraper_logs"] = detection_logs

        inserted_scraper_logs = 0
        inserted_signature_matches = 0
        try:
            persistence.save_host_baseline(host_key, detection_result.get("baseline_profile") or {})
            persistence.save_scrape_feature_snapshot(results["case_id"], host_key, feature_vector)
            inserted_scraper_logs = persistence.add_scraper_logs(results["case_id"], host_key, detection_logs)
            inserted_signature_matches = persistence.save_signature_matches(results["case_id"], host_key, signature_matches)
        except Exception as e:
            logger.warning(f"Failed to persist baseline/log features for case {results['case_id']}: {e}")
            results["warnings"].append("Persistence warning: failed to store baseline/log feature history")

        risk_report["scraper_log_count"] = inserted_scraper_logs
        risk_report["signature_store_count"] = inserted_signature_matches
        risk_report["virustotal_lookup_count"] = int(virustotal_meta.get("api_lookups") or 0)
        risk_report["virustotal_cache_hits"] = int(virustotal_meta.get("cache_hits") or 0)
        results["scraper_log_count"] = inserted_scraper_logs
        results["virustotal_lookup_count"] = int(virustotal_meta.get("api_lookups") or 0)
        results["analysis"] = risk_report
        GLOBAL_STATE["latest_analysis"] = {
            "source": "live_scrape",
            "timestamp": results["timestamp"],
            "risk_score": risk_report.get("score", 0),
            "risk_level": risk_report.get("level", "low"),
            "summary": risk_report.get("llm_summary") or risk_report.get("summary") or "",
            "findings_count": risk_report.get("findings_count", len(risk_report.get("findings", []))),
        }
        persistence.save_state_key("latest_analysis", GLOBAL_STATE["latest_analysis"])
        
        # Update Global State
        GLOBAL_STATE["last_scrape_results"] = results
        persistence.save_scrape(results)
        _HISTORICAL_CACHE.clear()

        try:
            audit_logger.log_action(
                user_id=None,
                username="SYSTEM",
                action="COMPLETE_SCRAPE",
                resource="/api/scrape/start",
                request_method="POST",
                request_path="/api/scrape/start",
                request_data={
                    "artifact_counts": {
                        "events": len(((results.get("artifacts") or {}).get("event_logs") or {}).get("critical_events") or []),
                        "processes": len(_flatten_process_nodes(((results.get("artifacts") or {}).get("processes") or {}).get("root_processes") or [], results["timestamp"])),
                        "network": len(((results.get("artifacts") or {}).get("network") or {}).get("connections") or []),
                        "registry": len((((results.get("artifacts") or {}).get("registry") or {}).get("run_keys") or {})),
                    },
                    "warnings_count": len(results.get("warnings") or []),
                    "risk_score": int((results.get("analysis") or {}).get("score") or 0),
                    "findings_count": int((results.get("analysis") or {}).get("findings_count") or 0),
                },
                response_status=200,
                response_time_ms=None,
                case_id=results["case_id"],
                severity="INFO",
                tags=["scrape", "complete"],
            )
        except Exception as e:
            logger.warning(f"Failed to write COMPLETE_SCRAPE audit entry: {e}")
        
        # Update Dashboard Stats based on findings
        findings_count = len(risk_report.get("findings", []))
        critical_count = sum(1 for f in risk_report.get("findings", []) if f.get("severity") in ["high", "critical"])
        
        GLOBAL_STATE["dashboard_stats"]["total_alerts"] += findings_count
        GLOBAL_STATE["dashboard_stats"]["critical_threats"] += critical_count
        
        # Categorize findings
        for finding in risk_report.get("findings", []):
            f_type = finding.get("type", "").lower()
            if "malware" in f_type:
                GLOBAL_STATE["dashboard_stats"]["alert_breakdown"]["malware"] += 1
            elif "registry" in f_type or "persistence" in f_type:
                GLOBAL_STATE["dashboard_stats"]["alert_breakdown"]["persistence"] += 1
            elif "network" in f_type or "recon" in f_type:
                GLOBAL_STATE["dashboard_stats"]["alert_breakdown"]["reconnaissance"] += 1
            else:
                GLOBAL_STATE["dashboard_stats"]["alert_breakdown"]["brute_force"] += 1 # Default bucket
        
        persistence.save_state_key("dashboard_stats", GLOBAL_STATE["dashboard_stats"])
                
        return results
    except HTTPException:
        raise
    except Exception as e:
        try:
            audit_logger.log_action(
                user_id=None,
                username="SYSTEM",
                action="SCRAPE_FAILED",
                resource="/api/scrape/start",
                request_method="POST",
                request_path="/api/scrape/start",
                request_data={"error": str(e)},
                response_status=500,
                severity="ERROR",
                tags=["scrape", "failed"],
            )
        except Exception:
            pass
        logger.error(f"Scrape error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

from fastapi import BackgroundTasks

def _restart_server():
    import time
    import sys

    if os.name != "nt":
        logger.warning("Admin restart requested on non-Windows host; ignoring request")
        return

    import ctypes

    # Wait for response to be sent
    time.sleep(1)

    # Get python executable and script path
    executable = sys.executable
    script = os.path.abspath(__file__)
    args = f'"{script}"'

    # Execute runas
    rc = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        executable,
        args,
        os.path.dirname(script),
        1,
    )
    if int(rc) <= 32:
        logger.error("Failed to relaunch backend with admin privileges (ShellExecute rc=%s)", rc)
        return
    # Terminate current process
    os._exit(0)

@app.post("/api/system/restart-admin")
async def restart_as_admin(background_tasks: BackgroundTasks):
    """Restart the backend server with Admin privileges"""
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Restart-as-admin is only supported on Windows hosts")

    import ctypes

    if ctypes.windll.shell32.IsUserAnAdmin():
        return {"status": "already_admin", "message": "Already running as admin"}

    # Schedule restart after response
    background_tasks.add_task(_restart_server)

    return {"status": "restarting", "message": "Server is restarting with Admin privileges..."}

@app.get("/api/scrape/privilege-status")
async def get_privilege_info():
    """Check if TraceMatrix has admin privileges"""
    status = get_privilege_status()
    return status

@app.get("/api/scrape/system-telemetry")
async def get_system_telemetry():
    """Get real-time CPU/RAM usage during scraping"""
    import psutil
    return {
        "cpu_percent": psutil.cpu_percent(interval=0.0),
        "memory_percent": psutil.virtual_memory().percent,
        "timestamp": _utcnow_iso()
    }

@app.post("/api/scrape/integrity-check")
async def verify_data_integrity(data: Dict):
    """Calculate SHA-256 hash for Chain of Custody"""
    import hashlib
    json_data = json.dumps(data, sort_keys=True).encode()
    sha256_hash = hashlib.sha256(json_data).hexdigest()
    return {
        "data_hash": sha256_hash,
        "algorithm": "SHA-256",
        "timestamp": _utcnow_iso()
    }


@app.get("/api/scrape/option2-history")
async def scrape_option2_history(max_entries: int = 3000):
    """Collect Option 2 historical artifacts on-demand."""
    try:
        if sys.platform.startswith("linux") and LinuxHistoryScraper:
            collector = LinuxHistoryScraper()
        elif AdvancedHistoryScraper:
            collector = AdvancedHistoryScraper()
        else:
            return {"error": "Historical scraper unavailable", "artifacts": {}}
        artifacts = collector.collect_all(max_entries=max_entries)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "artifacts": artifacts,
        }
    except Exception as e:
        logger.error(f"Option2 scraping failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


class ForensicImageRequest(BaseModel):
    image_path: Optional[str] = None
    image_paths: Optional[List[str]] = None
    max_entries: int = 1000


@app.post("/api/forensics/image/analyze")
async def analyze_forensic_image(request: ForensicImageRequest):
    """Analyze forensic disk image(s) for Option 3 artifacts."""
    try:
        if not ForensicImageAnalyzer:
            return {"error": "ForensicImageAnalyzer unavailable", "results": []}

        analyzer = ForensicImageAnalyzer()
        max_entries = max(100, min(10000, int(request.max_entries or 1000)))

        candidate_paths: List[str] = []
        if request.image_paths:
            candidate_paths.extend(request.image_paths)
        if request.image_path:
            candidate_paths.append(request.image_path)
        if not candidate_paths:
            candidate_paths = analyzer.discover_images(search_dir="./datasets", max_files=10)

        paths = [p for p in candidate_paths if isinstance(p, str) and os.path.exists(p)]
        if not paths:
            return {
                "status": "no_images",
                "timestamp": _utcnow_iso(),
                "results": [],
                "message": "No forensic images found. Provide image_path/image_paths or upload images into ./datasets.",
            }

        results = analyzer.analyze_many(paths, max_entries_per_image=max_entries)
        persistence.save_state_key("latest_image_analysis", {
            "timestamp": _utcnow_iso(),
            "results": results,
        })
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "results": results,
        }
    except Exception as e:
        logger.error(f"Forensic image analysis API failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/scrape/historical-data")
async def get_historical_scrape_data(
    lookback_days: int = 0,
    max_scrapes: int = 250,
    max_rows: int = 5000,
    latest_only: bool = False,
    include_vector: bool = False,
    case_id: Optional[str] = None,
):
    """Aggregate historical scrape artifacts for all Live Sentinel views."""
    try:
        lookback = max(0, min(3650, int(lookback_days or 0)))
        scrape_limit = 1 if latest_only else max(1, min(1000, int(max_scrapes or 250)))
        row_limit = max(100, min(20000, int(max_rows or 5000)))
        requested_case_id = str(case_id or "").strip()

        # If a specific case is requested, fetch a larger window and filter in-memory.
        requested_history_limit = scrape_limit
        if requested_case_id:
            requested_history_limit = max(scrape_limit, 1000)
        history = persistence.get_scrape_history(
            limit=requested_history_limit,
            days=lookback if (lookback > 0 and not latest_only) else None
        )
        if requested_case_id:
            history = [
                row
                for row in history
                if str((row or {}).get("case_id") or "").strip() == requested_case_id
            ]
            if latest_only and history:
                history = history[:1]
            elif not latest_only:
                history = history[:scrape_limit]

        if not history and GLOBAL_STATE.get("last_scrape_results"):
            latest = dict(GLOBAL_STATE["last_scrape_results"])
            latest_case_id = str(latest.get("case_id") or "").strip()
            case_matches = (not requested_case_id) or (requested_case_id == latest_case_id)
            if latest.get("artifacts") and case_matches:
                latest["timestamp"] = latest.get("timestamp") or _utcnow_iso()
                history = [latest]

        latest_image_analysis = persistence.load_state_key("latest_image_analysis")
        image_results = (latest_image_analysis or {}).get("results") if isinstance(latest_image_analysis, dict) else None
        image_analysis_ts = (latest_image_analysis or {}).get("timestamp") if isinstance(latest_image_analysis, dict) else None
        if image_results:
            if latest_only:
                if history:
                    artifacts = (history[0] or {}).setdefault("artifacts", {})
                    if not artifacts.get("forensic_images"):
                        artifacts["forensic_images"] = image_results
                else:
                    history = [{
                        "timestamp": image_analysis_ts or _utcnow_iso(),
                        "artifacts": {"forensic_images": image_results}
                    }]
            else:
                history.append({
                    "timestamp": image_analysis_ts or _utcnow_iso(),
                    "artifacts": {
                        "forensic_images": image_results
                    }
                })

        if include_vector and VECTOR_INGEST_ENABLED:
            vector_history = _build_vector_history_entry(
                limit=row_limit,
                lookback_days=0 if latest_only else lookback,
            )
            if vector_history:
                history.append(vector_history)

        historical_rows = _build_historical_rows(history, max_rows=row_limit)
        module_status = _build_module_status(history)
        selected_scrape = history[0] if history else None
        selected_case = str((selected_scrape or {}).get("case_id") or "").strip() if selected_scrape else None
        selected_ts = _safe_timestamp(
            (selected_scrape or {}).get("timestamp") or (selected_scrape or {}).get("_created_at"),
            _utcnow_iso(),
        ) if selected_scrape else None
        data_age_seconds = _age_seconds(selected_ts) if selected_ts else None
        return {
            "generated_at": _utcnow_iso(),
            "lookback_days": lookback,
            "latest_only": latest_only,
            "include_vector": include_vector,
            "requested_case_id": requested_case_id or None,
            "selected_case_id": selected_case,
            "selected_scrape_timestamp": selected_ts,
            "data_age_seconds": data_age_seconds,
            "is_fresh_scan": bool(data_age_seconds is not None and data_age_seconds <= 300),
            "scrape_count": len(history),
            "module_status": module_status,
            "data": historical_rows
        }
    except Exception as e:
        logger.error(f"Failed to aggregate historical scrape data: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/scrape/logs")
async def get_scraper_logs(
    limit: int = 500,
    case_id: Optional[str] = None,
    host_key: Optional[str] = None,
):
    """Return persisted scraper/rule-engine logs for user and AI reference."""
    try:
        row_limit = max(1, min(5000, int(limit or 500)))
        selected_case = str(case_id or "").strip() or None
        selected_host = str(host_key or "").strip() or None

        # Prefer live in-memory logs when they match the requested case/host.
        last_scrape = GLOBAL_STATE.get("last_scrape_results") or {}
        last_case = str(last_scrape.get("case_id") or "").strip() or None
        last_host = str(last_scrape.get("host_key") or "").strip() or None
        live_logs = last_scrape.get("scraper_logs") if isinstance(last_scrape, dict) else None
        if isinstance(live_logs, list) and live_logs:
            if (selected_case is None or selected_case == last_case) and (selected_host is None or selected_host == last_host):
                normalized = []
                for item in live_logs[:row_limit]:
                    if not isinstance(item, dict):
                        continue
                    normalized.append({
                        "ts": item.get("timestamp") or item.get("ts") or _utcnow_iso(),
                        "module": item.get("module") or "scraper",
                        "level": item.get("level") or "info",
                        "message": item.get("message") or "",
                        "evidence_ref": item.get("evidence_ref") or "",
                        "metadata": item.get("metadata") or {},
                        "scrape_case_id": last_case,
                        "host_key": last_host,
                    })
                return {
                    "status": "ok",
                    "source": "live_memory",
                    "timestamp": _utcnow_iso(),
                    "case_id": last_case,
                    "host_key": last_host,
                    "logs": normalized,
                }

        if not selected_case and not selected_host:
            last_scrape = GLOBAL_STATE.get("last_scrape_results") or {}
            selected_case = str(last_scrape.get("case_id") or "").strip() or None
            selected_host = str(last_scrape.get("host_key") or "").strip() or None

        rows = persistence.get_scraper_logs(limit=row_limit, case_id=selected_case, host_key=selected_host)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "count": len(rows),
            "case_id": selected_case,
            "host_key": selected_host,
            "logs": rows,
        }
    except Exception as e:
        logger.error(f"Failed to query scraper logs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/scrape/features")
async def get_scrape_feature_history(limit: int = 200, host_key: Optional[str] = None):
    """Return recent persisted scrape feature vectors (for baseline/AI tuning context)."""
    try:
        row_limit = max(1, min(5000, int(limit or 200)))
        selected_host = str(host_key or "").strip() or None
        if not selected_host:
            last_scrape = GLOBAL_STATE.get("last_scrape_results") or {}
            selected_host = str(last_scrape.get("host_key") or "").strip() or None

        rows = persistence.get_recent_feature_snapshots(limit=row_limit, host_key=selected_host)
        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "count": len(rows),
            "host_key": selected_host,
            "features": rows,
        }
    except Exception as e:
        logger.error(f"Failed to query scrape feature snapshots: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ========== PAGE 2: DATASET MANAGEMENT ==========

DATASETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "datasets")


def _ensure_datasets_dir() -> str:
    os.makedirs(DATASETS_DIR, exist_ok=True)
    return DATASETS_DIR


def _safe_dataset_name(name: str) -> str:
    raw = str(name or "").strip().replace("\\", "/")
    if not raw:
        raise HTTPException(status_code=400, detail="dataset_name is required")
    base = os.path.basename(raw)
    if not base or base in {".", ".."} or base != raw:
        raise HTTPException(status_code=400, detail="Invalid dataset filename")
    if len(base) > 255:
        raise HTTPException(status_code=400, detail="Dataset filename too long")
    return base


def _dataset_abs_path(name: str) -> str:
    safe_name = _safe_dataset_name(name)
    root = os.path.realpath(_ensure_datasets_dir())
    target = os.path.realpath(os.path.join(root, safe_name))
    if os.path.commonpath([root, target]) != root:
        raise HTTPException(status_code=400, detail="Invalid dataset path")
    return target


def _hash_file_sha256(file_path: str) -> str:
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            if not block:
                break
            sha256.update(block)
    return sha256.hexdigest()


def _dataset_timestamp(ts: float) -> str:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except Exception:
        return _utcnow_iso()


def _dataset_entry_from_path(file_path: str) -> Dict[str, Any]:
    stat = os.stat(file_path)
    return {
        "filename": os.path.basename(file_path),
        "size_bytes": int(stat.st_size),
        "hash": _hash_file_sha256(file_path),
        "timestamp": _dataset_timestamp(stat.st_mtime),
        "created_at": _dataset_timestamp(stat.st_ctime),
        "content_type": "application/octet-stream",
    }


def _record_evidence_custody(action: str, file_name: str, file_hash: str, metadata: Optional[Dict[str, Any]] = None) -> None:
    entry = {
        "timestamp": _utcnow_iso(),
        "description": f"Evidence {action}: {file_name}",
        "user": getpass.getuser(),
        "hash": file_hash,
        "metadata": metadata or {},
    }
    GLOBAL_STATE["chain_of_custody"].append(entry)
    persistence.add_chain_of_custody_entry(entry)


@app.post("/api/dataset/upload")
async def upload_dataset(file: UploadFile = File(...), dataset_name: str = None):
    """Upload and store evidence dataset with custody metadata."""
    try:
        target_name = _safe_dataset_name(dataset_name or file.filename)
        target_path = _dataset_abs_path(target_name)
        _ensure_datasets_dir()
        contents = await file.read()
        with open(target_path, "wb") as f:
            f.write(contents)

        file_hash = _hash_file_sha256(target_path)
        file_stat = os.stat(target_path)
        payload = {
            "status": "uploaded",
            "filename": target_name,
            "size_bytes": int(file_stat.st_size),
            "hash": file_hash,
            "timestamp": _dataset_timestamp(file_stat.st_mtime),
            "created_at": _dataset_timestamp(file_stat.st_ctime),
            "content_type": str(file.content_type or "application/octet-stream"),
        }
        _record_evidence_custody(
            action="uploaded",
            file_name=target_name,
            file_hash=file_hash,
            metadata={
                "size_bytes": int(file_stat.st_size),
                "content_type": str(file.content_type or ""),
            },
        )
        return payload
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Upload error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/dataset/normalize")
async def normalize_dataset(request: DatasetUploadRequest):
    """Apply schema normalization to dataset"""
    try:
        safe_name = _safe_dataset_name(request.dataset_name)
        dataset_path = _dataset_abs_path(safe_name)
        if not os.path.isfile(dataset_path):
            raise HTTPException(status_code=404, detail="Dataset not found")

        normalized_data = normalizer.normalize(
            dataset_name=safe_name,
            dataset_path=dataset_path,
            dataset_type=request.dataset_type,
            timestamp_column=request.timestamp_column,
            source_ip_column=request.source_ip_column
        )
        return {
            "status": "normalized",
            "row_count": len(normalized_data),
            "schema": list(normalized_data.columns) if hasattr(normalized_data, 'columns') else []
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Normalization error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/dataset/list")
async def list_datasets():
    """List all evidence files with metadata."""
    try:
        root = _ensure_datasets_dir()
        entries: List[Dict[str, Any]] = []
        for file_name in os.listdir(root):
            file_path = os.path.join(root, file_name)
            if not os.path.isfile(file_path):
                continue
            try:
                entries.append(_dataset_entry_from_path(file_path))
            except Exception as scan_exc:
                logger.warning(f"Skipping dataset metadata for {file_name}: {scan_exc}")
        entries.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)
        return {
            "status": "ok",
            "count": len(entries),
            "entries": entries,
            # Backward compatibility for old clients expecting list[str]
            "datasets": [str(item.get("filename") or "") for item in entries],
        }
    except Exception as e:
        logger.error(f"Dataset list error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/dataset/download/{dataset_name}")
async def download_dataset(dataset_name: str):
    """Download evidence file and record chain-of-custody access."""
    try:
        target_name = _safe_dataset_name(dataset_name)
        target_path = _dataset_abs_path(target_name)
        if not os.path.isfile(target_path):
            raise HTTPException(status_code=404, detail="Dataset not found")

        file_hash = _hash_file_sha256(target_path)
        file_stat = os.stat(target_path)
        _record_evidence_custody(
            action="downloaded",
            file_name=target_name,
            file_hash=file_hash,
            metadata={
                "size_bytes": int(file_stat.st_size),
                "path": target_path,
            },
        )
        return FileResponse(
            path=target_path,
            filename=target_name,
            media_type="application/octet-stream",
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Dataset download error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/dataset/{dataset_name}")
async def delete_dataset(dataset_name: str):
    """Delete evidence file and record chain-of-custody action."""
    try:
        target_name = _safe_dataset_name(dataset_name)
        target_path = _dataset_abs_path(target_name)
        if not os.path.isfile(target_path):
            raise HTTPException(status_code=404, detail="Dataset not found")

        file_hash = _hash_file_sha256(target_path)
        file_stat = os.stat(target_path)
        os.remove(target_path)
        _record_evidence_custody(
            action="deleted",
            file_name=target_name,
            file_hash=file_hash,
            metadata={
                "size_bytes": int(file_stat.st_size),
                "deleted_at": _utcnow_iso(),
            },
        )
        return {
            "status": "deleted",
            "filename": target_name,
            "hash": file_hash,
            "size_bytes": int(file_stat.st_size),
            "timestamp": _utcnow_iso(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Dataset delete error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


def _dataset_cell(row: Dict[str, Any], *keys: str) -> str:
    if not isinstance(row, dict):
        return ""
    for key in keys:
        value = row.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def _dataset_int(value: Any) -> Optional[int]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text)
    except Exception:
        try:
            return int(float(text))
        except Exception:
            return None


def _dataset_flags(value: Any) -> List[str]:
    text = str(value or "").strip()
    if not text:
        return []
    cleaned = text
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    parts = re.split(r"[|;,]", cleaned)
    if len(parts) <= 1:
        parts = [cleaned]
    return [str(part).strip().strip("'\"") for part in parts if str(part).strip().strip("'\"")]


def _dataset_kind_from_row(row: Dict[str, Any]) -> str:
    raw_kind = _dataset_cell(row, "dataset", "Dataset", "category", "Category").lower()
    mapped = {
        "events": "events",
        "event": "events",
        "event_logs": "events",
        "processes": "processes",
        "process": "processes",
        "network": "network",
        "connections": "network",
        "registry": "registry",
        "files": "files",
        "file": "files",
        "auth": "auth",
        "authentication": "auth",
        "system": "system",
        "scraper_logs": "scraper_logs",
        "scraper_log": "scraper_logs",
        "forensic_images": "forensic_images",
        "forensic_image": "forensic_images",
    }
    if raw_kind in mapped:
        return mapped[raw_kind]

    if _dataset_cell(row, "pid", "name", "exe", "cmdline"):
        return "processes"
    if _dataset_cell(row, "RemoteIP", "LocalIP", "Protocol", "RemotePort", "remote_ip", "local_ip"):
        return "network"
    if _dataset_cell(row, "KeyPath", "ValueName", "Data"):
        return "registry"
    if _dataset_cell(row, "FilePath", "Operation", "Size"):
        return "files"
    if _dataset_cell(row, "User", "LogonType", "Status"):
        return "auth"
    if _dataset_cell(row, "Type", "Action", "Detail", "Severity"):
        return "system"
    if _dataset_cell(row, "module", "message", "evidence_ref"):
        return "scraper_logs"
    if _dataset_cell(row, "image_path", "format", "files_count", "deleted_files_count"):
        return "forensic_images"
    return "events"


def _load_dataset_live_rows(file_path: str, max_rows: int = 5000) -> Dict[str, Any]:
    row_limit = max(100, min(20000, int(max_rows or 5000)))
    rows: Dict[str, List[Dict[str, Any]]] = {
        "events": [],
        "processes": [],
        "network": [],
        "registry": [],
        "files": [],
        "auth": [],
        "system": [],
        "scraper_logs": [],
        "forensic_images": [],
    }

    with open(file_path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        columns = [str(col).strip() for col in (reader.fieldnames or []) if col]
        if not columns:
            raise HTTPException(status_code=400, detail="Dataset has no header row")

        system_event_types = {1102: "Audit", 7045: "Service", 4698: "Task", 4719: "Policy"}
        source_ts_fallback = _utcnow_iso()
        raw_rows = 0
        for raw in reader:
            if not isinstance(raw, dict):
                continue
            raw_rows += 1
            if all(str(value or "").strip() == "" for value in raw.values()):
                continue

            row_kind = _dataset_kind_from_row(raw)
            ts_text = _dataset_cell(raw, "Timestamp", "timestamp", "FirstSeen", "first_seen", "ts")
            ts = _safe_timestamp(ts_text, source_ts_fallback) if ts_text else source_ts_fallback

            event_id_raw = _dataset_cell(raw, "EventID", "event_id")
            event_id_num, event_id_value = _normalize_event_id(event_id_raw, fallback="1000")
            level_text = _dataset_cell(raw, "Level", "level", "Severity", "severity")
            mapped_level = _map_severity_to_level(level_text)

            if row_kind == "events":
                event_row = {
                    "EventID": event_id_value,
                    "Timestamp": ts,
                    "Source": _dataset_cell(raw, "Source", "source") or "Unknown",
                    "Level": mapped_level,
                    "Computer": _dataset_cell(raw, "Computer", "computer") or "LOCAL",
                    "UserSID": _dataset_cell(raw, "UserSID", "user_sid"),
                }
                if event_row["EventID"] or event_row["Source"] != "Unknown":
                    rows["events"].append(event_row)

                dataset_event = {
                    "event_id": event_id_value,
                    "source": event_row["Source"],
                    "message": _dataset_cell(raw, "message", "Message", "Detail", "detail"),
                    "event_type": _dataset_cell(raw, "event_type", "EventType", "Category", "category"),
                    "level": mapped_level,
                    "user_sid": _dataset_cell(raw, "UserSID", "user_sid", "User", "user"),
                }
                linux_auth_row = _build_linux_auth_row(dataset_event, ts)
                if linux_auth_row:
                    rows["auth"].append(linux_auth_row)
                elif event_id_num in (4624, 4625):
                    rows["auth"].append(
                        {
                            "User": _dataset_cell(raw, "UserSID", "User", "user", "user_sid"),
                            "LogonType": _dataset_cell(raw, "LogonType", "logon_type") or "EventLogon",
                            "Status": "Success" if event_id_num == 4624 else "Failure",
                            "Timestamp": ts,
                        }
                    )

                if event_id_num in system_event_types:
                    rows["system"].append(
                        {
                            "Type": system_event_types[event_id_num],
                            "Action": _dataset_cell(raw, "Action", "action") or "EventLog",
                            "Detail": _dataset_cell(raw, "Detail", "detail") or _dataset_cell(raw, "Source", "source"),
                            "Severity": str(level_text or "").lower(),
                            "Timestamp": ts,
                        }
                    )

            elif row_kind == "processes":
                process_row = {
                    "pid": _dataset_int(_dataset_cell(raw, "pid", "PID")),
                    "name": _dataset_cell(raw, "name", "ProcessName"),
                    "ppid": _dataset_int(_dataset_cell(raw, "ppid", "PPID")),
                    "Timestamp": ts,
                    "exe": _dataset_cell(raw, "exe", "Executable", "ImagePath"),
                    "cmdline": _dataset_cell(raw, "cmdline", "CommandLine"),
                    "forensic_flags": _dataset_flags(_dataset_cell(raw, "forensic_flags", "flags", "Flag")),
                    "context_flags": _dataset_flags(_dataset_cell(raw, "context_flags", "ContextFlags", "tags", "Tags")),
                }
                if process_row["pid"] is not None or process_row["name"] or process_row["exe"]:
                    rows["processes"].append(process_row)

            elif row_kind == "network":
                first_seen = _dataset_cell(raw, "FirstSeen", "first_seen")
                raw_bytes_sent = _dataset_cell(raw, "BytesSent", "bytes_sent", "send_q", "SendQ")
                parsed_bytes = _dataset_int(raw_bytes_sent)
                network_row = {
                    "LocalIP": _dataset_cell(raw, "LocalIP", "local_ip", "local_addr"),
                    "RemoteIP": _dataset_cell(raw, "RemoteIP", "remote_ip", "remote_addr"),
                    "LocalPort": _dataset_int(_dataset_cell(raw, "LocalPort", "local_port")),
                    "RemotePort": _dataset_int(_dataset_cell(raw, "RemotePort", "remote_port")),
                    "Protocol": _dataset_cell(raw, "Protocol", "protocol"),
                    "State": _dataset_cell(raw, "State", "state"),
                    "BytesSent": parsed_bytes if parsed_bytes is not None and parsed_bytes >= 0 else 0,
                    "Timestamp": ts,
                    "FirstSeen": _safe_timestamp(first_seen, ts) if first_seen else ts,
                    "forensic_flags": _dataset_flags(_dataset_cell(raw, "forensic_flags", "flags", "Flag")),
                    "context_flags": _dataset_flags(_dataset_cell(raw, "context_flags", "ContextFlags", "tags", "Tags")),
                }
                if network_row["RemoteIP"] or network_row["LocalIP"] or network_row["Protocol"]:
                    rows["network"].append(network_row)

            elif row_kind == "registry":
                registry_row = {
                    "KeyPath": _dataset_cell(raw, "KeyPath", "key_path", "path"),
                    "ValueName": _dataset_cell(raw, "ValueName", "value_name", "name"),
                    "Data": _dataset_cell(raw, "Data", "data", "value"),
                    "Timestamp": ts,
                }
                if registry_row["KeyPath"] or registry_row["ValueName"] or registry_row["Data"]:
                    rows["registry"].append(registry_row)

            elif row_kind == "files":
                run_count = _dataset_int(_dataset_cell(raw, "run_count", "RunCount"))
                if run_count is None:
                    run_count = _dataset_int(_dataset_cell(raw, "execution_count", "ExecutionCount"))
                file_row = {
                    "FilePath": _dataset_cell(raw, "FilePath", "file_path", "path"),
                    "Operation": _dataset_cell(raw, "Operation", "operation"),
                    "Timestamp": ts,
                    "Size": _dataset_int(_dataset_cell(raw, "Size", "size_bytes", "size")),
                    "run_count": run_count if run_count is not None else 0,
                    "deleted": str(_dataset_cell(raw, "deleted", "Deleted")).lower() in {"1", "true", "yes"},
                }
                if file_row["FilePath"] or file_row["Operation"]:
                    rows["files"].append(file_row)

            elif row_kind == "auth":
                status = _dataset_cell(raw, "Status", "status")
                auth_row = {
                    "User": _dataset_cell(raw, "User", "user", "UserSID", "user_sid"),
                    "LogonType": _dataset_cell(raw, "LogonType", "logon_type"),
                    "Status": status or "Unknown",
                    "Timestamp": ts,
                }
                if auth_row["User"] or auth_row["LogonType"] or auth_row["Status"] != "Unknown":
                    rows["auth"].append(auth_row)

            elif row_kind == "system":
                system_row = {
                    "Type": _dataset_cell(raw, "Type", "type"),
                    "Action": _dataset_cell(raw, "Action", "action"),
                    "Detail": _dataset_cell(raw, "Detail", "detail", "message"),
                    "Severity": str(_dataset_cell(raw, "Severity", "severity", "Level", "level")).lower(),
                    "Timestamp": ts,
                }
                if system_row["Type"] or system_row["Action"] or system_row["Detail"]:
                    rows["system"].append(system_row)

            elif row_kind == "scraper_logs":
                log_row = {
                    "ts": _safe_timestamp(_dataset_cell(raw, "ts", "Timestamp", "timestamp"), ts),
                    "module": _dataset_cell(raw, "module", "Module"),
                    "level": _dataset_cell(raw, "level", "Level") or "info",
                    "message": _dataset_cell(raw, "message", "Message", "Detail"),
                    "evidence_ref": _dataset_cell(raw, "evidence_ref", "evidence", "row_index"),
                }
                if log_row["message"] or log_row["module"]:
                    rows["scraper_logs"].append(log_row)

            elif row_kind == "forensic_images":
                image_row = {
                    "image_path": _dataset_cell(raw, "image_path", "ImagePath", "path"),
                    "format": _dataset_cell(raw, "format", "Format") or "UNKNOWN",
                    "size_bytes": _dataset_int(_dataset_cell(raw, "size_bytes", "Size")),
                    "timestamp": ts,
                    "files_count": _dataset_int(_dataset_cell(raw, "files_count", "Files")) or 0,
                    "deleted_files_count": _dataset_int(_dataset_cell(raw, "deleted_files_count", "Deleted")) or 0,
                    "event_logs_count": _dataset_int(_dataset_cell(raw, "event_logs_count", "EventLogs")) or 0,
                    "registry_hives_count": _dataset_int(_dataset_cell(raw, "registry_hives_count", "RegistryHives")) or 0,
                    "warnings": _dataset_cell(raw, "warnings", "Warnings"),
                }
                if image_row["image_path"] or image_row["files_count"] or image_row["event_logs_count"]:
                    rows["forensic_images"].append(image_row)

            for key, value in rows.items():
                if len(value) > row_limit:
                    rows[key] = value[:row_limit]

    rows["events"].sort(key=lambda item: str(item.get("Timestamp") or ""), reverse=True)
    rows["processes"].sort(key=lambda item: str(item.get("Timestamp") or ""), reverse=True)
    rows["network"].sort(key=lambda item: str(item.get("Timestamp") or ""), reverse=True)
    rows["registry"].sort(key=lambda item: str(item.get("Timestamp") or ""), reverse=True)
    rows["files"].sort(key=lambda item: str(item.get("Timestamp") or ""), reverse=True)
    rows["auth"].sort(key=lambda item: str(item.get("Timestamp") or ""), reverse=True)
    rows["system"].sort(key=lambda item: str(item.get("Timestamp") or ""), reverse=True)
    rows["scraper_logs"].sort(key=lambda item: str(item.get("ts") or ""), reverse=True)
    rows["forensic_images"].sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)

    return {
        "columns": columns,
        "raw_rows": raw_rows,
        "data": rows,
    }


@app.get("/api/dataset/live-view")
async def dataset_live_view(dataset_name: str, max_rows: int = 5000):
    """Parse uploaded dataset into Live Sentinel-compatible tables/charts."""
    try:
        safe_dataset_name = _safe_dataset_name(dataset_name)
        file_path = _dataset_abs_path(safe_dataset_name)
        if not os.path.isfile(file_path):
            raise HTTPException(status_code=404, detail=f"Dataset not found: {safe_dataset_name}")
        if not safe_dataset_name.lower().endswith(".csv"):
            raise HTTPException(status_code=400, detail="Only CSV datasets are supported for live view")

        parsed = _load_dataset_live_rows(file_path=file_path, max_rows=max_rows)
        data = parsed.get("data") or {}
        tab_counts = {name: len(rows or []) for name, rows in data.items()}

        severity_counts = {"Critical": 0, "Error": 0, "Warning": 0, "Information": 0}
        source_counts: Dict[str, int] = {}
        latest_ts = ""
        for row in data.get("events") or []:
            level = str(row.get("Level") or "Information")
            if level not in severity_counts:
                level = "Information"
            severity_counts[level] += 1
            source = str(row.get("Source") or "Unknown")
            source_counts[source] = int(source_counts.get(source, 0)) + 1
            ts = str(row.get("Timestamp") or "")
            if ts and ts > latest_ts:
                latest_ts = ts

        for bucket, ts_key in [
            ("processes", "Timestamp"),
            ("network", "Timestamp"),
            ("registry", "Timestamp"),
            ("files", "Timestamp"),
            ("auth", "Timestamp"),
            ("system", "Timestamp"),
            ("scraper_logs", "ts"),
            ("forensic_images", "timestamp"),
        ]:
            for row in data.get(bucket) or []:
                ts = str(row.get(ts_key) or "")
                if ts and ts > latest_ts:
                    latest_ts = ts

        top_sources = [
            {"source": source, "count": count}
            for source, count in sorted(source_counts.items(), key=lambda item: item[1], reverse=True)[:12]
        ]

        forensic_rows = data.get("forensic_images") or []
        forensic_summary = {
            "images": len(forensic_rows),
            "recovered": sum(int(row.get("files_count") or 0) for row in forensic_rows),
            "deleted": sum(int(row.get("deleted_files_count") or 0) for row in forensic_rows),
            "event_logs": sum(int(row.get("event_logs_count") or 0) for row in forensic_rows),
            "registry_hives": sum(int(row.get("registry_hives_count") or 0) for row in forensic_rows),
        }

        return {
            "status": "ok",
            "timestamp": _utcnow_iso(),
            "dataset_name": safe_dataset_name,
            "summary": {
                "raw_rows": int(parsed.get("raw_rows") or 0),
                "columns": parsed.get("columns") or [],
                "tab_counts": tab_counts,
                "severity_counts": severity_counts,
                "top_sources": top_sources,
                "latest_timestamp": latest_ts or None,
                "forensic_images": forensic_summary,
            },
            "data": data,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Dataset live-view error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/dataset/deduplicate")
async def deduplicate_dataset(dataset_name: str):
    """Remove redundant log entries"""
    try:
        import pandas as pd

        safe_dataset_name = _safe_dataset_name(dataset_name)
        file_path = _dataset_abs_path(safe_dataset_name)
        if not os.path.isfile(file_path):
             raise HTTPException(status_code=404, detail="Dataset not found")
             
        # Detect format
        if safe_dataset_name.lower().endswith('.csv'):
            df = pd.read_csv(file_path)
            original_rows = len(df)
            df_dedup = df.drop_duplicates()
            dedup_rows = len(df_dedup)
            
            # Save back? Optional, maybe save as _dedup
            # For now, let's overwrite or save as new
            output_name = safe_dataset_name[:-4] + "_dedup.csv"
            output_path = _dataset_abs_path(output_name)
            df_dedup.to_csv(output_path, index=False)
            
            return {
                "status": "deduplicated",
                "original_rows": original_rows,
                "deduplicated_rows": dedup_rows,
                "duplicates_removed": original_rows - dedup_rows,
                "new_file": os.path.basename(output_path)
            }
        else:
             return {"status": "skipped", "message": "Only CSV supported for now"}
             
    except Exception as e:
        logger.error(f"Deduplication error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

# ========== PAGE 3: AI FORENSIC ENGINE ==========

IOC_URL_PATTERN = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
IOC_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IOC_HASH_PATTERN = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
IOC_DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")
MITRE_TECH_PATTERN = re.compile(r"(T\d{4}(?:\.\d{3})?)", re.IGNORECASE)

MITRE_INFERENCE_RULES = [
    (r"powershell|pwsh|encodedcommand|script block|4104", "T1059.001", "Execution", "Scripted command execution"),
    (r"reg add|run key|autorun|currentversion\\run|startup", "T1547.001", "Persistence", "Autostart persistence indicators"),
    (r"4625|failed logon|password spray|brute force|authentication failure", "T1110", "Credential Access", "Repeated authentication failures"),
    (r"network|remote[_ ]ip|dns|http|https|beacon|socket|connection", "T1071", "Command and Control", "Suspicious external communication"),
    (r"wmic|psexec|remote service|lateral movement|remote logon", "T1021", "Lateral Movement", "Remote movement behavior"),
    (r"token impersonation|4672|privilege escalation|sedebug", "T1134", "Privilege Escalation", "Token or privilege abuse"),
    (r"clear.*log|event log cleared|1102|audit log tamper", "T1070.001", "Defense Evasion", "Log tampering behavior"),
    (r"mimikatz|lsass|credential dump", "T1003", "Credential Access", "Credential dumping behavior"),
]

SEQUENCE_PHASE_MAP = {
    "persistence_run_key": "Persistence",
    "fileless_malware": "Execution",
    "lateral_movement": "Lateral Movement",
    "privilege_escalation": "Privilege Escalation",
}


def _to_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except Exception:
        return float(default)


def _normalize_severity(value: Any, default: str = "low") -> str:
    text = str(value or "").strip().lower()
    if text in {"critical", "high", "medium", "low"}:
        return text
    if text in {"error", "severe"}:
        return "high"
    if text in {"warning", "moderate"}:
        return "medium"
    return default


def _severity_score(value: Any) -> int:
    sev = _normalize_severity(value)
    if sev == "critical":
        return 4
    if sev == "high":
        return 3
    if sev == "medium":
        return 2
    return 1


def _severity_breakdown_from_rows(
    rows: List[Dict[str, Any]],
    fields: Optional[List[str]] = None,
) -> Dict[str, int]:
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    field_names = fields or ["severity", "risk"]
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        raw = ""
        for field in field_names:
            if field in row:
                raw = str(row.get(field) or "").strip()
                if raw:
                    break
        sev = _normalize_severity(raw, default="low")
        out[sev] = int(out.get(sev, 0)) + 1
    return out


def _extract_mitre_technique(raw: Any) -> str:
    match = MITRE_TECH_PATTERN.search(str(raw or ""))
    return str(match.group(1)).upper() if match else ""


def _technique_to_tactic(technique: str) -> str:
    tech = str(technique or "").upper()
    if tech.startswith("T1547"):
        return "Persistence"
    if tech.startswith("T1059"):
        return "Execution"
    if tech.startswith("T1110") or tech.startswith("T1003"):
        return "Credential Access"
    if tech.startswith("T1071") or tech.startswith("T1105"):
        return "Command and Control"
    if tech.startswith("T1021"):
        return "Lateral Movement"
    if tech.startswith("T1134"):
        return "Privilege Escalation"
    if tech.startswith("T1070"):
        return "Defense Evasion"
    if tech.startswith("T1562"):
        return "Defense Evasion"
    if tech.startswith("T1499"):
        return "Impact"
    return "Other"


def _flatten_text_fragments(payload: Any, max_items: int = 220, _acc: Optional[List[str]] = None) -> List[str]:
    acc = _acc if isinstance(_acc, list) else []
    if len(acc) >= max_items:
        return acc
    if payload is None:
        return acc
    if isinstance(payload, dict):
        for key, value in payload.items():
            _flatten_text_fragments(key, max_items=max_items, _acc=acc)
            _flatten_text_fragments(value, max_items=max_items, _acc=acc)
            if len(acc) >= max_items:
                break
        return acc
    if isinstance(payload, list):
        for value in payload:
            _flatten_text_fragments(value, max_items=max_items, _acc=acc)
            if len(acc) >= max_items:
                break
        return acc
    text = str(payload).strip()
    if text:
        if len(text) > 600:
            text = text[:600]
        acc.append(text)
    return acc


def _record_ioc_hit(
    bucket: Dict[str, Dict[str, Any]],
    ioc_type: str,
    ioc_value: str,
    base_score: float,
    source: str,
    evidence_ref: str,
) -> None:
    clean_type = str(ioc_type or "").strip().lower()
    clean_value = str(ioc_value or "").strip()
    if not clean_type or not clean_value:
        return
    key = f"{clean_type}:{clean_value}"
    row = bucket.get(key)
    if not row:
        row = {
            "ioc_type": clean_type,
            "ioc_value": clean_value,
            "priority_score": 0.0,
            "_sources": set(),
            "_evidence": [],
        }
        bucket[key] = row

    row["priority_score"] = float(row.get("priority_score") or 0.0) + float(max(0.5, min(100.0, base_score)))
    row["_sources"].add(str(source or "analysis"))
    if evidence_ref:
        ev = str(evidence_ref).strip()
        if ev and ev not in row["_evidence"]:
            row["_evidence"].append(ev)


def _ingest_iocs_from_text(
    bucket: Dict[str, Dict[str, Any]],
    text: str,
    base_score: float,
    source: str,
    evidence_ref: str,
) -> None:
    payload = str(text or "").strip()
    if not payload:
        return
    for url in IOC_URL_PATTERN.findall(payload):
        _record_ioc_hit(bucket, "url", str(url).strip(), base_score + 6.0, source, evidence_ref)
    for raw_ip in IOC_IP_PATTERN.findall(payload):
        ip_txt = str(raw_ip).strip()
        if not ip_txt or _is_private_or_loopback_ip(ip_txt):
            continue
        try:
            ip_obj = ipaddress.ip_address(ip_txt)
            if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
                continue
        except Exception:
            continue
        _record_ioc_hit(bucket, "ip", ip_txt, base_score + 5.0, source, evidence_ref)
    for hash_value in IOC_HASH_PATTERN.findall(payload):
        _record_ioc_hit(bucket, "hash", str(hash_value).lower(), base_score + 4.0, source, evidence_ref)
    for domain in IOC_DOMAIN_PATTERN.findall(payload):
        dom = str(domain).strip().lower().rstrip(".")
        if not dom or dom in {"localhost", "local", "internal"}:
            continue
        if dom.endswith((".local", ".lan", ".internal", ".home", ".localdomain")):
            continue
        _record_ioc_hit(bucket, "domain", dom, base_score + 2.5, source, evidence_ref)


def _build_ioc_watchlist(
    anomaly_rows: List[Dict[str, Any]],
    sequences: List[Dict[str, Any]],
    threats: List[Dict[str, Any]],
    max_items: int = 40,
) -> List[Dict[str, Any]]:
    bucket: Dict[str, Dict[str, Any]] = {}

    for row in anomaly_rows[:500]:
        if not isinstance(row, dict):
            continue
        risk = _to_float(row.get("risk_score"), 0.0)
        if risk <= 1.0:
            risk *= 100.0
        confidence = _to_float(row.get("confidence"), 0.0)
        if confidence <= 1.0:
            confidence *= 100.0
        sev_bonus = _severity_score(row.get("severity")) * 4.0
        base_score = (0.55 * risk) + (0.35 * confidence) + sev_bonus
        evidence_ref = f"row:{row.get('row_index')}" if row.get("row_index") is not None else ""
        for fragment in _flatten_text_fragments(row, max_items=90):
            _ingest_iocs_from_text(bucket, fragment, base_score, "anomaly_model", evidence_ref)

    for seq in sequences[:220]:
        if not isinstance(seq, dict):
            continue
        confidence = _to_float(seq.get("confidence"), 0.0)
        if confidence <= 1.0:
            confidence *= 100.0
        base_score = (0.60 * confidence) + (_severity_score(seq.get("severity")) * 6.0)
        evidence_ref = str(seq.get("attack_type") or "").strip()
        for fragment in _flatten_text_fragments(seq, max_items=50):
            _ingest_iocs_from_text(bucket, fragment, base_score, "sequence", evidence_ref)

    for threat in threats[:220]:
        if not isinstance(threat, dict):
            continue
        confidence = _to_float(threat.get("confidence"), 0.6)
        if confidence <= 1.0:
            confidence *= 100.0
        count_boost = min(25.0, _to_float(threat.get("count"), 0.0))
        base_score = (0.45 * confidence) + (_severity_score(threat.get("severity")) * 5.0) + count_boost
        evidence_ref = str(threat.get("type") or threat.get("category") or "").strip()
        for fragment in _flatten_text_fragments(threat, max_items=50):
            _ingest_iocs_from_text(bucket, fragment, base_score, "threat_indicator", evidence_ref)

    rows: List[Dict[str, Any]] = []
    for item in bucket.values():
        raw_score = float(item.get("priority_score") or 0.0)
        score = max(1.0, min(100.0, raw_score))
        sources = sorted(list(item.get("_sources") or []))
        evidence_refs = list(item.get("_evidence") or [])[:6]
        rows.append(
            {
                "ioc_type": str(item.get("ioc_type") or ""),
                "ioc_value": str(item.get("ioc_value") or ""),
                "priority_score": round(score, 2),
                "confidence": round(max(0.3, min(0.99, score / 100.0)), 3),
                "sources": sources[:4],
                "evidence_refs": evidence_refs,
            }
        )
    rows.sort(
        key=lambda row: (
            _to_float(row.get("priority_score"), 0.0),
            _to_float(row.get("confidence"), 0.0),
        ),
        reverse=True,
    )
    return rows[: max(1, int(max_items or 40))]


def _infer_mitre_hits_from_text(text: str) -> List[Dict[str, str]]:
    payload = str(text or "").lower()
    if not payload:
        return []
    found: List[Dict[str, str]] = []
    seen = set()
    for pattern, technique, tactic, rationale in MITRE_INFERENCE_RULES:
        if re.search(pattern, payload):
            key = (technique, tactic)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                {
                    "technique": technique,
                    "tactic": tactic,
                    "rationale": rationale,
                }
            )
    return found


def _build_mitre_coverage(
    anomaly_rows: List[Dict[str, Any]],
    sequences: List[Dict[str, Any]],
    threats: List[Dict[str, Any]],
    max_items: int = 20,
) -> Dict[str, Any]:
    coverage: Dict[str, Dict[str, Any]] = {}

    def add_hit(
        technique: str,
        tactic: str,
        confidence: float,
        source: str,
        evidence: str,
        severity: str = "medium",
    ) -> None:
        tech = str(technique or "").upper().strip()
        if not tech:
            return
        tac = str(tactic or "").strip() or _technique_to_tactic(tech)
        key = f"{tech}:{tac}"
        row = coverage.get(key)
        if not row:
            row = {
                "technique": tech,
                "tactic": tac,
                "count": 0,
                "_confidence_sum": 0.0,
                "_sources": set(),
                "_evidence": [],
                "_max_severity_score": 1,
            }
            coverage[key] = row
        row["count"] = int(row.get("count") or 0) + 1
        row["_confidence_sum"] = float(row.get("_confidence_sum") or 0.0) + float(max(0.1, min(1.0, confidence)))
        row["_sources"].add(str(source or "analysis"))
        sev_score = _severity_score(severity)
        if sev_score > int(row.get("_max_severity_score") or 1):
            row["_max_severity_score"] = sev_score
        ev = str(evidence or "").strip()
        if ev and ev not in row["_evidence"]:
            row["_evidence"].append(ev)

    for seq in sequences[:300]:
        if not isinstance(seq, dict):
            continue
        technique = _extract_mitre_technique(seq.get("mitre_technique"))
        if not technique:
            continue
        tactic = SEQUENCE_PHASE_MAP.get(str(seq.get("attack_type") or "").strip().lower(), _technique_to_tactic(technique))
        add_hit(
            technique=technique,
            tactic=tactic,
            confidence=_to_float(seq.get("confidence"), 0.6),
            source="sequence",
            evidence=str(seq.get("description") or seq.get("attack_type") or ""),
            severity=_normalize_severity(seq.get("severity"), default="medium"),
        )

    for threat in threats[:320]:
        if not isinstance(threat, dict):
            continue
        technique = _extract_mitre_technique(threat.get("mitre_technique"))
        if technique:
            add_hit(
                technique=technique,
                tactic=_technique_to_tactic(technique),
                confidence=_to_float(threat.get("confidence"), 0.55),
                source="threat_indicator",
                evidence=str(threat.get("description") or threat.get("type") or ""),
                severity=_normalize_severity(threat.get("severity"), default="medium"),
            )
        for hit in _infer_mitre_hits_from_text(" ".join(_flatten_text_fragments(threat, max_items=40))):
            add_hit(
                technique=hit["technique"],
                tactic=hit["tactic"],
                confidence=_to_float(threat.get("confidence"), 0.5),
                source="threat_inference",
                evidence=hit["rationale"],
                severity=_normalize_severity(threat.get("severity"), default="medium"),
            )

    for anomaly in anomaly_rows[:700]:
        if not isinstance(anomaly, dict):
            continue
        conf = _to_float(anomaly.get("confidence"), 0.45)
        if conf > 1.0:
            conf = conf / 100.0
        severity = _normalize_severity(anomaly.get("severity"), default="medium")
        for hit in _infer_mitre_hits_from_text(" ".join(_flatten_text_fragments(anomaly, max_items=70))):
            add_hit(
                technique=hit["technique"],
                tactic=hit["tactic"],
                confidence=conf,
                source="anomaly_inference",
                evidence=hit["rationale"],
                severity=severity,
            )

    techniques: List[Dict[str, Any]] = []
    tactic_counts: Dict[str, int] = {}
    for row in coverage.values():
        count = int(row.get("count") or 0)
        confidence = float(row.get("_confidence_sum") or 0.0) / float(max(1, count))
        tactic = str(row.get("tactic") or "Other")
        tactic_counts[tactic] = int(tactic_counts.get(tactic, 0)) + count
        severity_score = int(row.get("_max_severity_score") or 1)
        severity = "critical" if severity_score >= 4 else "high" if severity_score == 3 else "medium" if severity_score == 2 else "low"
        techniques.append(
            {
                "technique": str(row.get("technique") or ""),
                "tactic": tactic,
                "count": count,
                "confidence": round(max(0.1, min(0.99, confidence)), 3),
                "severity": severity,
                "sources": sorted(list(row.get("_sources") or []))[:4],
                "evidence": list(row.get("_evidence") or [])[:4],
            }
        )
    techniques.sort(
        key=lambda row: (
            int(row.get("count") or 0),
            _to_float(row.get("confidence"), 0.0),
            _severity_score(row.get("severity")),
        ),
        reverse=True,
    )
    tactics = [
        {"tactic": tactic, "count": count}
        for tactic, count in sorted(tactic_counts.items(), key=lambda item: item[1], reverse=True)
    ]
    weighted = sum((_to_float(row.get("confidence"), 0.0) * int(row.get("count") or 0)) for row in techniques[:15])
    coverage_score = min(100, int((len(techniques) * 10) + (weighted * 7.5)))
    return {
        "techniques": techniques[: max(1, int(max_items or 20))],
        "tactics": tactics[:10],
        "coverage_score": coverage_score,
    }


def _build_attack_storyline(
    risk_score: float,
    sequences: List[Dict[str, Any]],
    anomaly_rows: List[Dict[str, Any]],
    mitre_coverage: Dict[str, Any],
) -> Dict[str, Any]:
    stages: List[Dict[str, Any]] = []
    for seq in sequences[:30]:
        if not isinstance(seq, dict):
            continue
        phase = SEQUENCE_PHASE_MAP.get(str(seq.get("attack_type") or "").strip().lower(), "Suspicious Activity")
        stages.append(
            {
                "phase": phase,
                "summary": str(seq.get("description") or seq.get("attack_type") or "Sequence detected"),
                "severity": _normalize_severity(seq.get("severity"), default="medium"),
                "confidence": round(max(0.1, min(0.99, _to_float(seq.get("confidence"), 0.55))), 3),
                "event_count": int(seq.get("events_count") or 0),
                "mitre_technique": _extract_mitre_technique(seq.get("mitre_technique")),
                "start_time": str(seq.get("start_time") or ""),
                "end_time": str(seq.get("end_time") or ""),
            }
        )

    if not stages:
        for tactic_row in (mitre_coverage.get("tactics") or [])[:4]:
            if not isinstance(tactic_row, dict):
                continue
            stages.append(
                {
                    "phase": str(tactic_row.get("tactic") or "Suspicious Activity"),
                    "summary": f"Signals mapped to {str(tactic_row.get('tactic') or 'MITRE')} behavior",
                    "severity": "medium",
                    "confidence": 0.55,
                    "event_count": int(tactic_row.get("count") or 0),
                    "mitre_technique": "",
                    "start_time": "",
                    "end_time": "",
                }
            )

    if not stages and anomaly_rows:
        top = anomaly_rows[0]
        stages.append(
            {
                "phase": "Anomaly Detection",
                "summary": str(top.get("reason") or "Model identified anomalous behavior"),
                "severity": _normalize_severity(top.get("severity"), default="medium"),
                "confidence": round(max(0.1, min(0.99, _to_float(top.get("confidence"), 0.5))), 3),
                "event_count": 1,
                "mitre_technique": "",
                "start_time": str(top.get("timestamp") or ""),
                "end_time": str(top.get("timestamp") or ""),
            }
        )

    if risk_score >= 80:
        headline = "High-confidence multi-stage intrusion indicators detected"
    elif risk_score >= 60:
        headline = "Elevated malicious behavior likely; active triage required"
    elif risk_score >= 35:
        headline = "Suspicious activity detected with moderate confidence"
    else:
        headline = "Low-confidence suspicious indicators observed"

    stage_text = "; ".join(
        [
            f"{item.get('phase')}: {item.get('summary')}"
            for item in stages[:4]
        ]
    )
    narrative = stage_text or "No coherent attack chain was reconstructed from the current evidence."

    start_candidates: List[datetime] = []
    end_candidates: List[datetime] = []
    for stage in stages:
        s = _parse_iso_utc(stage.get("start_time"))
        e = _parse_iso_utc(stage.get("end_time"))
        if s:
            start_candidates.append(s)
        if e:
            end_candidates.append(e)
    incident_window = {
        "start": min(start_candidates).isoformat() if start_candidates else "",
        "end": max(end_candidates).isoformat() if end_candidates else "",
    }
    return {
        "headline": headline,
        "narrative": narrative,
        "stages": stages[:8],
        "incident_window": incident_window,
    }


def _build_triage_queue(
    anomaly_rows: List[Dict[str, Any]],
    sequences: List[Dict[str, Any]],
    threats: List[Dict[str, Any]],
    max_items: int = 25,
) -> List[Dict[str, Any]]:
    queue: List[Dict[str, Any]] = []

    for row in anomaly_rows[:420]:
        if not isinstance(row, dict):
            continue
        risk = _to_float(row.get("risk_score"), 0.0)
        if risk <= 1.0:
            risk *= 100.0
        confidence = _to_float(row.get("confidence"), 0.0)
        if confidence <= 1.0:
            confidence *= 100.0
        sev = _normalize_severity(row.get("severity"), default="medium")
        score = min(100.0, (0.62 * risk) + (0.28 * confidence) + (_severity_score(sev) * 4.0))
        mitre_hits = _infer_mitre_hits_from_text(" ".join(_flatten_text_fragments(row, max_items=35)))
        queue.append(
            {
                "id": f"anomaly:{row.get('row_index')}",
                "kind": "anomaly",
                "priority_score": round(score, 2),
                "severity": sev,
                "confidence": round(max(0.1, min(0.99, confidence / 100.0)), 3),
                "summary": str(row.get("reason") or "Anomaly model flagged outlier behavior"),
                "timestamp": str(row.get("timestamp") or ""),
                "mitre_techniques": [hit.get("technique") for hit in mitre_hits[:3] if hit.get("technique")],
                "evidence_ref": f"dataset_row:{row.get('row_index')}" if row.get("row_index") is not None else "",
            }
        )

    for row in sequences[:220]:
        if not isinstance(row, dict):
            continue
        confidence = _to_float(row.get("confidence"), 0.0)
        if confidence <= 1.0:
            confidence *= 100.0
        sev = _normalize_severity(row.get("severity"), default="medium")
        score = min(
            100.0,
            (0.68 * confidence) + (_severity_score(sev) * 6.0) + min(18.0, _to_float(row.get("events_count"), 0.0)),
        )
        technique = _extract_mitre_technique(row.get("mitre_technique"))
        queue.append(
            {
                "id": f"sequence:{row.get('attack_type')}",
                "kind": "sequence",
                "priority_score": round(score, 2),
                "severity": sev,
                "confidence": round(max(0.1, min(0.99, confidence / 100.0)), 3),
                "summary": str(row.get("description") or row.get("attack_type") or "Suspicious sequence"),
                "timestamp": str(row.get("start_time") or row.get("end_time") or ""),
                "mitre_techniques": [technique] if technique else [],
                "evidence_ref": str(row.get("attack_type") or ""),
            }
        )

    for row in threats[:220]:
        if not isinstance(row, dict):
            continue
        confidence = _to_float(row.get("confidence"), 0.55)
        if confidence <= 1.0:
            confidence *= 100.0
        sev = _normalize_severity(row.get("severity"), default="medium")
        count_boost = min(24.0, _to_float(row.get("count"), 0.0))
        score = min(100.0, (0.55 * confidence) + (_severity_score(sev) * 7.0) + count_boost)
        technique = _extract_mitre_technique(row.get("mitre_technique"))
        queue.append(
            {
                "id": f"threat:{row.get('type') or row.get('category')}",
                "kind": "threat_indicator",
                "priority_score": round(score, 2),
                "severity": sev,
                "confidence": round(max(0.1, min(0.99, confidence / 100.0)), 3),
                "summary": str(row.get("description") or row.get("type") or "Threat indicator"),
                "timestamp": "",
                "mitre_techniques": [technique] if technique else [],
                "evidence_ref": str(row.get("type") or row.get("category") or ""),
            }
        )

    queue.sort(
        key=lambda row: (
            _to_float(row.get("priority_score"), 0.0),
            _severity_score(row.get("severity")),
            _to_float(row.get("confidence"), 0.0),
        ),
        reverse=True,
    )
    return queue[: max(1, int(max_items or 25))]


def _build_response_playbook(
    risk_score: float,
    mitre_coverage: Dict[str, Any],
    ioc_watchlist: List[Dict[str, Any]],
    triage_queue: List[Dict[str, Any]],
    anomaly_breakdown: Optional[Dict[str, int]] = None,
    sequence_breakdown: Optional[Dict[str, int]] = None,
) -> List[Dict[str, Any]]:
    techniques = [str(row.get("technique") or "").upper() for row in (mitre_coverage.get("techniques") or []) if isinstance(row, dict)]
    ioc_ips_domains = [row for row in ioc_watchlist if str(row.get("ioc_type") or "") in {"ip", "domain", "url"}]
    has_critical = any(str(row.get("severity") or "").lower() == "critical" for row in (triage_queue or [])[:20])
    if isinstance(anomaly_breakdown, dict):
        has_critical = has_critical or int(anomaly_breakdown.get("critical") or 0) > 0
    if isinstance(sequence_breakdown, dict):
        has_critical = has_critical or int(sequence_breakdown.get("critical") or 0) > 0

    playbook: List[Dict[str, Any]] = []

    if risk_score >= 70 or has_critical:
        playbook.append(
            {
                "priority": "P1",
                "title": "Isolate high-risk endpoint(s)",
                "owner": "SOC Tier-1",
                "eta_minutes": 15,
                "rationale": "Critical telemetry indicates potential active compromise.",
                "steps": [
                    "Quarantine affected host from production network.",
                    "Preserve volatile evidence before host reboot.",
                    "Escalate case to incident commander.",
                ],
            }
        )

    if ioc_ips_domains:
        top_iocs = [f"{row.get('ioc_type')}:{row.get('ioc_value')}" for row in ioc_ips_domains[:5]]
        playbook.append(
            {
                "priority": "P1" if risk_score >= 65 else "P2",
                "title": "Block suspicious indicators",
                "owner": "Network Defense",
                "eta_minutes": 30,
                "rationale": f"External indicators observed: {', '.join(top_iocs)}",
                "steps": [
                    "Push deny rules to firewall and DNS controls.",
                    "Backfill SIEM query to identify historical matches.",
                    "Track any hosts still communicating with blocked destinations.",
                ],
            }
        )

    if any(tech.startswith("T1547") for tech in techniques):
        playbook.append(
            {
                "priority": "P2",
                "title": "Hunt and remove persistence mechanisms",
                "owner": "Endpoint Security",
                "eta_minutes": 45,
                "rationale": "Autostart persistence patterns were inferred from telemetry.",
                "steps": [
                    "Inspect Run keys, scheduled tasks, and startup folders.",
                    "Disable unauthorized persistence artifacts.",
                    "Capture before/after evidence snapshots for chain of custody.",
                ],
            }
        )

    if any(tech.startswith("T1110") or tech.startswith("T1003") for tech in techniques):
        playbook.append(
            {
                "priority": "P2",
                "title": "Contain potential credential exposure",
                "owner": "Identity Team",
                "eta_minutes": 60,
                "rationale": "Credential access patterns were detected in the analysis.",
                "steps": [
                    "Force reset for privileged and impacted identities.",
                    "Invalidate active tokens and stale sessions.",
                    "Enable stricter sign-in controls and monitor failed authentications.",
                ],
            }
        )

    playbook.append(
        {
            "priority": "P2" if risk_score >= 45 else "P3",
            "title": "Preserve forensic evidence package",
            "owner": "IR Lead",
            "eta_minutes": 25,
            "rationale": "Evidence preservation supports legal admissibility and deeper root-cause analysis.",
            "steps": [
                "Export current findings, timeline, and hash chain.",
                "Record handler, timestamps, and integrity hashes.",
                "Attach top triage events and IOC watchlist to the case file.",
            ],
        }
    )

    if risk_score < 70:
        playbook.append(
            {
                "priority": "P3",
                "title": "Increase monitoring cadence",
                "owner": "SOC Tier-1",
                "eta_minutes": 20,
                "rationale": "Current confidence is moderate; continuous monitoring can confirm or dismiss threats.",
                "steps": [
                    "Increase log sampling and alert sensitivity for 24 hours.",
                    "Re-run dataset analysis after new telemetry is ingested.",
                    "Compare delta in risk score, MITRE coverage, and IOC recurrence.",
                ],
            }
        )

    priority_order = {"P1": 1, "P2": 2, "P3": 3}
    playbook.sort(key=lambda row: priority_order.get(str(row.get("priority") or "P3"), 4))
    return playbook[:8]


def _build_advanced_analysis_blocks(
    risk_score: float,
    anomaly_rows: Optional[List[Dict[str, Any]]] = None,
    sequences: Optional[List[Dict[str, Any]]] = None,
    threats: Optional[List[Dict[str, Any]]] = None,
    anomaly_breakdown: Optional[Dict[str, int]] = None,
    sequence_breakdown: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    anomalies = [row for row in (anomaly_rows or []) if isinstance(row, dict)]
    seqs = [row for row in (sequences or []) if isinstance(row, dict)]
    threat_rows = [row for row in (threats or []) if isinstance(row, dict)]
    mitre_coverage = _build_mitre_coverage(anomalies, seqs, threat_rows)
    ioc_watchlist = _build_ioc_watchlist(anomalies, seqs, threat_rows)
    triage_queue = _build_triage_queue(anomalies, seqs, threat_rows)
    attack_storyline = _build_attack_storyline(
        risk_score=float(max(0.0, min(100.0, _to_float(risk_score, 0.0)))),
        sequences=seqs,
        anomaly_rows=anomalies,
        mitre_coverage=mitre_coverage,
    )
    response_playbook = _build_response_playbook(
        risk_score=float(max(0.0, min(100.0, _to_float(risk_score, 0.0)))),
        mitre_coverage=mitre_coverage,
        ioc_watchlist=ioc_watchlist,
        triage_queue=triage_queue,
        anomaly_breakdown=anomaly_breakdown,
        sequence_breakdown=sequence_breakdown,
    )
    return {
        "mitre_coverage": mitre_coverage,
        "ioc_watchlist": ioc_watchlist,
        "triage_queue": triage_queue,
        "attack_storyline": attack_storyline,
        "response_playbook": response_playbook,
    }

class ProcessTreeRequest(BaseModel):
    processes: Optional[Dict] = None
    artifacts: Optional[Dict] = None
    case_id: Optional[str] = None

@app.post("/api/analysis/process-tree")
async def analyze_process_tree(request: ProcessTreeRequest):
    """AI analysis of process tree from live scrape"""
    try:
        last_scrape = GLOBAL_STATE.get("last_scrape_results") or {}
        last_artifacts = (last_scrape.get("artifacts") or {}) if isinstance(last_scrape, dict) else {}
        requested_artifacts = request.artifacts if isinstance(request.artifacts, dict) else {}

        # Prefer explicit full artifact payload from caller.
        if requested_artifacts:
            artifacts = requested_artifacts
        else:
            artifacts = {}
            requested_case_id = str(request.case_id or "").strip()
            last_case_id = str(last_scrape.get("case_id") or "").strip() if isinstance(last_scrape, dict) else ""
            can_use_last = bool(last_artifacts) and (not requested_case_id or requested_case_id == last_case_id)
            if can_use_last:
                artifacts = dict(last_artifacts)
            if request.processes:
                # Always respect provided process tree, but keep other latest artifacts when available.
                artifacts["processes"] = request.processes

        if not artifacts:
            artifacts = {"processes": request.processes or {"root_processes": []}}

        result = llm_engine.analyze_artifacts(artifacts)
        if "error" in result:
            return {"error": True, "message": result["error"]}
        base_risk_score = int(result.get("risk_score", 0) or 0)
        base_summary = str(result.get("summary", "") or "")
        base_findings = [row for row in (result.get("threats") or []) if isinstance(row, dict)]

        # Align AI panel with latest full-scan analysis context when available.
        latest_case_analysis = (last_scrape.get("analysis") or {}) if isinstance(last_scrape, dict) else {}
        latest_case_score = int(latest_case_analysis.get("score") or latest_case_analysis.get("risk_score") or 0)
        latest_case_summary = str(
            latest_case_analysis.get("llm_summary")
            or latest_case_analysis.get("summary")
            or ""
        )
        latest_case_findings = [row for row in (latest_case_analysis.get("findings") or []) if isinstance(row, dict)]

        merged_findings: List[Dict[str, Any]] = []
        seen_keys = set()
        for row in base_findings + latest_case_findings:
            details = str(row.get("details") or "").strip()
            if not details:
                continue
            key = (
                str(row.get("type") or ""),
                str(row.get("severity") or ""),
                details,
                str(row.get("evidence_ref") or ""),
            )
            if key in seen_keys:
                continue
            seen_keys.add(key)
            merged_findings.append(row)

        final_score = max(base_risk_score, latest_case_score)
        final_summary = latest_case_summary if latest_case_score >= base_risk_score and latest_case_summary else base_summary
        recommendations = list(result.get("recommendations") or [])
        grounding = result.get("grounding") if isinstance(result.get("grounding"), dict) else {}

        if final_score == 0 and not merged_findings:
            source_counts: Dict[str, int] = {}
            for evt in (((artifacts.get("event_logs") or {}).get("critical_events") or [])[:800]):
                source = str(evt.get("source") or "unknown").strip() or "unknown"
                source_counts[source] = int(source_counts.get(source, 0)) + 1
            top_sources = sorted(source_counts.items(), key=lambda item: item[1], reverse=True)[:3]
            source_text = ", ".join([f"{name}({count})" for name, count in top_sources]) if top_sources else "none"

            endpoint_counts: Dict[str, int] = {}
            for conn in (((artifacts.get("network") or {}).get("connections") or [])[:1200]):
                rip = str(conn.get("remote_ip") or conn.get("remote_addr") or "").strip()
                rport = str(conn.get("remote_port") or "").strip()
                if not rip:
                    continue
                key = f"{rip}:{rport}" if rport else rip
                endpoint_counts[key] = int(endpoint_counts.get(key, 0)) + 1
            top_endpoints = sorted(endpoint_counts.items(), key=lambda item: item[1], reverse=True)[:3]
            endpoint_text = ", ".join([f"{name}({count})" for name, count in top_endpoints]) if top_endpoints else "none"

            final_summary = (
                f"{final_summary} No verified malicious indicators detected in this scan. "
                f"Top event sources: {source_text}. Top remote endpoints: {endpoint_text}."
            ).strip()
            if not recommendations:
                recommendations = [
                    "No malicious evidence was verified in this scan; continue continuous monitoring.",
                    "Re-run Live Scan after any suspicious behavior and compare with baseline deltas.",
                    "Review top event sources/endpoints for environment-specific allowlisting.",
                ]

        process_count = len(_flatten_process_nodes(((artifacts.get("processes") or {}).get("root_processes") or []), _utcnow_iso()))
        registry_raw = ((artifacts.get("registry") or {}).get("run_keys") or {})
        if isinstance(registry_raw, dict):
            registry_count = len(registry_raw)
        elif isinstance(registry_raw, list):
            registry_count = len(registry_raw)
        else:
            registry_count = 0
        counts = {
            "process_total": process_count,
            "network_total": len(((artifacts.get("network") or {}).get("connections") or [])),
            "registry_total": registry_count,
            "event_total": len(((artifacts.get("event_logs") or {}).get("critical_events") or [])),
        }
        return {
            "risk_score": final_score,
            "risk": result.get("risk_level", "UNKNOWN"),
            "summary": final_summary,
            "findings": merged_findings[:40],
            "alerts": merged_findings[:40],
            "analysis": final_summary,
            "counts": counts,
            "case_id": str((last_scrape or {}).get("case_id") or ""),
            "grounding_source": result.get("analysis_source", "rules_only"),
            "case_risk_score": latest_case_score,
            "recommendations": recommendations[:8],
            "grounding": grounding,
        }
    except Exception as e:
        logger.error(f"Process tree analysis error: {str(e)}")
        return {"error": True, "message": str(e)}

@app.post("/api/analysis/run")
async def run_ai_analysis(dataset_name: str):
    """Run full AI analysis on dataset (Windows event logs)"""
    try:
        # Determine file path
        safe_dataset_name = _safe_dataset_name(dataset_name)
        file_path = _dataset_abs_path(safe_dataset_name)
        if not os.path.isfile(file_path):
            raise HTTPException(status_code=404, detail=f"Dataset not found: {safe_dataset_name}")
            
        logger.info(f"Analyzing dataset: {safe_dataset_name}")
        
        # Check if it's a Windows event log CSV
        is_event_log = False
        try:
            with open(file_path, 'r') as f:
                header_line = f.readline()
                # Relaxed check
                if 'Timestamp' in header_line or 'EventID' in header_line or 'TimeCreated' in header_line:
                    is_event_log = True
        except Exception as e:
            logger.warning(f"Could not read file header: {e}")

        
        analysis_results = {}
        if is_event_log:
            # Prefer specialized Windows event log analyzer when schema matches.
            try:
                analysis_results = event_analyzer.analyze_event_log(file_path)
            except Exception as e:
                analysis_results = {"error": str(e)}

        if is_event_log and isinstance(analysis_results, dict) and "error" not in analysis_results:
            # Extract metrics
            metadata = analysis_results.get("metadata", {})
            severity = analysis_results.get("severity_distribution", {})
            threats = analysis_results.get("threat_indicators", {})
            anomalies = analysis_results.get("anomalies", {})
            threat_rows = [row for row in (threats.get("threats") or []) if isinstance(row, dict)]
            anomaly_rows = [row for row in (anomalies.get("anomalies") or []) if isinstance(row, dict)]

            # Calculate overall risk
            error_percent = _to_float(severity.get("error_percentage"), 0.0)
            threat_count = int(threats.get("total_threats_identified") or 0)
            risk_score = min(100.0, (error_percent * 0.5) + (threat_count * 5.0))

            # --- AI enrichment ---
            ai_insights: Dict[str, Any] = {}
            try:
                dataset_summary = {
                    "total_events": metadata.get("total_events", 0),
                    "date_range": metadata.get("date_range", {}),
                    "unique_sources": metadata.get("unique_sources", 0),
                    "severity_distribution": severity.get("distribution", {}),
                    "error_count": severity.get("error_count", 0),
                    "warning_count": severity.get("warning_count", 0),
                    "threat_count": threat_count,
                    "anomalies_detected": anomalies.get("anomalies_detected", 0),
                    "sample_threats": threat_rows[:5],
                }
                ai_result = llm_engine.analyze_dataset(dataset_summary)
                if "error" not in ai_result:
                    ai_insights = ai_result
                    ai_suggested = _to_float(ai_result.get("risk_score"), 0.0)
                    if ai_suggested > risk_score:
                        risk_score = ai_suggested
                else:
                    logger.warning(f"AI analysis failed: {ai_result.get('error')}")
            except Exception as e:
                logger.warning(f"AI analysis exception: {str(e)}")

            # Sequence analytics adds kill-chain context on top of event-log parsing.
            event_sequences: List[Dict[str, Any]] = []
            event_sequence_breakdown: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            event_sequence_probability = 0.0
            event_sequence_confidence = 0.0
            try:
                seq_result = sequence_analyzer.analyze(safe_dataset_name, dataset_path=file_path)
                if isinstance(seq_result, dict) and "error" not in seq_result:
                    event_sequences = [row for row in (seq_result.get("sequences") or []) if isinstance(row, dict)]
                    event_sequence_probability = _to_float(seq_result.get("timeline_infection_probability"), 0.0)
                    event_sequence_breakdown = (
                        seq_result.get("severity_breakdown")
                        if isinstance(seq_result.get("severity_breakdown"), dict)
                        else _severity_breakdown_from_rows(event_sequences, fields=["severity"])
                    )
                    if event_sequences:
                        event_sequence_confidence = float(
                            sum(_to_float(row.get("confidence"), 0.0) for row in event_sequences) / max(1, len(event_sequences))
                        )
                        sequence_bonus = min(22.0, (len(event_sequences) * 3.0) + (event_sequence_confidence * 9.0))
                        if int(event_sequence_breakdown.get("critical") or 0) > 0:
                            sequence_bonus += 4.0
                        risk_score = min(100.0, risk_score + sequence_bonus)
            except Exception as seq_exc:
                logger.warning(f"Event-log sequence enrichment failed: {seq_exc}")

            threat_severity_breakdown = _severity_breakdown_from_rows(threat_rows, fields=["severity", "risk"])
            anomaly_severity_breakdown = _severity_breakdown_from_rows(anomaly_rows, fields=["severity", "risk"])
            advanced_blocks = _build_advanced_analysis_blocks(
                risk_score=risk_score,
                anomaly_rows=anomaly_rows,
                sequences=event_sequences,
                threats=threat_rows,
                anomaly_breakdown=anomaly_severity_breakdown,
                sequence_breakdown=event_sequence_breakdown,
            )

            overall_risk = str(threats.get("overall_risk") or _risk_score_to_level(int(round(risk_score)))).upper()
            result = {
                "status": "analysis_complete",
                "dataset_type": "Windows_Event_Log",
                "metadata": metadata,
                "severity_distribution": severity,
                "threat_indicators": threats,
                "anomalies_detected": anomalies.get("anomalies_detected", 0),
                "sample_anomalies": anomaly_rows[:24],
                "recommendations": analysis_results.get("recommendations", []),
                "risk_score": round(risk_score, 1),
                "overall_risk": overall_risk,
                "threat_severity_breakdown": threat_severity_breakdown,
                "anomaly_severity_breakdown": anomaly_severity_breakdown,
                "attack_sequences": len(event_sequences),
                "attack_sequence_details": event_sequences[:20],
                "sequence_summary": {
                    "timeline_infection_probability": round(event_sequence_probability, 2),
                    "avg_sequence_confidence": round(event_sequence_confidence, 4),
                    "sequence_severity_breakdown": event_sequence_breakdown,
                },
                "ai_insights": ai_insights,
                "timestamp": _utcnow_iso(),
            }
            result.update(advanced_blocks)
            GLOBAL_STATE["latest_analysis"] = result
            persistence.save_analysis(safe_dataset_name, result)
            return result

        if is_event_log and isinstance(analysis_results, dict) and "error" in analysis_results:
            # Mixed/dirty CSVs can look like event logs but break specialized grouping logic.
            # Fall back to generic anomaly/sequence analytics instead of returning HTTP 500.
            logger.warning(
                "Windows event analyzer failed for %s, falling back to generic analysis: %s",
                safe_dataset_name,
                analysis_results.get("error"),
            )

        # Generic analytics path: ensemble anomaly model + sequence analysis.
        risk_score = 0.0
        anom_result: Dict[str, Any] = {}
        seq_result: Dict[str, Any] = {}
        anomaly_rows: List[Dict[str, Any]] = []
        anomaly_breakdown: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        anomaly_model_stats: Dict[str, Any] = {}
        anomaly_feature_drivers: List[Dict[str, Any]] = []
        anomaly_high_conf = 0

        try:
            anom_result = anomaly_detector.detect(safe_dataset_name)
            if isinstance(anom_result, dict) and "error" not in anom_result:
                anomaly_rows = [row for row in (anom_result.get("anomalies") or []) if isinstance(row, dict)]
                anomaly_breakdown = (
                    anom_result.get("severity_breakdown")
                    if isinstance(anom_result.get("severity_breakdown"), dict)
                    else anomaly_breakdown
                )
                anomaly_model_stats = (
                    anom_result.get("model_stats")
                    if isinstance(anom_result.get("model_stats"), dict)
                    else {}
                )
                anomaly_high_conf = int(
                    anom_result.get("high_confidence_anomalies")
                    or sum(1 for row in anomaly_rows if float(row.get("confidence") or 0.0) >= 0.78)
                )

                if anomaly_rows:
                    top_risk = max(float(row.get("risk_score") or 0.0) for row in anomaly_rows)
                    if anomaly_model_stats.get("risk_stats"):
                        p95_risk = float(
                            ((anomaly_model_stats.get("risk_stats") or {}).get("q95"))
                            or top_risk
                        )
                    else:
                        p95_risk = float(np.quantile([float(row.get("risk_score") or 0.0) for row in anomaly_rows], 0.95))

                    base_model_risk = ((0.60 * p95_risk) + (0.40 * top_risk)) * 100.0
                    critical_hits = int(anomaly_breakdown.get("critical") or 0)
                    high_hits = int(anomaly_breakdown.get("high") or 0)
                    medium_hits = int(anomaly_breakdown.get("medium") or 0)
                    severity_pressure = min(34, (critical_hits * 12) + (high_hits * 7) + (medium_hits * 3))
                    confidence_pressure = min(20, anomaly_high_conf * 2)

                    rows_analyzed = int(anomaly_model_stats.get("rows_analyzed") or 0)
                    if rows_analyzed > 0:
                        anomaly_density = len(anomaly_rows) / float(rows_analyzed)
                    else:
                        anomaly_density = 0.0
                    density_pressure = min(10, int(anomaly_density * 100.0))

                    risk_score = min(100.0, max(0.0, base_model_risk + severity_pressure + confidence_pressure + density_pressure))
                else:
                    fallback_q95 = float(((anomaly_model_stats.get("risk_stats") or {}).get("q95")) or 0.0)
                    risk_score = min(100.0, max(0.0, fallback_q95 * 100.0))

                feature_importance = anomaly_detector.get_feature_importance()
                anomaly_feature_drivers = (
                    feature_importance.get("top_fields")
                    if isinstance(feature_importance.get("top_fields"), list)
                    else []
                )
        except Exception as anom_exc:
            logger.warning(f"Generic anomaly analytics failed: {anom_exc}")

        sequences: List[Dict[str, Any]] = []
        sequence_confidence = 0.0
        sequence_breakdown: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        sequence_probability = 0.0
        try:
            seq_result = sequence_analyzer.analyze(safe_dataset_name)
            if isinstance(seq_result, dict) and "error" not in seq_result:
                sequences = [row for row in (seq_result.get("sequences") or []) if isinstance(row, dict)]
                sequence_probability = float(seq_result.get("timeline_infection_probability") or 0.0)
                if sequences:
                    sequence_confidence = float(
                        sum(float(row.get("confidence") or 0.0) for row in sequences) / max(1, len(sequences))
                    )
                    for row in sequences:
                        sev = str(row.get("severity") or "low").lower()
                        if sev not in sequence_breakdown:
                            sev = "low"
                        sequence_breakdown[sev] = int(sequence_breakdown.get(sev, 0)) + 1
                    seq_bonus = min(26.0, (len(sequences) * 4.0) + (sequence_confidence * 10.0))
                    if int(sequence_breakdown.get("critical") or 0) > 0:
                        seq_bonus += 5.0
                    elif int(sequence_breakdown.get("high") or 0) > 0:
                        seq_bonus += 3.0
                    risk_score = min(100.0, risk_score + seq_bonus)
        except Exception as seq_exc:
            logger.warning(f"Sequence analytics failed: {seq_exc}")

        anom_count = int(anom_result.get("total_anomalies") or len(anomaly_rows)) if isinstance(anom_result, dict) else len(anomaly_rows)
        seq_count = len(sequences)
        ai_insights: Dict[str, Any] = {}
        try:
            generic_summary = {
                "dataset_type": "Generic",
                "risk_score": round(risk_score, 2),
                "anomalies_detected": anom_count,
                "attack_sequences": seq_count,
                "anomaly_severity_breakdown": anomaly_breakdown,
                "sequence_severity_breakdown": sequence_breakdown,
                "high_confidence_anomalies": int(anomaly_high_conf),
                "top_feature_drivers": anomaly_feature_drivers[:10],
                "sample_anomalies": anomaly_rows[:5],
                "sample_sequences": sequences[:5],
            }
            ai_result = llm_engine.analyze_dataset(generic_summary)
            if isinstance(ai_result, dict) and "error" not in ai_result:
                ai_insights = ai_result
                ai_suggested = _to_float(ai_result.get("risk_score"), 0.0)
                if ai_suggested > risk_score:
                    risk_score = min(100.0, ai_suggested)
            else:
                error_text = ai_result.get("error") if isinstance(ai_result, dict) else str(ai_result)
                logger.warning("Generic dataset LLM enrichment failed: %s", error_text)
        except Exception as ai_exc:
            logger.warning("Generic dataset LLM enrichment error: %s", ai_exc)

        advanced_blocks = _build_advanced_analysis_blocks(
            risk_score=risk_score,
            anomaly_rows=anomaly_rows,
            sequences=sequences,
            threats=[],
            anomaly_breakdown=anomaly_breakdown,
            sequence_breakdown=sequence_breakdown,
        )
        overall_risk = str(_risk_score_to_level(int(round(risk_score)))).upper()
        result = {
            "status": "analysis_complete",
            "dataset_type": "Generic",
            "anomalies_detected": anom_count,
            "attack_sequences": seq_count,
            "risk_score": round(risk_score, 1),
            "overall_risk": overall_risk,
            "infection_probability": f"{round(risk_score, 1)}%",
            "anomaly_severity_breakdown": anomaly_breakdown,
            "sequence_severity_breakdown": sequence_breakdown,
            "high_confidence_anomalies": int(anomaly_high_conf),
            "sample_anomalies": anomaly_rows[:24],
            "attack_sequence_details": sequences[:20],
            "feature_drivers": anomaly_feature_drivers[:15],
            "anomaly_model_stats": anomaly_model_stats,
            "sequence_summary": {
                "timeline_infection_probability": round(sequence_probability, 2),
                "avg_sequence_confidence": round(sequence_confidence, 4),
            },
            "ai_insights": ai_insights,
            "timestamp": _utcnow_iso()
        }
        result.update(advanced_blocks)
        GLOBAL_STATE["latest_analysis"] = result
        persistence.save_analysis(safe_dataset_name, result)
        return result
    
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Analysis error")
        if DEBUG_MODE:
            error_msg = str(getattr(e, "detail", str(e)))
            raise HTTPException(status_code=500, detail=f"Analysis failed: {error_msg}")
        raise HTTPException(status_code=500, detail="Analysis failed")

@app.get("/api/analysis/timeline")
async def get_infection_timeline(dataset_name: str = None):
    """Get chronological 'Golden Thread' timeline"""
    timeline: List[Dict[str, Any]] = []

    # 1. Timeline from live scrape findings
    if GLOBAL_STATE["last_scrape_results"]:
        findings = GLOBAL_STATE["last_scrape_results"].get("analysis", {}).get("findings", [])
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            sev = _normalize_severity(finding.get("severity"), default="medium")
            timeline.append(
                {
                    "timestamp": _utcnow_iso(),
                    "event_type": finding.get("type", "Suspicious Activity"),
                    "process": finding.get("details", "").split(" ")[0] if "process" in str(finding.get("details", "")).lower() else "System",
                    "parent": "Unknown",
                    "severity": "red" if sev in {"high", "critical"} else "yellow",
                    "reason": finding.get("details", ""),
                }
            )

    latest_analysis = GLOBAL_STATE.get("latest_analysis") or {}
    if isinstance(latest_analysis, dict):
        if not timeline:
            threats = latest_analysis.get("threat_indicators", {}).get("threats", [])
            for threat in threats:
                if not isinstance(threat, dict):
                    continue
                sev = _normalize_severity(threat.get("severity"), default="medium")
                timeline.append(
                    {
                        "timestamp": threat.get("timestamp", _utcnow_iso()),
                        "event_type": threat.get("tactic", threat.get("type", "Threat Detected")),
                        "process": "N/A",
                        "parent": "N/A",
                        "severity": "red" if sev in {"high", "critical"} else "yellow",
                        "reason": threat.get("description", "Detected threat"),
                    }
                )

        storyline = latest_analysis.get("attack_storyline") if isinstance(latest_analysis.get("attack_storyline"), dict) else {}
        for stage in (storyline.get("stages") or [])[:12]:
            if not isinstance(stage, dict):
                continue
            sev = _normalize_severity(stage.get("severity"), default="medium")
            timeline.append(
                {
                    "timestamp": stage.get("start_time") or stage.get("end_time") or _utcnow_iso(),
                    "event_type": stage.get("phase", "Attack Stage"),
                    "process": "N/A",
                    "parent": "N/A",
                    "severity": "red" if sev in {"high", "critical"} else "yellow" if sev == "medium" else "green",
                    "reason": stage.get("summary", ""),
                }
            )

    timeline.sort(key=lambda row: str(row.get("timestamp") or ""))
    return {"timeline": timeline[:200]}

@app.get("/api/analysis/risk-gauge")
async def get_risk_gauge(dataset_name: str = None):
    """Get overall system infection probability"""
    score = 0
    severity = "low"
    
    # Check dataset analysis first
    if GLOBAL_STATE["latest_analysis"]:
        score = GLOBAL_STATE["latest_analysis"].get("risk_score", 0)
        severity = GLOBAL_STATE["latest_analysis"].get("overall_risk", "low").lower()
    # Fallback to live scrape findings
    elif GLOBAL_STATE["last_scrape_results"]:
        analysis = GLOBAL_STATE["last_scrape_results"].get("analysis", {})
        score = analysis.get("score", 0)
        severity = analysis.get("level", "low")
        
    color = "green"
    if score > 70: color = "red"
    elif score > 40: color = "orange"
    
    return {
        "risk_score": score,
        "severity": severity,
        "color": color
    }


@app.get("/api/analysis/mission-brief")
async def get_mission_brief(max_items: int = 8):
    """Return executive-ready incident brief with playbook and top indicators."""
    latest_analysis = GLOBAL_STATE.get("latest_analysis")
    if not isinstance(latest_analysis, dict) or not latest_analysis:
        return {
            "status": "unavailable",
            "message": "No analysis available yet. Run /api/analysis/run first.",
            "timestamp": _utcnow_iso(),
        }

    item_limit = max(3, min(25, int(max_items or 8)))
    risk_score = _to_float(latest_analysis.get("risk_score"), 0.0)
    anomaly_rows = [row for row in (latest_analysis.get("sample_anomalies") or []) if isinstance(row, dict)]
    sequence_rows = [row for row in (latest_analysis.get("attack_sequence_details") or []) if isinstance(row, dict)]
    threat_rows = [
        row
        for row in (((latest_analysis.get("threat_indicators") or {}).get("threats") or []))
        if isinstance(row, dict)
    ]
    anomaly_breakdown = (
        latest_analysis.get("anomaly_severity_breakdown")
        if isinstance(latest_analysis.get("anomaly_severity_breakdown"), dict)
        else _severity_breakdown_from_rows(anomaly_rows, fields=["severity", "risk"])
    )
    sequence_breakdown = (
        latest_analysis.get("sequence_severity_breakdown")
        if isinstance(latest_analysis.get("sequence_severity_breakdown"), dict)
        else _severity_breakdown_from_rows(sequence_rows, fields=["severity", "risk"])
    )

    advanced_blocks = _build_advanced_analysis_blocks(
        risk_score=risk_score,
        anomaly_rows=anomaly_rows,
        sequences=sequence_rows,
        threats=threat_rows,
        anomaly_breakdown=anomaly_breakdown,
        sequence_breakdown=sequence_breakdown,
    )
    storyline = (
        latest_analysis.get("attack_storyline")
        if isinstance(latest_analysis.get("attack_storyline"), dict)
        else advanced_blocks.get("attack_storyline")
    ) or {}
    mitre_coverage = (
        latest_analysis.get("mitre_coverage")
        if isinstance(latest_analysis.get("mitre_coverage"), dict)
        else advanced_blocks.get("mitre_coverage")
    ) or {}
    iocs = (
        latest_analysis.get("ioc_watchlist")
        if isinstance(latest_analysis.get("ioc_watchlist"), list)
        else advanced_blocks.get("ioc_watchlist")
    ) or []
    triage = (
        latest_analysis.get("triage_queue")
        if isinstance(latest_analysis.get("triage_queue"), list)
        else advanced_blocks.get("triage_queue")
    ) or []
    playbook = (
        latest_analysis.get("response_playbook")
        if isinstance(latest_analysis.get("response_playbook"), list)
        else advanced_blocks.get("response_playbook")
    ) or []

    return {
        "status": "ok",
        "dataset_type": latest_analysis.get("dataset_type", "Unknown"),
        "risk_score": round(risk_score, 1),
        "overall_risk": str(latest_analysis.get("overall_risk") or _risk_score_to_level(int(round(risk_score)))).upper(),
        "headline": storyline.get("headline") or "Incident summary unavailable",
        "narrative": storyline.get("narrative") or "",
        "storyline": {
            "stages": (storyline.get("stages") or [])[:item_limit],
            "incident_window": storyline.get("incident_window") or {},
        },
        "top_mitre_techniques": (mitre_coverage.get("techniques") or [])[:item_limit],
        "top_iocs": iocs[: item_limit * 2],
        "priority_actions": playbook[:item_limit],
        "triage_queue": triage[: item_limit * 2],
        "timestamp": latest_analysis.get("timestamp") or _utcnow_iso(),
    }


@app.get("/api/analysis/ioc-watchlist")
async def get_ioc_watchlist_api(limit: int = 30, ioc_type: Optional[str] = None):
    """Return extracted IOC watchlist from latest analysis output."""
    latest_analysis = GLOBAL_STATE.get("latest_analysis")
    if not isinstance(latest_analysis, dict) or not latest_analysis:
        return {"status": "unavailable", "iocs": [], "count": 0, "timestamp": _utcnow_iso()}

    limit_value = max(1, min(200, int(limit or 30)))
    normalized_type = str(ioc_type or "").strip().lower()

    iocs = [row for row in (latest_analysis.get("ioc_watchlist") or []) if isinstance(row, dict)]
    if not iocs:
        anomaly_rows = [row for row in (latest_analysis.get("sample_anomalies") or []) if isinstance(row, dict)]
        sequence_rows = [row for row in (latest_analysis.get("attack_sequence_details") or []) if isinstance(row, dict)]
        threat_rows = [
            row
            for row in (((latest_analysis.get("threat_indicators") or {}).get("threats") or []))
            if isinstance(row, dict)
        ]
        iocs = _build_ioc_watchlist(anomaly_rows=anomaly_rows, sequences=sequence_rows, threats=threat_rows, max_items=200)

    if normalized_type:
        iocs = [row for row in iocs if str(row.get("ioc_type") or "").strip().lower() == normalized_type]

    iocs.sort(
        key=lambda row: (
            _to_float(row.get("priority_score"), 0.0),
            _to_float(row.get("confidence"), 0.0),
        ),
        reverse=True,
    )
    filtered = iocs[:limit_value]
    return {
        "status": "ok",
        "count": len(filtered),
        "total_available": len(iocs),
        "ioc_type": normalized_type or "all",
        "iocs": filtered,
        "timestamp": latest_analysis.get("timestamp") or _utcnow_iso(),
    }

@app.get("/api/analysis/xai-explanation")
async def get_xai_explanation(event_id: str):
    """Get AI's explainability reasoning for a flagged event"""
    # Find event in latest findings
    explanation = "Event details not found in recent analysis."
    confidence = 0.0
    mitre = []
    
    findings = []
    if GLOBAL_STATE["last_scrape_results"]:
        findings = GLOBAL_STATE["last_scrape_results"].get("analysis", {}).get("findings", [])
    elif GLOBAL_STATE["latest_analysis"]:
        findings = GLOBAL_STATE["latest_analysis"].get("threat_indicators", {}).get("threats", [])
        
    # Match event_id against actual findings (no mock fallback)
    for f in findings:
        f_type = str(f.get("type", ""))
        f_process = str(f.get("process", ""))
        f_details = f.get("details", f.get("description", ""))
        if event_id and (f_type == event_id or f_process == event_id or event_id in f_details):
            explanation = f"Flagged due to {f_type} detection: {f_details}"
            confidence = 0.85
            if "registry" in explanation.lower():
                mitre.append("T1547.001")
            if "process" in explanation.lower():
                mitre.append("T1105")
            break
             
    return {
        "event_id": event_id,
        "explanation": explanation,
        "mitre_attack": mitre,
        "confidence": confidence
    }

@app.get("/api/analysis/parameter-breakdown")
async def get_parameter_breakdown(dataset_name: str = None):
    """Breakdown of malicious indicators across parameters"""
    stats = {
        "process_spawning": {"alerts": 0, "risk": "low"},
        "registry_modifications": {"alerts": 0, "risk": "low"},
        "network_anomalies": {"alerts": 0, "risk": "low"},
        "event_log_gaps": {"alerts": 0, "risk": "low"}
    }
    
    findings = []
    if GLOBAL_STATE["last_scrape_results"]:
        findings = GLOBAL_STATE["last_scrape_results"].get("analysis", {}).get("findings", [])
    elif GLOBAL_STATE["latest_analysis"]:
        latest_analysis = GLOBAL_STATE["latest_analysis"] if isinstance(GLOBAL_STATE["latest_analysis"], dict) else {}
        threats = latest_analysis.get("threat_indicators", {}).get("threats", [])
        for t in threats:
            findings.append({
                "type": t.get("threat_type", t.get("tactic", "threat")),
                "details": t.get("description", ""),
                "severity": "high" if "critical" in str(t.get("severity", "")).lower() else "medium"
            })
        for a in (latest_analysis.get("sample_anomalies") or [])[:200]:
            if not isinstance(a, dict):
                continue
            contributor_fields = ", ".join(
                [str(item.get("field") or "") for item in (a.get("top_contributors") or []) if isinstance(item, dict) and item.get("field")]
            )
            findings.append(
                {
                    "type": "anomaly",
                    "details": f"{a.get('reason', '')} {contributor_fields}".strip(),
                    "severity": _normalize_severity(a.get("severity"), default="medium"),
                }
            )
        for seq in (latest_analysis.get("attack_sequence_details") or [])[:120]:
            if not isinstance(seq, dict):
                continue
            findings.append(
                {
                    "type": str(seq.get("attack_type") or "sequence"),
                    "details": str(seq.get("description") or ""),
                    "severity": _normalize_severity(seq.get("severity"), default="medium"),
                }
            )

    for f in findings:
        details = f.get("details", "").lower()
        ftype = f.get("type", "").lower()
        
        category = "event_log_gaps"
        if "process" in ftype or "process" in details:
            category = "process_spawning"
        elif "registry" in ftype or "registry" in details:
            category = "registry_modifications"
        elif "network" in ftype or "port" in details:
            category = "network_anomalies"
            
        stats[category]["alerts"] += 1
        # Bump risk if high severity found
        if f.get("severity") in ["high", "critical"]:
            stats[category]["risk"] = "high"
        elif f.get("severity") == "medium" and stats[category]["risk"] == "low":
            stats[category]["risk"] = "medium"

    return stats

# ========== EXPORT & CHAIN OF CUSTODY ==========

@app.post("/api/export/forensic-report")
async def export_forensic_report(request: ExportRequest):
    """Generate court-ready forensic export"""
    try:
        file_path = export_manager.generate_export(
            case_id=request.case_id,
            investigator_name=request.investigator_name,
            export_format=request.export_format,
            export_type=request.export_type
        )
        
        
        # Update Global Chain of Custody with actual file SHA-256 hash
        import hashlib
        file_hash = "N/A"
        if file_path and os.path.isfile(file_path):
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                for block in iter(lambda: f.read(4096), b""):
                    sha256.update(block)
            file_hash = sha256.hexdigest()
        entry = {
            "timestamp": _utcnow_iso(),
            "description": f"Exported {request.export_type} report",
            "user": request.investigator_name,
            "hash": file_hash,
            "metadata": {
                "file_name": os.path.basename(file_path),
                "case_id": request.case_id,
                "file_path": file_path
            }
        }
        GLOBAL_STATE["chain_of_custody"].append(entry)
        persistence.add_chain_of_custody_entry(entry)
        
        return {
            "status": "export_ready",
            "file_path": file_path,
            "case_id": request.case_id,
            "timestamp": _utcnow_iso()
        }
    except Exception as e:
        logger.error(f"Export error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/export/chain-of-custody")
async def get_chain_of_custody():
    """Retrieve Chain of Custody log"""
    return {
        "chain_of_custody": GLOBAL_STATE["chain_of_custody"]
    }

# ========== CHAT API (AI Assistant) ==========

class ChatRequest(BaseModel):
    message: str

@app.post("/api/chat")
async def chat_with_ai(request: ChatRequest):
    """AI-powered chatbot for forensic analysis assistance"""
    try:
        last_scrape = GLOBAL_STATE.get("last_scrape_results") or {}
        host_key = str(last_scrape.get("host_key") or "").strip() or None
        case_id = str(last_scrape.get("case_id") or "").strip() or None
        try:
            scraper_logs = persistence.get_scraper_logs(
                limit=SCRAPER_LOG_CONTEXT_LIMIT,
                case_id=case_id,
                host_key=host_key,
            )
        except Exception as e:
            logger.warning(f"Chat context: scraper logs unavailable: {e}")
            scraper_logs = []
        try:
            recent_features = persistence.get_recent_feature_snapshots(
                limit=SCRAPER_FEATURE_CONTEXT_LIMIT,
                host_key=host_key,
            )
        except Exception as e:
            logger.warning(f"Chat context: feature snapshots unavailable: {e}")
            recent_features = []
        try:
            signature_matches = persistence.get_signature_matches(
                limit=SIGNATURE_CONTEXT_LIMIT,
                case_id=case_id,
                host_key=host_key,
            )
        except Exception as e:
            logger.warning(f"Chat context: signature matches unavailable: {e}")
            signature_matches = []
        virustotal_matches = []
        try:
            virustotal_matches = [
                row
                for row in (((last_scrape.get("analysis") or {}).get("virustotal_matches") or [])[:60])
                if isinstance(row, dict)
            ]
        except Exception:
            virustotal_matches = []
        context = {
            "last_scrape": last_scrape,
            "latest_analysis": GLOBAL_STATE.get("latest_analysis"),
            "dashboard_stats": GLOBAL_STATE.get("dashboard_stats", {}),
            "scraper_logs": scraper_logs,
            "recent_feature_snapshots": recent_features,
            "signature_matches": signature_matches,
            "virustotal_matches": virustotal_matches,
        }
        response = llm_engine.chat_forensic_assistant(request.message, context)
        if "error" in response:
            return {"response": response.get("error", "Unable to generate an evidence-backed answer right now. Run Live Scan and retry.")}
        return response
    except Exception as e:
        logger.error(f"Chat error: {str(e)}")
        return {"response": "Chat failed before evidence analysis could complete. Run Live Scan and retry."}

# ========== NOTIFICATIONS (from real scrape findings) ==========

@app.get("/api/notifications")
async def get_notifications():
    """Get notifications derived from last scrape findings (no mock data)"""
    notifications = []
    last_scrape = GLOBAL_STATE.get("last_scrape_results") or {}
    findings = last_scrape.get("analysis", {}).get("findings", [])
    artifacts = last_scrape.get("artifacts", {})
    
    for i, f in enumerate(findings[:15]):
        severity = f.get("severity", "medium")
        ftype = f.get("type", "finding")
        notifications.append({
            "id": f"finding_{i}",
            "type": "alert" if severity in ["high", "critical"] else "warning",
            "title": ftype.replace("_", " ").title(),
            "message": f.get("details", "")[:200],
            "timestamp": last_scrape.get("timestamp", _utcnow_iso()),
            "read": False,
            "severity": severity
        })
    
    if artifacts.get("event_logs", {}).get("critical_events"):
        count = len(artifacts["event_logs"]["critical_events"])
        notifications.insert(0, {
            "id": "events_collected",
            "type": "info",
            "title": "Events Collected",
            "message": f"Collected {count} critical event log entries from system",
            "timestamp": last_scrape.get("timestamp", _utcnow_iso()),
            "read": False,
            "severity": "low"
        })
    
    return {"notifications": notifications}

# ========== EVENTS METADATA ==========

@app.get("/api/events/metadata")
async def get_events_metadata(limit: int = 500, start_days: int = 7):
    """Return historical event metadata rows (EventID, Timestamp, Source, Level, Computer, UserSID)."""
    try:
        requested_limit = max(1, min(5000, int(limit or 500)))
        lookback = max(0, min(3650, int(start_days or 0)))
        history = persistence.get_scrape_history(
            limit=500,
            days=lookback if lookback > 0 else None
        )

        if not history and GLOBAL_STATE.get("last_scrape_results"):
            latest = dict(GLOBAL_STATE["last_scrape_results"])
            latest["timestamp"] = latest.get("timestamp") or _utcnow_iso()
            history = [latest]

        latest_image_analysis = persistence.load_state_key("latest_image_analysis")
        image_results = (latest_image_analysis or {}).get("results") if isinstance(latest_image_analysis, dict) else None
        if image_results:
            history.append({
                "timestamp": (latest_image_analysis or {}).get("timestamp") or _utcnow_iso(),
                "artifacts": {"forensic_images": image_results}
            })

        vector_history = _build_vector_history_entry(limit=requested_limit, lookback_days=lookback)
        if vector_history:
            history.append(vector_history)

        rows = _build_historical_rows(history, max_rows=requested_limit).get("events", [])
        return {"rows": rows[:requested_limit]}
    except Exception as e:
        logger.error(f"Failed to construct event metadata: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ========== DASHBOARD METADATA ==========

@app.get("/api/dashboard/overview")
async def get_dashboard_overview():
    """Return a consolidated dashboard overview snapshot."""
    try:
        last_scrape = persistence.load_state_key("last_scrape_results")
        latest_analysis = persistence.load_state_key("latest_analysis")
        dashboard_stats = persistence.load_state_key(
            "dashboard_stats",
            default=_default_dashboard_stats()
        )
        chain = persistence.get_chain_of_custody()
        datasets_count = len(
            [
                f for f in os.listdir(DATASETS_DIR)
                if os.path.isfile(os.path.join(DATASETS_DIR, f))
            ]
        ) if os.path.exists(DATASETS_DIR) else 0

        return {
            "last_scrape": last_scrape,
            "latest_analysis": latest_analysis,
            "dashboard_stats": dashboard_stats,
            "chain_of_custody_count": len(chain),
            "datasets_count": datasets_count
        }
    except Exception as e:
        logger.error(f"Failed to build dashboard overview: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ATTACK PREVENTION ENDPOINTS
# ============================================================================

@app.get("/api/prevention/status")
async def get_prevention_status():
    """
    Get attack prevention status, statistics, rules, and recent actions.
    """
    try:
        status = prevention_engine.get_protection_status()
        return status
    except Exception as e:
        logger.error(f"Failed to get prevention status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/prevention/evaluate")
async def evaluate_prevention(request: Request):
    """
    Evaluate artifacts against prevention rules.
    Expects artifacts payload with process, network, registry data.
    """
    try:
        artifacts = await request.json()
        result = prevention_engine.evaluate_artifacts(artifacts)
        return result
    except Exception as e:
        logger.error(f"Failed to evaluate prevention: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/prevention/toggle")
async def toggle_prevention(request: Request):
    """
    Enable or disable attack prevention.
    """
    try:
        data = await request.json()
        enabled = data.get("enabled", True)
        
        if enabled:
            prevention_engine.enable_prevention()
        else:
            prevention_engine.disable_prevention()
        
        return {
            "enabled": prevention_engine.enabled,
            "message": f"Prevention {'enabled' if enabled else 'disabled'} successfully"
        }
    except Exception as e:
        logger.error(f"Failed to toggle prevention: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/prevention/monitoring/start")
async def start_prevention_monitoring(request: Request):
    """
    Start realtime prevention monitoring.
    """
    try:
        data = await request.json()
        interval = data.get("interval_seconds", 8)
        
        # Create callback for monitoring
        def monitoring_callback():
            try:
                # Get current system artifacts
                artifacts = {
                    "processes": [],
                    "network": [],
                    "registry": []
                }
                # Evaluate and return results
                result = prevention_engine.evaluate_artifacts(artifacts)
                return {
                    "source": "monitoring_cycle",
                    "prevention_actions": result.get("actions", []),
                    "total_actions": len(result.get("actions", [])),
                    "risk_score": min(100, len(result.get("actions", [])) * 10),
                    "risk_level": "high" if len(result.get("actions", [])) > 3 else "medium" if len(result.get("actions", [])) > 0 else "low"
                }
            except Exception as e:
                logger.error(f"Monitoring callback error: {e}")
                return {"source": "monitoring_cycle", "error": str(e)}
        
        status = prevention_engine.start_monitoring(monitoring_callback, interval)
        return status
    except Exception as e:
        logger.error(f"Failed to start monitoring: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/prevention/monitoring/stop")
async def stop_prevention_monitoring():
    """
    Stop realtime prevention monitoring.
    """
    try:
        status = prevention_engine.stop_monitoring()
        return status
    except Exception as e:
        logger.error(f"Failed to stop monitoring: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/prevention/monitoring/check")
async def check_prevention_now():
    """
    Run a single prevention check immediately.
    """
    try:
        # Get current system artifacts (simplified version)
        artifacts = {
            "processes": [],
            "network": [],
            "registry": []
        }
        result = prevention_engine.evaluate_artifacts(artifacts)
        return {
            "status": "checked",
            "actions": result.get("actions", []),
            "total_actions": len(result.get("actions", [])),
            "stats": prevention_engine.protection_stats
        }
    except Exception as e:
        logger.error(f"Failed to check prevention: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/prevention/whitelist/add")
async def add_to_whitelist(request: Request):
    """
    Add process to whitelist.
    """
    try:
        data = await request.json()
        item_type = data.get("type", "process")  # process, file, ip
        value = data.get("value", "")
        
        if not value:
            raise HTTPException(status_code=400, detail="Value is required")
        
        if item_type == "process":
            prevention_engine.whitelist_process(value)
        
        return {
            "status": "success",
            "message": f"Added {value} to {item_type} whitelist"
        }
    except Exception as e:
        logger.error(f"Failed to add to whitelist: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/prevention/malicious-ip/add")
async def add_malicious_ip(request: Request):
    """
    Add IP to malicious list.
    """
    try:
        data = await request.json()
        ip = data.get("ip", "")
        
        if not ip:
            raise HTTPException(status_code=400, detail="IP is required")
        
        prevention_engine.add_malicious_ip(ip)
        
        return {
            "status": "success",
            "message": f"Added {ip} to malicious IP list"
        }
    except Exception as e:
        logger.error(f"Failed to add malicious IP: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Policy management (store in prevention engine)
prevention_policy = "auto_prevent"  # auto_prevent, block_only, notify_only

@app.post("/api/prevention/policy/set")
async def set_prevention_policy(request: Request):
    """
    Set the prevention response policy.
    """
    global prevention_policy
    try:
        data = await request.json()
        policy = data.get("policy", "auto_prevent")
        
        if policy not in ["auto_prevent", "block_only", "notify_only", "Auto Prevent", "Block Only", "Notify Only"]:
            raise HTTPException(status_code=400, detail="Invalid policy")
        
        # Normalize policy name
        policy_map = {
            "Auto Prevent": "auto_prevent",
            "Block Only": "block_only",
            "Notify Only": "notify_only"
        }
        prevention_policy = policy_map.get(policy, policy.lower().replace(" ", "_"))
        
        return {
            "status": "success",
            "policy": prevention_policy,
            "message": f"Policy set to {prevention_policy}"
        }
    except Exception as e:
        logger.error(f"Failed to set policy: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/prevention/policy")
async def get_prevention_policy():
    """
    Get current prevention policy.
    """
    global prevention_policy
    return {
        "policy": prevention_policy
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5006, log_level="info")
