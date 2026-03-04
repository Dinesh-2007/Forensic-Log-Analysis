"""VirusTotal API client for IOC enrichment during forensic analysis."""

from __future__ import annotations

import base64
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, Tuple
from urllib.parse import urlparse

import requests

logger = logging.getLogger("ai_engine")


class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3"
    SUPPORTED_IOC_TYPES = {"ip", "file", "hash", "domain", "url"}

    def __init__(self, api_key: str, timeout: int = 12):
        self.api_key = str(api_key or "").strip()
        self.timeout = max(3, min(30, int(timeout or 12)))

    def configured(self) -> bool:
        return bool(self.api_key)

    def _headers(self) -> Dict[str, str]:
        return {
            "x-apikey": self.api_key,
            "accept": "application/json",
        }

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _normalize_domain(raw_domain: str) -> str:
        domain_txt = str(raw_domain or "").strip().lower()
        if not domain_txt:
            return ""

        if "://" in domain_txt:
            parsed = urlparse(domain_txt)
            domain_txt = str(parsed.hostname or "").strip().lower()

        if ":" in domain_txt and domain_txt.count(":") == 1:
            left, right = domain_txt.rsplit(":", 1)
            if right.isdigit():
                domain_txt = left

        return domain_txt.strip().strip(".")

    @staticmethod
    def _normalize_url(raw_url: str) -> Tuple[str, str]:
        value = str(raw_url or "").strip()
        if not value:
            return "", ""

        # Allow direct VirusTotal URL IDs in manual lookups.
        if re.fullmatch(r"[A-Za-z0-9_-]{16,}", value):
            return value, value

        parsed = urlparse(value)
        normalized = value
        if not parsed.scheme or not parsed.netloc:
            normalized = f"http://{value.lstrip('/')}"
            parsed = urlparse(normalized)
            if not parsed.netloc:
                return value, value

        url_id = base64.urlsafe_b64encode(normalized.encode("utf-8")).decode("ascii").rstrip("=")
        return normalized, url_id

    def _resolve_lookup(self, ioc_type: str, ioc_value: str) -> Tuple[str, str, str]:
        ioc_t = str(ioc_type or "").strip().lower()
        ioc_v = str(ioc_value or "").strip()

        if ioc_t == "ip":
            return ioc_t, ioc_v, f"/ip_addresses/{ioc_v}"

        if ioc_t in {"file", "hash"}:
            normalized = ioc_v.lower()
            return "file", normalized, f"/files/{normalized}"

        if ioc_t == "domain":
            normalized = self._normalize_domain(ioc_v)
            if not normalized:
                return ioc_t, ioc_v, ""
            return ioc_t, normalized, f"/domains/{normalized}"

        if ioc_t == "url":
            normalized, url_id = self._normalize_url(ioc_v)
            if not url_id:
                return ioc_t, ioc_v, ""
            return ioc_t, normalized, f"/urls/{url_id}"

        return ioc_t, ioc_v, ""

    def lookup(self, ioc_type: str, ioc_value: str) -> Dict[str, Any]:
        """Lookup a single IOC by type (ip, file/hash, domain, url)."""
        ioc_t = str(ioc_type or "").strip().lower()
        ioc_v = str(ioc_value or "").strip()
        if not self.api_key:
            return {"success": False, "error": "VirusTotal API key not configured"}
        if not ioc_v:
            return {"success": False, "error": "IOC value is empty"}
        if ioc_t not in self.SUPPORTED_IOC_TYPES:
            return {"success": False, "error": f"Unsupported IOC type: {ioc_t}"}

        normalized_type, normalized_value, endpoint = self._resolve_lookup(ioc_t, ioc_v)
        if not endpoint:
            return {
                "success": False,
                "error": f"Invalid IOC value for type '{normalized_type}': {ioc_v}",
            }

        try:
            response = requests.get(
                f"{self.BASE_URL}{endpoint}",
                headers=self._headers(),
                timeout=self.timeout,
            )
        except Exception as exc:
            return {"success": False, "error": f"VirusTotal request failed: {exc}"}

        if response.status_code == 404:
            return {
                "success": True,
                "result": self._empty_result(normalized_type, normalized_value, "not_found"),
                "note": "IOC not found in VirusTotal dataset",
            }

        if response.status_code == 429:
            return {"success": False, "error": "VirusTotal rate limit reached (free tier)"}
        if response.status_code in {401, 403}:
            return {"success": False, "error": "VirusTotal API key rejected"}
        if response.status_code != 200:
            msg = response.text[:220] if response.text else "unknown error"
            return {"success": False, "error": f"VirusTotal error {response.status_code}: {msg}"}

        try:
            payload = response.json()
        except Exception:
            return {"success": False, "error": "VirusTotal returned invalid JSON"}

        return {"success": True, "result": self._parse_result(normalized_type, normalized_value, payload)}

    def _empty_result(self, ioc_type: str, ioc_value: str, source: str = "virustotal") -> Dict[str, Any]:
        return {
            "ioc_type": ioc_type,
            "ioc_value": ioc_value,
            "malicious_count": 0,
            "suspicious_count": 0,
            "harmless_count": 0,
            "undetected_count": 0,
            "severity": "low",
            "summary": f"VirusTotal has no detections for {ioc_type}:{ioc_value}",
            "source": source,
            "result": {},
            "looked_up_at": self._now_iso(),
        }

    def _parse_result(self, ioc_type: str, ioc_value: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = payload.get("data") if isinstance(payload, dict) else {}
        attrs = data.get("attributes") if isinstance(data, dict) else {}
        if not isinstance(attrs, dict):
            attrs = {}

        stats = attrs.get("last_analysis_stats")
        if not isinstance(stats, dict):
            stats = {}

        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)

        severity = "low"
        if malicious >= 15:
            severity = "critical"
        elif malicious >= 5:
            severity = "high"
        elif malicious > 0 or suspicious >= 3:
            severity = "medium"
        elif suspicious > 0:
            severity = "low"

        summary = (
            f"VirusTotal {ioc_type}:{ioc_value} detections "
            f"malicious={malicious}, suspicious={suspicious}, harmless={harmless}, undetected={undetected}"
        )

        return {
            "ioc_type": ioc_type,
            "ioc_value": ioc_value,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "harmless_count": harmless,
            "undetected_count": undetected,
            "severity": severity,
            "summary": summary,
            "source": "virustotal",
            "result": payload,
            "looked_up_at": self._now_iso(),
        }
