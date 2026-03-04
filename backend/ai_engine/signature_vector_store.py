"""Signature vector store for similarity-based signature matching over host artifacts."""

from __future__ import annotations

import json
import ipaddress
import logging
import os
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer

import persistence

logger = logging.getLogger("ai_engine")


_SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class SignatureVectorStore:
    def __init__(self, n_features: int = 1536):
        self.n_features = max(128, int(n_features or 1536))
        self.max_search_rows = max(1000, min(50000, int(os.getenv("SIGNATURE_VECTOR_MAX_SEARCH_ROWS", "20000"))))
        self.vectorizer = HashingVectorizer(
            n_features=self.n_features,
            alternate_sign=False,
            norm=None,
            lowercase=True,
            token_pattern=r"(?u)\b[\w\-.:/\\]{2,}\b",
        )
        self._search_cache: Dict[str, Dict[str, Any]] = {}
        self.default_signatures_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "default_signatures.json",
        )

    def bootstrap_default_signatures(self, force: bool = False) -> int:
        """Load and index built-in signatures into persistent vector store."""
        signatures = self._load_default_signatures()
        if not signatures:
            return 0

        existing = persistence.get_signature_vectors(limit=1)
        if existing and not force:
            return 0

        rows: List[Dict[str, Any]] = []
        for sig in signatures:
            text = self._signature_text(sig)
            embedding = self._embed_text(text)
            rows.append(
                {
                    "signature_id": str(sig.get("id") or ""),
                    "signature_type": str(sig.get("type") or "global").lower(),
                    "title": str(sig.get("title") or ""),
                    "description": str(sig.get("description") or ""),
                    "severity": str(sig.get("severity") or "medium").lower(),
                    "tags": sig.get("tags") or [],
                    "source": "builtin_signature_pack_v1",
                    "payload": sig,
                    "embedding": embedding.tolist(),
                }
            )

        changed = persistence.upsert_signature_vectors(rows)
        if changed:
            self._search_cache.clear()
        return changed

    def list_signatures(self, limit: int = 1000, signature_type: Optional[str] = None) -> List[Dict[str, Any]]:
        return persistence.get_signature_vectors(limit=limit, signature_type=signature_type)

    def search(
        self,
        query_text: str,
        top_k: int = 8,
        min_score: float = 0.18,
        signature_type: Optional[str] = None,
        include_global: bool = True,
    ) -> List[Dict[str, Any]]:
        """Search signature vectors by cosine similarity."""
        text = str(query_text or "").strip()
        if not text:
            return []

        query_vec = self._embed_text(text)
        if not np.any(query_vec):
            return []

        required_type = str(signature_type or "").strip().lower() or None
        cache = self._get_search_cache(signature_type=required_type, include_global=include_global)
        matrix = cache.get("matrix")
        metadata = cache.get("metadata")
        if not isinstance(matrix, np.ndarray) or matrix.size == 0:
            return []
        if not isinstance(metadata, list) or not metadata:
            return []

        scores = matrix @ query_vec
        if scores.size == 0:
            return []

        min_score_threshold = float(min_score)
        candidate_idx = np.where(scores >= min_score_threshold)[0]
        if candidate_idx.size == 0:
            return []

        order = np.argsort(scores[candidate_idx])[::-1]
        # Keep a wider candidate pool for stable severity tie-breaking before final top_k cut.
        max_candidates = max(int(top_k or 8) * 8, 24)
        ordered_idx = candidate_idx[order][:max_candidates]

        scored: List[Dict[str, Any]] = []
        for idx in ordered_idx.tolist():
            row = metadata[idx] if idx < len(metadata) else {}
            row_type = str(row.get("signature_type") or "global").lower()
            score = float(scores[idx])
            scored.append(
                {
                    "signature_id": str(row.get("signature_id") or ""),
                    "signature_type": row_type,
                    "title": str(row.get("title") or ""),
                    "description": str(row.get("description") or ""),
                    "severity": str(row.get("severity") or "medium").lower(),
                    "score": round(score, 4),
                    "tags": row.get("tags") if isinstance(row.get("tags"), list) else [],
                    "source": str(row.get("source") or ""),
                    "payload": row.get("payload") if isinstance(row.get("payload"), dict) else {},
                }
            )

        scored.sort(
            key=lambda item: (
                float(item.get("score") or 0.0),
                _SEVERITY_RANK.get(str(item.get("severity") or "medium").lower(), 2),
            ),
            reverse=True,
        )
        return scored[: max(1, int(top_k or 8))]

    def analyze_artifacts(
        self,
        artifacts: Dict[str, Any],
        top_k: int = 3,
        min_score: float = 0.2,
    ) -> List[Dict[str, Any]]:
        """Match live artifacts against known signatures and return evidence-linked hits."""
        candidates = self._artifact_candidates(artifacts)
        if not candidates:
            return []

        by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
        score_floor = max(0.2, float(min_score))
        type_floor = {
            "process": max(score_floor, 0.34),
            "registry": max(score_floor, 0.32),
            "network": max(score_floor, 0.36),
            "event": max(score_floor, 0.34),
            "global": max(score_floor, 0.45),
        }
        for candidate in candidates:
            query = str(candidate.get("text") or "")
            artifact_type = str(candidate.get("artifact_type") or "global")
            floor = type_floor.get(artifact_type, max(score_floor, 0.35))
            hits = self.search(
                query_text=query,
                top_k=max(1, min(6, int(top_k or 3))),
                min_score=floor,
                signature_type=artifact_type,
                include_global=False,
            )
            for hit in hits:
                sig_id = str(hit.get("signature_id") or "")
                evidence_ref = str(candidate.get("evidence_ref") or "")
                if not evidence_ref:
                    continue
                key = (sig_id, evidence_ref)
                existing = by_key.get(key)
                score = float(hit.get("score") or 0.0)
                payload = hit.get("payload") if isinstance(hit.get("payload"), dict) else {}
                indicators = payload.get("indicators") if isinstance(payload.get("indicators"), list) else []
                indicator_hits = self._count_indicator_hits(candidate, indicators)
                base_severity = str(hit.get("severity") or "medium").lower()
                if indicator_hits <= 0 and score < 0.68:
                    continue
                if indicator_hits <= 0 and base_severity != "critical" and score < 0.74:
                    continue

                out = {
                    "type": "signature_match",
                    "rule_id": "SIGVEC_MATCH",
                    "module": "signature",
                    "signature_id": sig_id,
                    "signature_title": str(hit.get("title") or ""),
                    "artifact_type": artifact_type,
                    "severity": self._resolved_severity(str(hit.get("severity") or "medium"), score),
                    "score": round(score, 4),
                    "details": (
                        f"Signature '{str(hit.get('title') or sig_id)}' matched {artifact_type} evidence "
                        f"(score={round(score, 3)})"
                    ),
                    "evidence_ref": evidence_ref,
                    "evidence": candidate.get("evidence") if isinstance(candidate.get("evidence"), dict) else {},
                    "metadata": {
                        "signature_source": hit.get("source"),
                        "signature_tags": hit.get("tags") or [],
                        "indicator_hits": int(indicator_hits),
                    },
                }

                if (existing is None) or (score > float(existing.get("score") or 0.0)):
                    by_key[key] = out

        matches = list(by_key.values())
        matches.sort(
            key=lambda item: (
                _SEVERITY_RANK.get(str(item.get("severity") or "medium").lower(), 2),
                float(item.get("score") or 0.0),
            ),
            reverse=True,
        )
        # Limit noisy over-reporting: cap per-signature and total output.
        per_signature_cap = 4
        total_cap = 60
        accepted: List[Dict[str, Any]] = []
        per_sig_count: Dict[str, int] = {}
        for row in matches:
            sig_id = str(row.get("signature_id") or "")
            count = int(per_sig_count.get(sig_id) or 0)
            if count >= per_signature_cap:
                continue
            per_sig_count[sig_id] = count + 1
            accepted.append(row)
            if len(accepted) >= total_cap:
                break
        return accepted

    # ----------------------------
    # Internal helpers
    # ----------------------------
    def _load_default_signatures(self) -> List[Dict[str, Any]]:
        try:
            with open(self.default_signatures_path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
            if not isinstance(payload, list):
                return []
            return [row for row in payload if isinstance(row, dict)]
        except Exception as exc:
            logger.warning("Failed to load default signatures: %s", exc)
            return []

    def _signature_text(self, sig: Dict[str, Any]) -> str:
        tags = sig.get("tags") if isinstance(sig.get("tags"), list) else []
        indicators = sig.get("indicators") if isinstance(sig.get("indicators"), list) else []
        pieces = [
            str(sig.get("id") or ""),
            str(sig.get("type") or ""),
            str(sig.get("title") or ""),
            str(sig.get("description") or ""),
            " ".join(str(x) for x in tags),
            " ".join(str(x) for x in indicators),
        ]
        return " ".join([p for p in pieces if p]).strip()

    def _embed_text(self, text: str) -> np.ndarray:
        vec = self.vectorizer.transform([str(text or "")]).toarray()[0].astype(np.float32)
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec = vec / norm
        return vec

    def _search_cache_key(self, signature_type: Optional[str], include_global: bool) -> str:
        return f"{str(signature_type or '').strip().lower()}|{1 if include_global else 0}"

    def _get_search_cache(self, signature_type: Optional[str], include_global: bool) -> Dict[str, Any]:
        required_type = str(signature_type or "").strip().lower() or None
        cache_key = self._search_cache_key(required_type, include_global)
        stats = persistence.get_signature_vector_collection_stats(
            signature_type=required_type,
            include_global=include_global,
        )
        db_cache_key = str(stats.get("cache_key") or "")
        cached = self._search_cache.get(cache_key)
        if cached and str(cached.get("db_cache_key") or "") == db_cache_key:
            return cached

        rows = persistence.get_signature_vectors_for_search(
            limit=self.max_search_rows,
            signature_type=required_type,
            include_global=include_global,
        )

        matrix_rows: List[np.ndarray] = []
        metadata: List[Dict[str, Any]] = []
        for row in rows:
            emb = row.get("embedding") if isinstance(row, dict) else []
            vec = self._coerce_embedding(emb)
            if vec is None:
                continue
            matrix_rows.append(vec)
            metadata.append(
                {
                    "signature_id": str(row.get("signature_id") or ""),
                    "signature_type": str(row.get("signature_type") or "global").lower(),
                    "title": str(row.get("title") or ""),
                    "description": str(row.get("description") or ""),
                    "severity": str(row.get("severity") or "medium").lower(),
                    "tags": row.get("tags") if isinstance(row.get("tags"), list) else [],
                    "source": str(row.get("source") or ""),
                    "payload": row.get("payload") if isinstance(row.get("payload"), dict) else {},
                }
            )

        if matrix_rows:
            matrix = np.vstack(matrix_rows).astype(np.float32, copy=False)
        else:
            matrix = np.zeros((0, self.n_features), dtype=np.float32)

        built = {
            "db_cache_key": db_cache_key,
            "matrix": matrix,
            "metadata": metadata,
        }
        self._search_cache[cache_key] = built
        return built

    def _coerce_embedding(self, raw_embedding: Any) -> Optional[np.ndarray]:
        if not isinstance(raw_embedding, list) or not raw_embedding:
            return None
        try:
            vec = np.asarray(raw_embedding, dtype=np.float32)
        except Exception:
            return None
        if vec.ndim != 1 or vec.size <= 0:
            return None
        if vec.size > self.n_features:
            vec = vec[: self.n_features]
        elif vec.size < self.n_features:
            vec = np.pad(vec, (0, self.n_features - vec.size), mode="constant")
        norm = float(np.linalg.norm(vec))
        if norm <= 0.0:
            return None
        return (vec / norm).astype(np.float32, copy=False)

    def _resolved_severity(self, base: str, score: float) -> str:
        sev = str(base or "medium").lower()
        if score >= 0.78 and sev in {"medium", "high"}:
            return "critical" if sev == "high" else "high"
        if score >= 0.62 and sev == "medium":
            return "high"
        if sev not in {"low", "medium", "high", "critical"}:
            return "medium"
        return sev

    def _flatten_processes(self, roots: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []

        def walk(nodes: List[Dict[str, Any]]) -> None:
            for node in nodes or []:
                if isinstance(node, dict):
                    rows.append(node)
                    walk(node.get("children") or [])

        walk(roots)
        return rows

    def _artifact_candidates(self, artifacts: Dict[str, Any]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []

        processes = self._flatten_processes(((artifacts.get("processes") or {}).get("root_processes") or []))
        for proc in processes[:4000]:
            pid = proc.get("pid")
            name = str(proc.get("name") or "")
            exe = str(proc.get("exe") or "")
            cmd = str(proc.get("cmdline") or "")
            flags = proc.get("forensic_flags") if isinstance(proc.get("forensic_flags"), list) else []
            joined = f"{name} {exe} {cmd}".lower()
            interesting_terms = [
                "powershell",
                "cmd.exe",
                "wscript",
                "cscript",
                "mshta",
                "rundll32",
                "regsvr32",
                "certutil",
                "mimikatz",
                "-enc",
                "frombase64string",
                "invoke-expression",
                "apache2",
                "nginx",
                "httpd",
                "php-fpm",
                "bash",
                "/bin/sh",
            ]
            non_standard_path = any(token in exe.lower() for token in ["\\appdata\\", "\\temp\\", "/tmp/", "/dev/shm/"])
            if not (flags or non_standard_path or any(token in joined for token in interesting_terms)):
                continue
            text = f"process {name} exe {exe} cmdline {cmd} flags {' '.join(str(x) for x in flags)}".strip()
            if not text:
                continue
            out.append(
                {
                    "artifact_type": "process",
                    "text": text,
                    "evidence_ref": f"pid:{pid}" if pid else "",
                    "evidence": {
                        "pid": pid,
                        "name": name,
                        "exe": exe,
                        "cmdline": cmd[:220],
                        "flags": flags,
                    },
                }
            )

        for conn in ((artifacts.get("network") or {}).get("connections") or [])[:5000]:
            remote_ip = str(conn.get("remote_ip") or conn.get("remote_addr") or "")
            remote_port = conn.get("remote_port")
            local_ip = str(conn.get("local_ip") or conn.get("local_addr") or "")
            proc = str(conn.get("process_name") or "")
            protocol = str(conn.get("protocol") or "")
            flags = conn.get("forensic_flags") if isinstance(conn.get("forensic_flags"), list) else []
            remote_port_int = self._safe_int(remote_port)
            suspicious_network = (
                bool(flags)
                or (remote_ip and (not self._is_private_or_loopback_ip(remote_ip)))
                or remote_port_int in {4444, 5555, 6666, 31337, 23}
                or (remote_port_int > 50000 and remote_port_int > 0)
            )
            if not suspicious_network:
                continue
            text = (
                f"network process {proc} protocol {protocol} local {local_ip} "
                f"remote {remote_ip}:{remote_port} flags {' '.join(str(x) for x in flags)}"
            ).strip()
            if not text:
                continue
            out.append(
                {
                    "artifact_type": "network",
                    "text": text,
                    "evidence_ref": f"{remote_ip}:{remote_port}" if remote_ip else "",
                    "evidence": {
                        "process_name": proc,
                        "remote_ip": remote_ip,
                        "remote_port": remote_port,
                        "protocol": protocol,
                        "flags": flags,
                    },
                }
            )

        run_keys = ((artifacts.get("registry") or {}).get("run_keys") or {})
        if isinstance(run_keys, dict):
            iterator = run_keys.items()
        elif isinstance(run_keys, list):
            iterator = ((str(item.get("path") or item.get("key") or ""), item) for item in run_keys if isinstance(item, dict))
        else:
            iterator = []
        for key_path, entry in iterator:
            value = entry.get("value") if isinstance(entry, dict) else entry
            value_name = str(entry.get("name") or entry.get("value_name") or "") if isinstance(entry, dict) else ""
            text = f"registry key {key_path} value_name {value_name} value_data {value}".strip()
            if not text:
                continue
            out.append(
                {
                    "artifact_type": "registry",
                    "text": text,
                    "evidence_ref": str(key_path),
                    "evidence": {
                        "key_path": key_path,
                        "value_name": value_name,
                        "value": str(value)[:220],
                    },
                }
            )

        for evt in ((artifacts.get("event_logs") or {}).get("critical_events") or [])[:8000]:
            event_id = evt.get("event_id")
            source = str(evt.get("source") or "")
            message = str(evt.get("message") or "")
            level = str(evt.get("level") or "")
            event_id_int = self._safe_int(event_id, -1)
            msg_lower = message.lower()
            high_signal_event = event_id_int in {1102, 4104, 4625, 4688, 4698, 4719, 7045, 4672}
            high_signal_event = high_signal_event or any(
                token in msg_lower
                for token in [
                    "failed password",
                    "authentication failure",
                    "invalid user",
                    "encodedcommand",
                    "log cleared",
                    "new service",
                    "audit policy",
                ]
            )
            if not high_signal_event:
                continue
            text = f"event id {event_id} source {source} level {level} message {message}".strip()
            if not text:
                continue
            out.append(
                {
                    "artifact_type": "event",
                    "text": text,
                    "evidence_ref": f"event:{event_id}" if event_id is not None else "",
                    "evidence": {
                        "event_id": event_id,
                        "source": source,
                        "level": level,
                        "message": message[:220],
                    },
                }
            )

        return out

    def _safe_int(self, value: Any, default: int = 0) -> int:
        try:
            return int(value)
        except Exception:
            return default

    def _is_private_or_loopback_ip(self, raw_ip: Any) -> bool:
        try:
            addr = ipaddress.ip_address(str(raw_ip or "").strip())
            return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
        except Exception:
            return True

    def _count_indicator_hits(self, candidate: Dict[str, Any], indicators: List[Any]) -> int:
        text = str(candidate.get("text") or "").lower()
        evidence = candidate.get("evidence") if isinstance(candidate.get("evidence"), dict) else {}
        count = 0
        for raw in indicators or []:
            indicator = str(raw or "").strip().lower()
            if not indicator:
                continue
            if self._indicator_matches(text, evidence, indicator):
                count += 1
        return count

    def _indicator_matches(self, text: str, evidence: Dict[str, Any], indicator: str) -> bool:
        if not indicator:
            return False
        if "->" in indicator:
            left, right = [part.strip() for part in indicator.split("->", 1)]
            return bool(left and right and left in text and right in text)
        if indicator.startswith("eventid "):
            event_id = self._safe_int(evidence.get("event_id"), -1)
            wanted = self._safe_int(indicator.replace("eventid ", "").strip(), -1)
            return event_id > 0 and wanted > 0 and event_id == wanted
        if indicator.startswith("remote_port>"):
            limit = self._safe_int(indicator.replace("remote_port>", "").strip(), 0)
            value = self._safe_int(evidence.get("remote_port"), 0)
            return value > limit > 0
        if indicator == "external":
            return not self._is_private_or_loopback_ip(evidence.get("remote_ip"))
        return indicator in text
