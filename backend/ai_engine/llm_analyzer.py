import json
import logging
import os
import re
import ipaddress
import threading
from typing import Any, Dict, List, Optional, Tuple

import requests

logger = logging.getLogger("ai_engine")


class LLMAnalyzer:
    """
    LLM integration layer for TraceMatrix.
    Supports:
    - offline inference via local Ollama endpoint
    - offline inference via local GGUF model (llama-cpp-python)
    - online inference via OpenRouter

    Guardrails:
    - deterministic artifact scoring from real system data
    - LLM findings are validated against observed evidence before use
    """

    def __init__(
        self,
        provider: str = "auto",
        openrouter_api_key: str = "",
        openrouter_model: str = "openai/gpt-4.1",
        offline_provider: str = "ollama",
        offline_model: str = "tracematrix-local:latest",
        ollama_base_url: str = "http://127.0.0.1:11434",
        # Legacy args kept for backward compatibility; ignored.
        local_model_repo: str = "",
        local_model_filename: str = "",
        local_model_path: str = "",
        hf_token: str = "",
        temperature: float = 0.3,
        max_tokens: int = 1024,
        local_n_ctx: int = 8192,
        local_n_threads: Optional[int] = None,
        chat_force_hybrid: bool = True,
    ):
        raw_provider = (provider or "auto").strip().lower()
        if raw_provider in {"openrouter", "online"}:
            self.provider = "online"
        elif raw_provider in {"local", "offline", "ollama", "llama_cpp", "llama-cpp", "gguf"}:
            self.provider = "offline"
        elif raw_provider in {"auto", "hybrid"}:
            self.provider = "hybrid"
        else:
            self.provider = "hybrid"

        self.openrouter_api_key = openrouter_api_key or ""
        self.openrouter_model = openrouter_model
        self.openrouter_url = "https://openrouter.ai/api/v1/chat/completions"
        raw_offline_provider = (offline_provider or "ollama").strip().lower()
        if raw_offline_provider in {"llama_cpp", "llama-cpp", "gguf", "local_gguf", "local"}:
            self.offline_provider = "llama_cpp"
        else:
            self.offline_provider = "ollama"
        self.offline_model = offline_model
        self.ollama_base_url = (ollama_base_url or "http://127.0.0.1:11434").rstrip("/")

        self.local_model_repo = str(local_model_repo or "").strip()
        self.local_model_filename = str(local_model_filename or "").strip()
        self.local_model_path = str(local_model_path or "").strip()
        self.hf_token = str(hf_token or "").strip()
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.local_n_ctx = local_n_ctx
        self.local_n_threads = (
            local_n_threads if local_n_threads is not None else max(1, (os.cpu_count() or 4) - 1)
        )
        self.chat_force_hybrid = bool(chat_force_hybrid)
        self._local_llm = None
        self._local_llm_lock = threading.Lock()
        self._local_llm_error = ""
        self._local_llm_loaded = False

    def get_provider_status(self) -> Dict[str, Any]:
        """Return runtime diagnostics for offline/online LLM providers."""
        openrouter_configured = bool(self.openrouter_api_key)
        offline_ready, offline_note = self._offline_readiness()

        if self.provider == "offline":
            effective_provider = "offline"
        elif self.provider == "online":
            effective_provider = "online"
        else:
            if openrouter_configured and offline_ready:
                effective_provider = "hybrid"
            elif openrouter_configured:
                effective_provider = "online"
            elif offline_ready:
                effective_provider = "offline"
            else:
                effective_provider = "none"

        if self.offline_provider == "ollama":
            offline_model_ref = self.offline_model
            offline_endpoint = self.ollama_base_url
        else:
            offline_model_ref = self.local_model_path
            offline_endpoint = "local_process"

        return {
            "provider_mode": self.provider,
            "effective_provider": effective_provider,
            "offline": {
                "provider": self.offline_provider,
                "model": offline_model_ref,
                "base_url": offline_endpoint,
                "ready": offline_ready,
                "status_note": offline_note,
                "llama_cpp_loaded": bool(self._local_llm_loaded),
            },
            "openrouter": {
                "configured": openrouter_configured,
                "model": self.openrouter_model,
                "ready": openrouter_configured,
            },
            "ready": {
                "offline": offline_ready,
                "openrouter": openrouter_configured,
                "any": offline_ready or openrouter_configured,
                "hybrid": offline_ready and openrouter_configured,
            },
            "chat_force_hybrid": bool(self.chat_force_hybrid),
        }

    # ----------------------------
    # Provider setup/calls
    # ----------------------------
    def _offline_readiness(self) -> Tuple[bool, str]:
        if self.offline_provider == "ollama":
            ready = self._ping_ollama()
            note = (
                f"Ollama API reachable at {self.ollama_base_url}"
                if ready
                else f"Ollama API not reachable at {self.ollama_base_url}"
            )
            return ready, note

        if self.offline_provider == "llama_cpp":
            model_path = str(self.local_model_path or "").strip()
            if not model_path:
                return False, "LOCAL_LLM_MODEL_PATH is not set for llama_cpp provider"
            if not os.path.isfile(model_path):
                return False, f"GGUF model file not found: {model_path}"
            try:
                import llama_cpp  # type: ignore  # noqa: F401

                if self._local_llm_loaded:
                    return True, "Local GGUF model is loaded"
                return True, "GGUF model file detected; model will load on first request"
            except Exception as exc:
                return False, f"llama-cpp-python unavailable: {exc}"

        return False, f"Unsupported offline provider: {self.offline_provider}"

    def _ping_ollama(self) -> bool:
        if self.offline_provider != "ollama":
            return False
        try:
            response = requests.get(f"{self.ollama_base_url}/api/tags", timeout=3)
            return response.status_code == 200
        except Exception:
            return False

    def _load_local_llama(self) -> Tuple[bool, str]:
        if self._local_llm is not None:
            return True, ""
        with self._local_llm_lock:
            if self._local_llm is not None:
                return True, ""

            model_path = str(self.local_model_path or "").strip()
            if not model_path:
                self._local_llm_error = "LOCAL_LLM_MODEL_PATH is not configured"
                return False, self._local_llm_error
            if not os.path.isfile(model_path):
                self._local_llm_error = f"GGUF model file not found: {model_path}"
                return False, self._local_llm_error

            try:
                from llama_cpp import Llama  # type: ignore
            except Exception as exc:
                self._local_llm_error = f"llama-cpp-python import failed: {exc}"
                return False, self._local_llm_error

            try:
                n_gpu_layers = int(os.getenv("LOCAL_LLM_N_GPU_LAYERS", "0"))
            except Exception:
                n_gpu_layers = 0

            try:
                self._local_llm = Llama(
                    model_path=model_path,
                    n_ctx=int(self.local_n_ctx),
                    n_threads=int(self.local_n_threads),
                    n_gpu_layers=int(n_gpu_layers),
                    verbose=False,
                )
                self._local_llm_loaded = True
                self._local_llm_error = ""
                return True, ""
            except Exception as exc:
                self._local_llm_error = f"Failed to initialize local GGUF model: {exc}"
                self._local_llm = None
                self._local_llm_loaded = False
                return False, self._local_llm_error

    def _call_local_gguf(self, prompt: str, json_mode: bool = False) -> Dict[str, Any]:
        ok, error = self._load_local_llama()
        if not ok:
            return {"success": False, "error": error}

        messages = [
            {
                "role": "system",
                "content": (
                    "You are an expert cybersecurity analyst specialized in host forensics. "
                    + ("Return valid JSON only." if json_mode else "Respond concisely and stay evidence-grounded.")
                ),
            },
            {"role": "user", "content": prompt},
        ]

        kwargs: Dict[str, Any] = {
            "messages": messages,
            "temperature": float(self.temperature),
            "max_tokens": int(self.max_tokens),
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        try:
            completion = self._local_llm.create_chat_completion(**kwargs)
        except TypeError:
            # Older llama-cpp versions may not support response_format.
            kwargs.pop("response_format", None)
            try:
                completion = self._local_llm.create_chat_completion(**kwargs)
            except Exception as exc:
                return {"success": False, "error": f"Local GGUF request failed: {exc}"}
        except Exception as exc:
            return {"success": False, "error": f"Local GGUF request failed: {exc}"}

        try:
            content = str((((completion or {}).get("choices") or [])[0].get("message") or {}).get("content") or "").strip()
        except Exception:
            content = ""

        if not content:
            return {"success": False, "error": "Local GGUF model returned empty response"}
        return {"success": True, "content": content}

    def _call_ollama(self, prompt: str, json_mode: bool = False) -> Dict[str, Any]:
        messages = [
            {
                "role": "system",
                "content": (
                    "You are an expert cybersecurity analyst specialized in host forensics. "
                    + ("Return valid JSON only." if json_mode else "Respond concisely and stay evidence-grounded.")
                ),
            },
            {"role": "user", "content": prompt},
        ]
        payload = {
            "model": self.offline_model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "num_predict": self.max_tokens,
            },
        }
        try:
            response = requests.post(f"{self.ollama_base_url}/api/chat", json=payload, timeout=90)
            if response.status_code != 200:
                return {
                    "success": False,
                    "error": f"Ollama error {response.status_code}: {response.text[:300]}",
                }
            data = response.json()
            content = str(((data.get("message") or {}).get("content") or "")).strip()
            if not content:
                return {"success": False, "error": "Ollama returned empty response"}
            return {"success": True, "content": content}
        except Exception as exc:
            return {"success": False, "error": f"Ollama request failed: {exc}"}

    def _call_offline(self, prompt: str, json_mode: bool = False) -> Dict:
        if self.offline_provider == "ollama":
            return self._call_ollama(prompt, json_mode=json_mode)
        if self.offline_provider == "llama_cpp":
            return self._call_local_gguf(prompt, json_mode=json_mode)
        return {"success": False, "error": f"Unsupported offline provider: {self.offline_provider}"}

    def _call_openrouter(self, prompt: str, json_mode: bool = False) -> Dict:
        if not self.openrouter_api_key:
            return {"success": False, "error": "OpenRouter API key not configured"}

        headers = {
            "Authorization": f"Bearer {self.openrouter_api_key}",
            "Content-Type": "application/json",
        }
        data = {
            "model": self.openrouter_model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are an expert cybersecurity analyst specialized in host forensics. "
                        + ("Return valid JSON only." if json_mode else "Respond concisely and stay evidence-grounded.")
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }

        try:
            response = requests.post(self.openrouter_url, headers=headers, json=data, timeout=60)
            if response.status_code != 200:
                return {
                    "success": False,
                    "error": f"OpenRouter error {response.status_code}: {response.text[:400]}",
                }
            result = response.json()
            content = result["choices"][0]["message"]["content"]
            return {"success": True, "content": content}
        except Exception as exc:
            return {"success": False, "error": f"OpenRouter request failed: {exc}"}

    def _call_llm(self, prompt: str, json_mode: bool = False) -> Dict:
        """Primary call for backward compatibility; delegates to hybrid orchestrator."""
        combined = self._call_hybrid(prompt=prompt, json_mode=json_mode)
        if combined.get("success"):
            return {
                "success": True,
                "content": combined.get("content", ""),
                "provider": combined.get("provider", ""),
                "models_used": combined.get("models_used", {}),
            }
        return {"success": False, "error": combined.get("error", "AI unavailable")}

    def _chat_mode_override(self) -> Optional[str]:
        if not self.chat_force_hybrid:
            return None
        if self.provider == "hybrid":
            return None
        offline_ready, _ = self._offline_readiness()
        if offline_ready and bool(self.openrouter_api_key):
            return "hybrid"
        return None

    def _collect_result_texts(self, result: Dict[str, Any]) -> List[str]:
        texts: List[str] = []
        for key in ("content", "offline_content", "online_content"):
            value = str(result.get(key) or "").strip()
            if value and value not in texts:
                texts.append(value)
        return texts

    def _collect_parsed_candidates(self, result: Dict[str, Any]) -> List[Dict[str, Any]]:
        parsed_candidates: List[Dict[str, Any]] = []
        seen_payloads: set = set()
        for content in self._collect_result_texts(result):
            parsed = self._parse_llm_response(content)
            if not isinstance(parsed, dict):
                continue
            try:
                key = json.dumps(parsed, sort_keys=True, ensure_ascii=False)
            except Exception:
                key = str(parsed)
            if key in seen_payloads:
                continue
            seen_payloads.add(key)
            parsed_candidates.append(parsed)
        return parsed_candidates

    def _call_hybrid(
        self,
        prompt: str,
        json_mode: bool = False,
        mode_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Call offline + online models and return best merged candidate."""
        mode = str(mode_override or self.provider or "hybrid").strip().lower()
        if mode not in {"offline", "online", "hybrid"}:
            mode = self.provider
        offline_result = {"success": False, "error": "offline disabled"}
        online_result = {"success": False, "error": "online disabled"}
        model_info = {
            "offline_provider": self.offline_provider,
            "offline_model": self.offline_model if self.offline_provider == "ollama" else str(self.local_model_path or ""),
            "online_model": self.openrouter_model if self.openrouter_api_key else "",
        }

        if mode in {"offline", "hybrid"}:
            offline_result = self._call_offline(prompt, json_mode=json_mode)
        if mode in {"online", "hybrid"}:
            online_result = self._call_openrouter(prompt, json_mode=json_mode)

        if mode == "offline":
            if offline_result.get("success"):
                return {
                    "success": True,
                    "content": offline_result.get("content", ""),
                    "provider": "offline",
                    "models_used": {"offline": True, "online": False},
                    "model_info": model_info,
                }
            return {"success": False, "error": offline_result.get("error", "Offline model unavailable"), "model_info": model_info}

        if mode == "online":
            if online_result.get("success"):
                return {
                    "success": True,
                    "content": online_result.get("content", ""),
                    "provider": "online",
                    "models_used": {"offline": False, "online": True},
                    "model_info": model_info,
                }
            return {"success": False, "error": online_result.get("error", "Online model unavailable"), "model_info": model_info}

        # Hybrid mode
        if offline_result.get("success") and online_result.get("success"):
            # Prefer local GGUF output when configured to ensure local model is actively used.
            if self.offline_provider == "llama_cpp":
                return {
                    "success": True,
                    "content": offline_result.get("content", ""),
                    "provider": "hybrid_offline_primary",
                    "models_used": {"offline": True, "online": True},
                    "offline_content": offline_result.get("content", ""),
                    "online_content": online_result.get("content", ""),
                    "model_info": model_info,
                }
            return {
                "success": True,
                "content": online_result.get("content", ""),
                "provider": "hybrid_online_primary",
                "models_used": {"offline": True, "online": True},
                "offline_content": offline_result.get("content", ""),
                "online_content": online_result.get("content", ""),
                "model_info": model_info,
            }

        if online_result.get("success"):
            return {
                "success": True,
                "content": online_result.get("content", ""),
                "provider": "hybrid_online_primary",
                "models_used": {"offline": bool(offline_result.get("success")), "online": True},
                "offline_content": offline_result.get("content", "") if offline_result.get("success") else "",
                "online_content": online_result.get("content", ""),
                "model_info": model_info,
            }
        if offline_result.get("success"):
            return {
                "success": True,
                "content": offline_result.get("content", ""),
                "provider": "hybrid_offline_fallback",
                "models_used": {"offline": True, "online": False},
                "offline_content": offline_result.get("content", ""),
                "model_info": model_info,
            }
        return {
            "success": False,
            "error": (
                "Offline+Online model failed. "
                f"offline={offline_result.get('error', 'unknown')}; "
                f"online={online_result.get('error', 'unknown')}"
            ),
            "model_info": model_info,
        }

    # ----------------------------
    # Artifact intelligence helpers
    # ----------------------------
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

    def _score_to_level(self, score: int) -> str:
        if score >= 75:
            return "CRITICAL"
        if score >= 50:
            return "HIGH"
        if score >= 20:
            return "MEDIUM"
        return "LOW"

    def _normalize_severity(self, value: Any, default: str = "medium") -> str:
        txt = str(value or "").strip().lower()
        if txt in {"critical", "high", "medium", "low"}:
            return txt
        if txt == "error":
            return "high"
        if txt == "warning":
            return "medium"
        if txt == "information":
            return "low"
        return default

    def _flatten_processes(self, roots: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []

        def walk(nodes: List[Dict[str, Any]]) -> None:
            for node in nodes or []:
                out.append(node)
                walk(node.get("children") or [])

        walk(roots or [])
        return out

    def _extract_artifact_evidence(self, artifacts: Dict[str, Any]) -> Dict[str, Any]:
        evidence: Dict[str, Any] = {
            "counts": {
                "process_total": 0,
                "registry_total": 0,
                "network_total": 0,
                "event_total": 0,
                "suspicious_processes": 0,
                "suspicious_registry": 0,
                "suspicious_network": 0,
                "suspicious_events": 0,
                "system_error_events": 0,
                "auth_failures": 0,
            },
            "suspicious_processes": [],
            "suspicious_registry": [],
            "suspicious_network": [],
            "suspicious_events": [],
            "system_error_sources": [],
            "correlations": [],
        }

        suspicious_cmd = [
            "-enc",
            "base64",
            "mimikatz",
            "rundll32",
            "regsvr32",
            "powershell",
            "wmic",
            "certutil",
            "mshta",
            "invoke-expression",
        ]
        suspicious_value = [
            "\\appdata\\",
            "\\temp\\",
            "\\public\\",
            "/tmp/",
            "powershell",
            "rundll32",
            "regsvr32",
            "cmd.exe",
            "wscript",
            "mshta",
        ]
        suspicious_event_ids = {
            1102,
            4625,
            4104,
            4688,
            4698,
            4719,
            4720,
            4728,
            4732,
            7045,
        }
        suspicious_message_terms = [
            "access denied",
            "unauthorized",
            "encodedcommand",
            "log cleared",
            "audit policy",
            "new service",
            "suspicious",
            "malware",
            "tamper",
            "credential dump",
        ]
        # Processes
        roots = ((artifacts.get("processes") or {}).get("root_processes") or [])
        flat = self._flatten_processes(roots)
        evidence["counts"]["process_total"] = len(flat)
        seen_proc = set()
        for p in flat:
            pid = self._safe_int(p.get("pid"), 0)
            name = str(p.get("name") or "")
            exe = str(p.get("exe") or "")
            cmd = str(p.get("cmdline") or "")
            flags = [str(x) for x in (p.get("forensic_flags") or []) if x]
            joined = f"{name} {exe} {cmd}".lower()
            signals = list(flags)
            if any(x in joined for x in suspicious_cmd):
                signals.append("SUSPICIOUS_COMMAND")
            if any(x in exe.lower() for x in ["\\appdata\\", "\\temp\\", "\\public\\", "/tmp/", "/dev/shm"]) and (
                any(x in joined for x in suspicious_cmd) or bool(flags)
            ):
                signals.append("NON_STANDARD_PATH")

            if signals:
                key = (pid, exe, cmd)
                if key in seen_proc:
                    continue
                seen_proc.add(key)
                evidence["suspicious_processes"].append(
                    {
                        "pid": pid,
                        "name": name,
                        "exe": exe,
                        "cmdline": cmd[:240],
                        "signals": sorted(set(signals)),
                        "timestamp": p.get("created") or p.get("Timestamp"),
                    }
                )

        # Registry
        run_keys = ((artifacts.get("registry") or {}).get("run_keys") or {})
        entries: List[Tuple[str, Any]] = []
        if isinstance(run_keys, dict):
            entries = list(run_keys.items())
        elif isinstance(run_keys, list):
            for idx, entry in enumerate(run_keys):
                if isinstance(entry, dict):
                    entries.append((str(entry.get("path") or entry.get("key") or f"entry_{idx}"), entry))

        evidence["counts"]["registry_total"] = len(entries)
        for key_path, entry in entries:
            if isinstance(entry, dict) and entry.get("error"):
                continue
            if isinstance(entry, dict):
                value = str(entry.get("value") or entry.get("data") or "")
            else:
                value = str(entry)
            joined = f"{key_path} {value}".lower()
            signals = []
            if any(x in joined for x in suspicious_value):
                signals.append("SUSPICIOUS_PERSISTENCE_VALUE")
            if "currentversion\\run" in str(key_path).lower() or "currentversion/run" in str(key_path).lower():
                signals.append("AUTOSTART_LOCATION")
            if signals:
                evidence["suspicious_registry"].append(
                    {
                        "key_path": str(key_path),
                        "value": value[:260],
                        "signals": sorted(set(signals)),
                    }
                )

        # Network
        connections = ((artifacts.get("network") or {}).get("connections") or [])
        evidence["counts"]["network_total"] = len(connections)
        risky_ports = {4444, 5555, 6666, 31337, 23}
        suspicious_exec = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"}
        for conn in connections:
            remote_ip = str(conn.get("remote_ip") or conn.get("remote_addr") or "")
            remote_port = self._safe_int(conn.get("remote_port"), 0)
            process_name = str(conn.get("process_name") or "")
            process_name_lower = process_name.lower()
            pid = self._safe_int(conn.get("pid"), 0)
            state = str(conn.get("state") or "")
            flags = [str(x) for x in (conn.get("forensic_flags") or []) if x]
            signals = list(flags)
            remote_is_private = self._is_private_or_loopback_ip(remote_ip)
            if remote_is_private:
                signals = [
                    s for s in signals
                    if s not in {"ELEVATED_PORT", "HIGH_EPHEMERAL_REMOTE_PORT", "RISKY_REMOTE_PORT", "NON_STANDARD_PORT"}
                ]
            if remote_port in risky_ports:
                signals.append("RISKY_REMOTE_PORT")
            if (not remote_is_private) and remote_port > 50000:
                signals.append("HIGH_EPHEMERAL_REMOTE_PORT")
            if process_name_lower in suspicious_exec and (not remote_is_private) and remote_port not in {80, 443, 53, 123}:
                signals.append("SCRIPT_ENGINE_NETWORK")
            if remote_ip and signals:
                evidence["suspicious_network"].append(
                    {
                        "remote_ip": remote_ip,
                        "remote_port": remote_port,
                        "state": state,
                        "pid": pid,
                        "process_name": process_name,
                        "signals": sorted(set(signals)),
                        "timestamp": conn.get("timestamp"),
                    }
                )

        # Events
        events = ((artifacts.get("event_logs") or {}).get("critical_events") or [])
        evidence["counts"]["event_total"] = len(events)
        system_error_source_counts: Dict[str, int] = {}
        system_error_terms = [
            "out of memory",
            "nv_err",
            "nvrm",
            "acpi error",
            "kernel panic",
            "segfault",
            "i/o error",
            "call trace",
            "hardware error",
            "gpu",
            "oom-killer",
        ]
        for evt in events:
            raw_event_id = evt.get("event_id")
            if raw_event_id is None:
                raw_event_id = evt.get("EventID")
            event_id = self._safe_int(raw_event_id, -1)
            message = str(evt.get("message") or evt.get("Message") or evt.get("detail") or "")
            message_lower = message.lower()
            source = str(evt.get("source") or evt.get("Source") or "")
            source_lower = source.lower()
            level_raw = evt.get("level") or evt.get("Level") or (evt.get("forensic_significance") or {}).get("severity")
            severity = self._normalize_severity(level_raw, default="low")

            auth_source = any(token in source_lower for token in ["auth", "sshd", "sudo", "pam", "login", "winlogon", "security"])
            auth_failure_message = any(
                token in message_lower
                for token in ["failed password", "authentication failure", "invalid user", "logon failure", "login failed", "conversation failed"]
            )
            if event_id == 4625 or (auth_source and auth_failure_message):
                evidence["counts"]["auth_failures"] += 1

            source_is_system = any(
                token in source_lower
                for token in ["kernel", "systemd", "acpi", "nvrm", "gpu", "driver", "hardware"]
            )
            message_is_system_error = any(term in message_lower for term in system_error_terms)
            if (severity in {"high", "critical"} or event_id in {0, 1, 2, 3}) and (source_is_system or message_is_system_error):
                evidence["counts"]["system_error_events"] += 1
                src_key = source.strip() or "unknown"
                system_error_source_counts[src_key] = int(system_error_source_counts.get(src_key) or 0) + 1

            signals = []
            if event_id in suspicious_event_ids:
                signals.append("SUSPICIOUS_EVENT_ID")
            if any(term in message_lower for term in suspicious_message_terms):
                signals.append("SUSPICIOUS_EVENT_MESSAGE")
            if severity in {"critical", "high"} and (
                "SUSPICIOUS_EVENT_ID" in signals or "SUSPICIOUS_EVENT_MESSAGE" in signals
            ):
                signals.append("HIGH_SEVERITY_SUSPICIOUS_EVENT")

            if signals:
                evidence["suspicious_events"].append(
                    {
                        "event_id": event_id,
                        "source": source,
                        "severity": severity,
                        "timestamp": evt.get("timestamp"),
                        "message": message[:220],
                        "signals": sorted(set(signals)),
                    }
                )

        # Correlations
        suspicious_proc_by_pid = {
            self._safe_int(p.get("pid"), 0): p
            for p in evidence["suspicious_processes"]
            if self._safe_int(p.get("pid"), 0) > 0
        }
        for net in evidence["suspicious_network"]:
            pid = self._safe_int(net.get("pid"), 0)
            if pid and pid in suspicious_proc_by_pid:
                proc = suspicious_proc_by_pid[pid]
                evidence["correlations"].append(
                    f"Process {proc.get('name')} (PID {pid}) has suspicious network activity to "
                    f"{net.get('remote_ip')}:{net.get('remote_port')}"
                )

        if evidence["suspicious_registry"] and evidence["suspicious_processes"]:
            evidence["correlations"].append(
                "Suspicious startup registry values coexist with suspicious process execution patterns"
            )

        if evidence["counts"]["auth_failures"] >= 5 and evidence["suspicious_network"]:
            evidence["correlations"].append(
                "Repeated authentication failures correlate with suspicious network connections"
            )

        # Trim for payload size
        evidence["suspicious_processes"] = evidence["suspicious_processes"][:40]
        evidence["suspicious_registry"] = evidence["suspicious_registry"][:40]
        evidence["suspicious_network"] = evidence["suspicious_network"][:40]
        evidence["suspicious_events"] = evidence["suspicious_events"][:80]
        evidence["correlations"] = evidence["correlations"][:20]
        source_rows = sorted(system_error_source_counts.items(), key=lambda item: item[1], reverse=True)[:12]
        evidence["system_error_sources"] = [
            {"source": src, "count": int(count)}
            for src, count in source_rows
        ]

        evidence["counts"]["suspicious_processes"] = len(evidence["suspicious_processes"])
        evidence["counts"]["suspicious_registry"] = len(evidence["suspicious_registry"])
        evidence["counts"]["suspicious_network"] = len(evidence["suspicious_network"])
        evidence["counts"]["suspicious_events"] = len(evidence["suspicious_events"])

        return evidence

    def _deterministic_artifact_analysis(self, evidence: Dict[str, Any]) -> Dict[str, Any]:
        c = evidence.get("counts", {})

        score = 0
        score += min(35, self._safe_int(c.get("suspicious_processes")) * 7)
        score += min(20, self._safe_int(c.get("suspicious_registry")) * 5)
        score += min(20, self._safe_int(c.get("suspicious_network")) * 4)
        score += min(25, self._safe_int(c.get("suspicious_events")) * 2)
        system_error_events = self._safe_int(c.get("system_error_events"))
        if system_error_events >= 8:
            score += min(15, max(2, system_error_events // 4))

        auth_failures = self._safe_int(c.get("auth_failures"))
        if auth_failures >= 5:
            score += min(20, auth_failures // 2)

        score += min(20, len(evidence.get("correlations", [])) * 5)
        score = int(max(0, min(100, score)))
        level = self._score_to_level(score)

        findings: List[Dict[str, Any]] = []

        for proc in evidence.get("suspicious_processes", [])[:5]:
            findings.append(
                {
                    "type": "suspicious_process",
                    "severity": "high" if "SUSPICIOUS_COMMAND" in (proc.get("signals") or []) else "medium",
                    "details": (
                        f"{proc.get('name') or 'unknown'} (PID {proc.get('pid')}) "
                        f"signals={', '.join(proc.get('signals') or [])}"
                    ),
                    "evidence_ref": f"pid:{proc.get('pid')}",
                }
            )

        for reg in evidence.get("suspicious_registry", [])[:4]:
            findings.append(
                {
                    "type": "registry_persistence",
                    "severity": "high" if "AUTOSTART_LOCATION" in (reg.get("signals") or []) else "medium",
                    "details": f"{reg.get('key_path')} -> {reg.get('value')}",
                    "evidence_ref": reg.get("key_path"),
                }
            )

        for net in evidence.get("suspicious_network", [])[:4]:
            findings.append(
                {
                    "type": "network_anomaly",
                    "severity": "high" if "RISKY_REMOTE_PORT" in (net.get("signals") or []) else "medium",
                    "details": (
                        f"{net.get('process_name') or 'unknown'} connected to "
                        f"{net.get('remote_ip')}:{net.get('remote_port')} "
                        f"signals={', '.join(net.get('signals') or [])}"
                    ),
                    "evidence_ref": f"{net.get('remote_ip')}:{net.get('remote_port')}",
                }
            )

        for evt in evidence.get("suspicious_events", [])[:4]:
            evt_id = self._safe_int(evt.get("event_id"), -1)
            evt_signals = evt.get("signals") or []
            findings.append(
                {
                    "type": "event_log_threat",
                    "severity": (
                        "critical"
                        if evt_id in {1102, 4104}
                        else "high" if "HIGH_SEVERITY_SUSPICIOUS_EVENT" in evt_signals else "medium"
                    ),
                    "details": (
                        f"EventID {evt.get('event_id')} from {evt.get('source')} "
                        f"signals={', '.join(evt_signals)}"
                    ),
                    "evidence_ref": f"event:{evt.get('event_id')}",
                }
            )

        if system_error_events >= 8:
            top_sources = evidence.get("system_error_sources") or []
            top_src = top_sources[0] if top_sources else {}
            src_name = str(top_src.get("source") or "system")
            src_count = self._safe_int(top_src.get("count"), 0)
            findings.append(
                {
                    "type": "system_error_cluster",
                    "severity": "medium" if system_error_events >= 30 else "low",
                    "details": (
                        f"Detected {system_error_events} high-severity system error events "
                        f"(top source: {src_name}={src_count})."
                    ),
                    "evidence_ref": f"source:{src_name}",
                }
            )

        if auth_failures >= 5:
            findings.append(
                {
                    "type": "authentication_failures",
                    "severity": "high" if auth_failures >= 15 else "medium",
                    "details": f"Detected {auth_failures} failed logon events (EventID 4625)",
                    "evidence_ref": "event:4625",
                }
            )

        for corr in evidence.get("correlations", [])[:4]:
            findings.append(
                {
                    "type": "cross_artifact_correlation",
                    "severity": "high",
                    "details": corr,
                    "evidence_ref": "correlation",
                }
            )

        recommendations: List[str] = []
        if c.get("suspicious_processes", 0):
            recommendations.append("Review suspicious processes and verify command-line intent and binary path.")
        if c.get("suspicious_registry", 0):
            recommendations.append("Inspect startup registry entries and remove unauthorized persistence values.")
        if c.get("suspicious_network", 0):
            recommendations.append("Contain endpoints with risky outbound connections and block suspicious remote ports/IPs.")
        if auth_failures >= 5:
            recommendations.append("Investigate authentication failures for brute-force/password-spray activity.")
        if c.get("suspicious_events", 0):
            recommendations.append("Pivot from high-risk Event IDs (1102/4104/4625/7045/4698) to full timeline reconstruction.")
        if system_error_events >= 8:
            recommendations.append("Review repeated kernel/driver/system errors (for example GPU OOM/ACPI faults) to reduce telemetry noise and host instability.")
        if not recommendations:
            recommendations.append("No high-risk indicators detected in current scrape; continue monitoring with periodic scans.")

        summary = (
            f"Observed {c.get('process_total', 0)} processes, {c.get('network_total', 0)} connections, "
            f"{c.get('registry_total', 0)} registry entries, {c.get('event_total', 0)} events. "
            f"Suspicious indicators: process={c.get('suspicious_processes', 0)}, "
            f"registry={c.get('suspicious_registry', 0)}, network={c.get('suspicious_network', 0)}, "
            f"events={c.get('suspicious_events', 0)}, auth_failures={c.get('auth_failures', 0)}, "
            f"system_errors={c.get('system_error_events', 0)}."
        )

        return {
            "risk_level": level,
            "risk_score": score,
            "summary": summary,
            "threats": findings[:20],
            "recommendations": recommendations[:8],
            "grounding": {
                "validated_threat_count": len(findings[:20]),
                "dropped_threat_count": 0,
                "source": "rules",
            },
        }

    def _artifact_tokens(self, evidence: Dict[str, Any]) -> List[str]:
        raw_tokens: List[str] = []

        for p in evidence.get("suspicious_processes", []):
            raw_tokens.extend([str(p.get("name") or ""), str(p.get("exe") or ""), str(p.get("pid") or "")])
        for r in evidence.get("suspicious_registry", []):
            raw_tokens.extend([str(r.get("key_path") or ""), str(r.get("value") or "")])
        for n in evidence.get("suspicious_network", []):
            raw_tokens.extend(
                [
                    str(n.get("remote_ip") or ""),
                    str(n.get("remote_port") or ""),
                    str(n.get("process_name") or ""),
                ]
            )
        for e in evidence.get("suspicious_events", []):
            raw_tokens.extend([str(e.get("event_id") or ""), str(e.get("source") or "")])

        text = " ".join(raw_tokens).lower()
        pieces = re.split(r"[^a-z0-9_.:\\/-]+", text)
        stop = {
            "process",
            "event",
            "registry",
            "network",
            "signals",
            "high",
            "medium",
            "low",
            "critical",
            "windows",
            "microsoft",
            "unknown",
            "system",
            "user",
            "host",
            "true",
            "false",
        }
        out: List[str] = []
        for token in pieces:
            if not token:
                continue
            if token in stop:
                continue
            if token.isdigit() and len(token) < 4:
                continue
            if len(token) < 4 and not token.replace(".", "").isdigit():
                continue
            out.append(token)

        # Keep deterministic order while deduping
        seen = set()
        uniq = []
        for t in out:
            if t in seen:
                continue
            seen.add(t)
            uniq.append(t)
        return uniq[:300]

    def _normalize_threat(self, obj: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(obj, dict):
            return None
        threat_type_raw = str(obj.get("type") or obj.get("threat_type") or "potential_threat").strip().lower()
        threat_type = re.sub(r"[^a-z0-9]+", "_", threat_type_raw).strip("_") or "potential_threat"
        details = str(obj.get("details") or obj.get("description") or "").strip()
        if not details:
            return None
        severity = self._normalize_severity(obj.get("severity"), default="medium")
        evidence_ref = str(obj.get("evidence_ref") or "").strip()
        return {
            "type": threat_type,
            "details": details,
            "severity": severity,
            "evidence_ref": evidence_ref,
        }

    def _validate_llm_threats(self, threats: Any, evidence: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
        if not isinstance(threats, list):
            return [], 0

        tokens = self._artifact_tokens(evidence)
        c = evidence.get("counts", {})
        auth_failures = self._safe_int(c.get("auth_failures"))
        suspicious_events = self._safe_int(c.get("suspicious_events"))
        has_high_signal_event = any(
            "SUSPICIOUS_EVENT_ID" in (evt.get("signals") or [])
            for evt in (evidence.get("suspicious_events") or [])
        )
        validated: List[Dict[str, Any]] = []
        dropped = 0

        for raw in threats:
            threat = self._normalize_threat(raw)
            if not threat:
                dropped += 1
                continue

            text = f"{threat['type']} {threat['details']}".lower()

            grounded = any(tok in text for tok in tokens)
            if not grounded:
                auth_related = any(
                    k in text
                    for k in ["brute", "password spray", "failed logon", "failed login", "authentication failure", "eventid 4625"]
                )
                if auth_related:
                    grounded = auth_failures >= 5
                elif "registry" in text and self._safe_int(c.get("suspicious_registry")) > 0:
                    grounded = True
                elif "process" in text and self._safe_int(c.get("suspicious_processes")) > 0:
                    grounded = True
                elif "network" in text and self._safe_int(c.get("suspicious_network")) > 0:
                    grounded = True
                elif "event" in text and (suspicious_events >= 3 or has_high_signal_event):
                    grounded = True

            if grounded:
                validated.append(threat)
            else:
                dropped += 1

        # Deduplicate threats
        seen = set()
        deduped = []
        for t in validated:
            key = (t.get("type"), t.get("details"), t.get("severity"))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(t)

        return deduped[:12], dropped

    # ----------------------------
    # Public analysis APIs
    # ----------------------------
    def analyze_artifacts(self, artifacts: Dict) -> Dict:
        """
        Analyze live scraped artifacts with rule-based grounding + optional LLM enrichment.
        """
        try:
            if not isinstance(artifacts, dict) or not artifacts:
                return {"error": "No real artifacts available. Run a Live Scan first."}

            context = self._prepare_context(artifacts)
            evidence = context["evidence"]
            counts = evidence.get("counts", {})
            total_rows = (
                self._safe_int(counts.get("process_total"))
                + self._safe_int(counts.get("registry_total"))
                + self._safe_int(counts.get("network_total"))
                + self._safe_int(counts.get("event_total"))
            )
            if total_rows == 0:
                return {"error": "Live scan returned no artifact rows. Check permissions and run scan again."}

            baseline = self._deterministic_artifact_analysis(evidence)

            prompt = f"""You are a senior digital forensics analyst.
Use ONLY the evidence below. Do NOT invent hosts, files, Event IDs, users, IPs, or commands.
If evidence is insufficient, say so.

EVIDENCE:
{json.dumps(context, indent=2)}

Respond with ONLY valid JSON in this format:
{{
  "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
  "risk_score": 0,
  "summary": "short grounded summary",
  "threats": [
    {{"type": "...", "details": "...", "severity": "low|medium|high|critical", "evidence_ref": "exact observed value"}}
  ],
  "recommendations": ["..."]
}}
"""

            llm_result = self._call_hybrid(prompt, json_mode=True)
            if not llm_result.get("success"):
                baseline["analysis_source"] = "rules_only"
                baseline["llm_error"] = llm_result.get("error", "AI unavailable")
                return baseline

            parsed_candidates: List[Dict[str, Any]] = self._collect_parsed_candidates(llm_result)

            llm_threats: List[Dict[str, Any]] = []
            dropped = 0
            parsed_scores: List[int] = []
            summaries: List[str] = []
            merged_recommendations: List[str] = []
            for parsed in parsed_candidates:
                validated, dropped_count = self._validate_llm_threats(parsed.get("threats"), evidence)
                llm_threats.extend(validated)
                dropped += int(dropped_count or 0)
                parsed_scores.append(self._safe_int(parsed.get("risk_score"), 0))
                summary_text = str(parsed.get("summary") or "").strip()
                if summary_text:
                    summaries.append(summary_text)
                for rec in list(parsed.get("recommendations", [])):
                    rec_text = str(rec or "").strip()
                    if rec_text and rec_text not in merged_recommendations:
                        merged_recommendations.append(rec_text)

            base_score = self._safe_int(baseline.get("risk_score"), 0)
            llm_score = max([base_score] + parsed_scores) if parsed_scores else base_score
            if llm_threats:
                combined_score = min(100, max(base_score, int(base_score * 0.7 + llm_score * 0.3)))
            else:
                combined_score = base_score

            combined_level = self._score_to_level(combined_score)

            recommendations = []
            for rec in list(baseline.get("recommendations", [])) + merged_recommendations:
                if not rec:
                    continue
                rec_text = str(rec).strip()
                if rec_text and rec_text not in recommendations:
                    recommendations.append(rec_text)

            merged_threats = []
            for t in list(baseline.get("threats", [])) + llm_threats:
                if t not in merged_threats:
                    merged_threats.append(t)

            summary = summaries[0] if summaries else ""
            if not summary or not llm_threats:
                summary = baseline.get("summary", "")

            return {
                "risk_level": combined_level,
                "risk_score": combined_score,
                "summary": summary,
                "threats": merged_threats[:20],
                "recommendations": recommendations[:10],
                "grounding": {
                    "validated_threat_count": len(llm_threats),
                    "dropped_threat_count": dropped,
                    "source": "rules+llm" if llm_threats else "rules",
                    "model_mode": llm_result.get("provider", "hybrid"),
                    "models_used": llm_result.get("models_used", {}),
                },
                "analysis_source": "llm_enriched" if llm_threats else "rules_only",
            }

        except Exception as exc:
            logger.error("AI Engine Error: %s", exc)
            return {"error": str(exc)}

    def analyze_dataset(self, dataset_summary: Dict) -> Dict:
        """
        Analyze dataset summary with AI for threat intelligence.
        """
        prompt = f"""You are an expert Windows Security Analyst and Digital Forensics Investigator.
Use only the provided dataset summary. Do not invent evidence.

DATASET SUMMARY:
{json.dumps(dataset_summary, indent=2)}

Respond with ONLY valid JSON:
{{
    "threat_level": "MEDIUM",
    "risk_score": 45,
    "executive_summary": "Brief executive summary of findings",
    "key_concerns": ["Concern 1", "Concern 2"],
    "attack_indicators": [
        {{"technique": "T1059", "name": "Command Line Interface", "confidence": "high", "evidence": "description"}}
    ],
    "timeline_analysis": "Analysis of event patterns over time",
    "recommendations": ["Action 1", "Action 2", "Action 3"],
    "investigation_priorities": ["Priority 1", "Priority 2"]
}}
"""

        result = self._call_hybrid(prompt, json_mode=True)
        if result.get("success"):
            parsed_candidates = self._collect_parsed_candidates(result)
            parsed = parsed_candidates[0] if parsed_candidates else self._parse_llm_response(result.get("content", ""))
            if isinstance(parsed, dict):
                parsed["model_mode"] = result.get("provider", "hybrid")
                parsed["models_used"] = result.get("models_used", {})
                parsed["model_info"] = result.get("model_info", {})
            return parsed
        return {"error": result.get("error", "AI unavailable")}

    def _rule_based_chat_response(
        self,
        user_message: str,
        evidence: Dict[str, Any],
        analysis: Dict[str, Any],
        stats: Dict[str, Any],
    ) -> str:
        lower = str(user_message or "").lower()
        c = evidence.get("counts", {})

        risk_score = self._safe_int(analysis.get("risk_score"), self._deterministic_artifact_analysis(evidence).get("risk_score", 0))
        risk_level = str(analysis.get("overall_risk") or analysis.get("risk_level") or self._score_to_level(risk_score)).upper()

        if any(k in lower for k in ["process", "pid", "command", "powershell", "cmd"]):
            procs = evidence.get("suspicious_processes", [])[:3]
            if not procs:
                return "No suspicious process patterns were observed in the latest live scrape. Run another scan after reproducing suspicious activity if needed."
            items = "; ".join(
                [
                    f"{p.get('name')} (PID {p.get('pid')}) signals={', '.join(p.get('signals') or [])}"
                    for p in procs
                ]
            )
            return f"Live scrape found {c.get('suspicious_processes', 0)} suspicious process indicators. Top examples: {items}."

        if any(k in lower for k in ["registry", "run key", "persistence", "autorun"]):
            regs = evidence.get("suspicious_registry", [])[:3]
            if not regs:
                return "No suspicious startup registry persistence entries were observed in the latest live scrape."
            items = "; ".join([f"{r.get('key_path')} -> {r.get('value')}" for r in regs])
            return f"Detected {c.get('suspicious_registry', 0)} suspicious registry persistence indicators. Examples: {items}."

        if any(k in lower for k in ["network", "connection", "c2", "beacon", "ip", "port"]):
            net = evidence.get("suspicious_network", [])[:3]
            if not net:
                return "No suspicious network connections were observed in the latest live scrape."
            items = "; ".join(
                [
                    f"{n.get('process_name') or 'unknown'} -> {n.get('remote_ip')}:{n.get('remote_port')}"
                    for n in net
                ]
            )
            return f"Detected {c.get('suspicious_network', 0)} suspicious network indicators. Top connections: {items}."

        if any(k in lower for k in ["event", "log", "4625", "1102", "4104", "auth", "login", "brute"]):
            evts = evidence.get("suspicious_events", [])[:3]
            fail = c.get("auth_failures", 0)
            if not evts and fail == 0:
                return "No high-risk event-log indicators were observed in the latest live scrape."
            evt_items = "; ".join([f"EventID {e.get('event_id')} ({e.get('source')})" for e in evts]) or "none listed"
            return (
                f"Observed {c.get('suspicious_events', 0)} suspicious event indicators and {fail} failed logons (EventID 4625). "
                f"Top events: {evt_items}."
            )

        if any(k in lower for k in ["risk", "score", "severity", "overall"]):
            return (
                f"Current grounded risk is {risk_score}/100 ({risk_level}). "
                f"Indicators: process={c.get('suspicious_processes', 0)}, registry={c.get('suspicious_registry', 0)}, "
                f"network={c.get('suspicious_network', 0)}, events={c.get('suspicious_events', 0)}, "
                f"auth_failures={c.get('auth_failures', 0)}."
            )

        return (
            f"Latest live scrape summary: suspicious process={c.get('suspicious_processes', 0)}, "
            f"registry={c.get('suspicious_registry', 0)}, network={c.get('suspicious_network', 0)}, "
            f"events={c.get('suspicious_events', 0)}, auth_failures={c.get('auth_failures', 0)}. "
            f"Current risk: {risk_score}/100 ({risk_level})."
        )

    def chat_forensic_assistant(self, user_message: str, context: Dict = None) -> Dict:
        """
        Chat endpoint for forensic assistant - answers from real system context.
        """
        context = context or {}
        last_scrape = context.get("last_scrape") or {}
        analysis = context.get("latest_analysis") or {}
        stats = context.get("dashboard_stats") or {}
        scraper_logs = [item for item in (context.get("scraper_logs") or []) if isinstance(item, dict)]
        feature_snapshots = [item for item in (context.get("recent_feature_snapshots") or []) if isinstance(item, dict)]
        signature_matches = [item for item in (context.get("signature_matches") or []) if isinstance(item, dict)]
        virustotal_matches = [item for item in (context.get("virustotal_matches") or []) if isinstance(item, dict)]

        artifacts = last_scrape.get("artifacts") or {}
        evidence = self._extract_artifact_evidence(artifacts)
        c = evidence.get("counts", {})
        total_rows = (
            self._safe_int(c.get("process_total"))
            + self._safe_int(c.get("registry_total"))
            + self._safe_int(c.get("network_total"))
            + self._safe_int(c.get("event_total"))
        )

        if total_rows == 0 and not scraper_logs:
            return {
                "response": (
                    "No live system artifact data is available yet. Run Live Scan first, then ask again for "
                    "process, registry, network, event, or risk analysis."
                )
            }

        lower = str(user_message or "").lower()
        if any(k in lower for k in ["model status", "llm status", "which model", "active model", "offline model", "online model"]):
            status = self.get_provider_status()
            offline = status.get("offline") if isinstance(status.get("offline"), dict) else {}
            openrouter = status.get("openrouter") if isinstance(status.get("openrouter"), dict) else {}
            return {
                "response": (
                    f"LLM mode={status.get('provider_mode')} effective={status.get('effective_provider')}. "
                    f"offline={offline.get('provider')}:{offline.get('model')} "
                    f"(ready={offline.get('ready')}); "
                    f"online={openrouter.get('model')} (ready={openrouter.get('ready')})."
                ),
                "models": {
                    "mode": status.get("provider_mode"),
                    "effective": status.get("effective_provider"),
                    "offline": offline,
                    "online": openrouter,
                    "chat_force_hybrid": bool(status.get("chat_force_hybrid")),
                },
            }

        if any(k in lower for k in ["scraper log", "scan log", "collector log", "pipeline log"]):
            if not scraper_logs:
                return {"response": "No persisted scraper logs are available for the current case yet. Run Live Scan first."}
            preview = "; ".join(
                [
                    f"{str(row.get('level') or 'info').upper()} {row.get('module')}: {str(row.get('message') or '')[:90]}"
                    for row in scraper_logs[:4]
                ]
            )
            return {"response": f"Recent persisted scraper logs: {preview}."}

        if any(k in lower for k in ["signature", "ioc", "indicator", "vector match", "signature match"]):
            if not signature_matches:
                return {"response": "No signature matches were recorded in current case history. Run Live Scan first."}
            top = signature_matches[:5]
            preview = "; ".join(
                [
                    f"{str(row.get('signature_title') or row.get('signature_id') or 'signature')} "
                    f"(score={float(row.get('score') or 0.0):.2f}, evidence={row.get('evidence_ref') or 'n/a'})"
                    for row in top
                ]
            )
            return {"response": f"Top signature matches: {preview}."}

        if any(k in lower for k in ["virustotal", "vt", "reputation"]):
            if not virustotal_matches:
                return {"response": "No VirusTotal detections were recorded for the current case. Run Live Scan first."}
            top = virustotal_matches[:5]
            preview = "; ".join(
                [
                    f"{row.get('ioc_type')}:{row.get('ioc_value')} "
                    f"(malicious={int(row.get('malicious_count') or 0)}, suspicious={int(row.get('suspicious_count') or 0)})"
                    for row in top
                ]
            )
            return {"response": f"Top VirusTotal detections: {preview}."}

        rule_response = self._rule_based_chat_response(user_message, evidence, analysis, stats)
        verified_findings: List[str] = []
        citations: List[str] = []

        if self._safe_int(c.get("suspicious_processes")) > 0:
            proc = (evidence.get("suspicious_processes") or [{}])[0]
            verified_findings.append(
                f"Suspicious process indicators={self._safe_int(c.get('suspicious_processes'))}; "
                f"top={proc.get('name') or 'unknown'} pid={proc.get('pid')}"
            )
            if proc.get("pid"):
                citations.append(f"pid:{proc.get('pid')}")

        if self._safe_int(c.get("suspicious_registry")) > 0:
            reg = (evidence.get("suspicious_registry") or [{}])[0]
            verified_findings.append(
                f"Suspicious registry indicators={self._safe_int(c.get('suspicious_registry'))}"
            )
            if reg.get("key_path"):
                citations.append(str(reg.get("key_path")))

        if self._safe_int(c.get("suspicious_network")) > 0:
            net = (evidence.get("suspicious_network") or [{}])[0]
            verified_findings.append(
                f"Suspicious network indicators={self._safe_int(c.get('suspicious_network'))}; "
                f"top={net.get('remote_ip') or 'unknown'}:{net.get('remote_port') or 'n/a'}"
            )
            if net.get("remote_ip"):
                citations.append(f"{net.get('remote_ip')}:{net.get('remote_port')}")

        if self._safe_int(c.get("suspicious_events")) > 0:
            evt = (evidence.get("suspicious_events") or [{}])[0]
            verified_findings.append(
                f"Suspicious event indicators={self._safe_int(c.get('suspicious_events'))}; "
                f"top EventID={evt.get('event_id')}"
            )
            if evt.get("event_id"):
                citations.append(f"event:{evt.get('event_id')}")

        auth_failures = self._safe_int(c.get("auth_failures"))
        if auth_failures > 0:
            verified_findings.append(f"Authentication failures observed={auth_failures}")
            citations.append("event:4625")

        if signature_matches:
            top_sig = signature_matches[0]
            verified_findings.append(
                f"Signature matches={len(signature_matches)}; "
                f"top={top_sig.get('signature_title') or top_sig.get('signature_id')} "
                f"score={float(top_sig.get('score') or 0.0):.2f}"
            )
            if top_sig.get("evidence_ref"):
                citations.append(str(top_sig.get("evidence_ref")))

        if virustotal_matches:
            top_vt = virustotal_matches[0]
            verified_findings.append(
                f"VirusTotal hits={len(virustotal_matches)}; top={top_vt.get('ioc_type')}:{top_vt.get('ioc_value')} "
                f"malicious={int(top_vt.get('malicious_count') or 0)}, suspicious={int(top_vt.get('suspicious_count') or 0)}"
            )
            if top_vt.get("evidence_ref"):
                citations.append(str(top_vt.get("evidence_ref")))

        if not verified_findings:
            verified_findings.append("No high-confidence suspicious indicators observed in current evidence.")

        log_summary = [
            {
                "timestamp": row.get("ts") or row.get("timestamp"),
                "module": row.get("module"),
                "level": row.get("level"),
                "message": str(row.get("message") or "")[:220],
                "evidence_ref": row.get("evidence_ref") or "",
            }
            for row in scraper_logs[:12]
        ]
        feature_summary = []
        for snap in feature_snapshots[:8]:
            fv = snap.get("feature_vector") if isinstance(snap.get("feature_vector"), dict) else {}
            feature_summary.append(
                {
                    "created_at": snap.get("created_at"),
                    "process_count": self._safe_int(fv.get("process_count")),
                    "event_count": self._safe_int(fv.get("event_count")),
                    "network_count": self._safe_int(fv.get("network_count")),
                    "registry_count": self._safe_int(fv.get("registry_count")),
                    "auth_failures": self._safe_int(fv.get("auth_failures")),
                    "external_connections": self._safe_int(fv.get("external_connections")),
                }
            )

        signature_summary = [
            {
                "signature_id": row.get("signature_id") or "",
                "signature_title": row.get("signature_title") or row.get("title") or "",
                "severity": row.get("severity") or "",
                "score": float(row.get("score") or 0.0),
                "artifact_type": row.get("artifact_type") or "",
                "evidence_ref": row.get("evidence_ref") or "",
            }
            for row in signature_matches[:12]
        ]

        virustotal_summary = [
            {
                "ioc_type": row.get("ioc_type") or "",
                "ioc_value": row.get("ioc_value") or "",
                "severity": row.get("severity") or "",
                "malicious_count": int(row.get("malicious_count") or 0),
                "suspicious_count": int(row.get("suspicious_count") or 0),
                "evidence_ref": row.get("evidence_ref") or "",
            }
            for row in virustotal_matches[:12]
        ]

        prompt = f"""You are TraceMatrix's forensic AI assistant.
Answer ONLY from provided evidence. Do NOT invent hosts, files, users, Event IDs, IPs, commands, timelines, or baselines.
If data is missing, explicitly state "not observed in current scan".
Return JSON only.

USER QUESTION:
{user_message}

LIVE EVIDENCE SUMMARY:
{json.dumps({
    "counts": c,
    "suspicious_processes": evidence.get("suspicious_processes", [])[:8],
    "suspicious_registry": evidence.get("suspicious_registry", [])[:8],
    "suspicious_network": evidence.get("suspicious_network", [])[:8],
    "suspicious_events": evidence.get("suspicious_events", [])[:10],
    "correlations": evidence.get("correlations", [])[:6],
    "latest_analysis_risk_score": analysis.get("risk_score"),
    "scraper_logs": log_summary,
    "recent_feature_snapshots": feature_summary,
    "signature_matches": signature_summary,
    "virustotal_matches": virustotal_summary,
}, indent=2)}

Return JSON:
{{
  "analysis_points": ["detailed evidence-grounded point", "..."],
  "recommended_actions": ["action", "..."],
  "confidence": "high|medium|low",
  "verification_notes": ["note", "..."]
}}
"""

        result = self._call_hybrid(prompt, json_mode=True, mode_override=self._chat_mode_override())
        analysis_points: List[str] = []
        recommended_actions: List[str] = []
        verification_notes: List[str] = []
        confidence = "medium"
        models_used: Dict[str, Any] = {}
        model_info: Dict[str, Any] = {}
        model_mode = "rules_only"

        if result.get("success"):
            model_mode = str(result.get("provider") or "hybrid")
            if isinstance(result.get("models_used"), dict):
                models_used = result.get("models_used") or {}
            if isinstance(result.get("model_info"), dict):
                model_info = result.get("model_info") or {}

            parsed_candidates: List[Dict[str, Any]] = self._collect_parsed_candidates(result)

            confidence_rank = {"low": 0, "medium": 1, "high": 2}
            best_confidence = "medium"
            for parsed in parsed_candidates:
                for item in (parsed.get("analysis_points") or []):
                    value = str(item or "").strip()
                    if value and value not in analysis_points:
                        analysis_points.append(value)
                for item in (parsed.get("recommended_actions") or []):
                    value = str(item or "").strip()
                    if value and value not in recommended_actions:
                        recommended_actions.append(value)
                for item in (parsed.get("verification_notes") or []):
                    value = str(item or "").strip()
                    if value and value not in verification_notes:
                        verification_notes.append(value)
                conf_value = str(parsed.get("confidence") or "").lower()
                if conf_value in confidence_rank and confidence_rank[conf_value] > confidence_rank[best_confidence]:
                    best_confidence = conf_value

            confidence = best_confidence
            analysis_points = analysis_points[:8]
            recommended_actions = recommended_actions[:8]
            verification_notes = verification_notes[:6]

        if not analysis_points:
            analysis_points = [rule_response]
        if not recommended_actions:
            recommended_actions = [
                "Run a fresh Live Scan after reproducing suspicious behavior and compare deltas.",
                "Prioritize investigation on high/critical findings and high-score signature matches.",
                "Preserve evidence and export report with chain-of-custody before remediation actions.",
            ]
        if not verification_notes:
            verification_notes = ["Claims are restricted to observed artifacts and persisted signature/log records."]

        citations = list(dict.fromkeys([str(cite) for cite in citations if cite]))[:10]
        response_lines = [
            "Verified Findings:",
            *[f"- {item}" for item in verified_findings[:8]],
            "",
            "Detailed Analysis:",
            *[f"- {item}" for item in analysis_points[:8]],
            "",
            "Recommended Actions:",
            *[f"- {item}" for item in recommended_actions[:8]],
            "",
            "Verification:",
            f"- Confidence: {confidence.upper()}",
            f"- Model mode: {model_mode}",
            *[f"- {item}" for item in verification_notes[:6]],
        ]
        if citations:
            response_lines.append(f"- Evidence refs: {', '.join(citations)}")

        return {
            "response": "\n".join(response_lines).strip(),
            "sections": {
                "verified_findings": verified_findings[:8],
                "analysis_points": analysis_points[:8],
                "recommended_actions": recommended_actions[:8],
                "verification_notes": verification_notes[:6],
                "citations": citations,
            },
            "models": {
                "mode": model_mode,
                "used": models_used,
                "info": model_info,
                "dual_model_active": bool(models_used.get("offline")) and bool(models_used.get("online")),
            },
        }

    def _prepare_context(self, artifacts: Dict) -> Dict:
        """Build grounded context payload for LLM analysis."""
        evidence = self._extract_artifact_evidence(artifacts)
        return {
            "counts": evidence.get("counts", {}),
            "suspicious_processes": evidence.get("suspicious_processes", [])[:12],
            "suspicious_registry": evidence.get("suspicious_registry", [])[:12],
            "suspicious_network": evidence.get("suspicious_network", [])[:12],
            "suspicious_events": evidence.get("suspicious_events", [])[:20],
            "correlations": evidence.get("correlations", [])[:10],
            "evidence": evidence,
        }

    def _parse_llm_response(self, content: str) -> Dict:
        """Extract JSON from potential markdown wrapping."""
        try:
            content = (content or "").strip()
            if "```json" in content:
                content = content.split("```json", 1)[1].split("```", 1)[0]
            elif "```" in content:
                parts = content.split("```")
                if len(parts) >= 2:
                    content = parts[1]
            return json.loads(content.strip())
        except Exception as exc:
            logger.warning("Failed to parse LLM response as JSON: %s", exc)
            return {
                "risk_level": "UNKNOWN",
                "risk_score": 0,
                "summary": (content or "")[:500] if content else "No response from AI",
                "threats": [],
                "recommendations": [],
            }
