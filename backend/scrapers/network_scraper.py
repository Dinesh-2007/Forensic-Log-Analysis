"""
Network Scraper: Extract active socket connections and remote IPs
"""

import psutil
import os
import socket
import importlib
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime, timezone

class NetworkScraper:
    """Collects live network connection data"""
    
    def __init__(self):
        self.connections = []
        self._pid_name_cache: Dict[int, str] = {}
        self._dns_cache: Dict[str, str] = {}
    
    def get_active_connections(
        self,
        include_packet_capture: bool = False,
        packet_sample: int = 64,
        packet_timeout: float = 1.5,
    ) -> Dict:
        """Get active network connections and optional packet-capture summary."""
        active_conns = []
        warnings: List[str] = []
        scrape_ts = datetime.now(timezone.utc).isoformat()
        self._pid_name_cache.clear()
        self._dns_cache.clear()
        
        try:
            rows = psutil.net_connections(kind='inet')
        except (PermissionError, psutil.AccessDenied):
            return {"error": "Insufficient permissions for network enumeration"}
        except Exception as exc:
            return {"error": f"Network enumeration failed: {exc}"}

        for conn in rows:
            try:
                # Filter out None values and listening ports.
                if conn.raddr:
                    local_ip, local_port = self._extract_ip_port(conn.laddr)
                    remote_ip, remote_port = self._extract_ip_port(conn.raddr)
                    if remote_port is None:
                        continue
                    if not remote_ip:
                        continue
                    connection_data = {
                        'local_ip': local_ip,
                        'local_port': local_port,
                        'remote_ip': remote_ip,
                        'remote_port': remote_port,
                        'protocol': self._resolve_protocol(conn.type),
                        'state': conn.status,
                        'pid': conn.pid,
                        'process_name': self._get_process_name(conn.pid),
                        'hostname': self._reverse_dns(remote_ip),
                        'forensic_flags': self._check_network_anomalies(conn),
                        'timestamp': scrape_ts,
                    }
                    active_conns.append(connection_data)
            except Exception as exc:
                # Skip only the problematic row and continue collecting.
                if len(warnings) < 8:
                    warnings.append(f"Skipped one network row: {exc}")
                continue
        
        result = {
            "connections": active_conns,
            "total_count": len(active_conns),
            "timestamp": scrape_ts,
        }
        if warnings:
            result["warnings"] = warnings
        if include_packet_capture:
            result["packet_capture"] = self._capture_packet_sample(
                max_packets=packet_sample,
                timeout_seconds=packet_timeout,
            )
        return result
    
    def _get_process_name(self, pid: Optional[int]) -> str:
        """Get process name from PID"""
        if not pid or pid <= 0:
            return "SYSTEM"
        cached = self._pid_name_cache.get(int(pid))
        if cached is not None:
            return cached
        try:
            name = psutil.Process(int(pid)).name()
        except Exception:
            name = "UNKNOWN"
        self._pid_name_cache[int(pid)] = name
        return name

    @staticmethod
    def _extract_ip_port(addr) -> Tuple[str, Optional[int]]:
        if not addr:
            return "", None
        ip = getattr(addr, "ip", None)
        port = getattr(addr, "port", None)
        if ip is None or port is None:
            try:
                ip = addr[0]
                port = addr[1]
            except Exception:
                return "", None
        try:
            return str(ip), int(port)
        except Exception:
            return str(ip), None

    @staticmethod
    def _resolve_protocol(sock_type: int) -> str:
        if sock_type == socket.SOCK_STREAM:
            return "TCP"
        if sock_type == socket.SOCK_DGRAM:
            return "UDP"
        return str(sock_type)

    def _reverse_dns(self, ip_addr: str) -> str:
        ip_txt = str(ip_addr or "").strip()
        if not ip_txt:
            return ""
        cached = self._dns_cache.get(ip_txt)
        if cached is not None:
            return cached
        try:
            host = socket.gethostbyaddr(ip_txt)[0]
        except Exception:
            host = ""
        self._dns_cache[ip_txt] = host
        return host
    
    def _check_network_anomalies(self, conn) -> List[str]:
        """Flag suspicious network patterns"""
        flags = []
        _, remote_port = self._extract_ip_port(conn.raddr)
        if remote_port is None:
            return flags
        
        # Non-standard ports
        suspicious_ports = [4444, 5555, 6666, 8080, 9999, 31337, 666]
        if remote_port in suspicious_ports:
            flags.append('NON_STANDARD_PORT')
        
        # High port numbers (might indicate P2P or C2)
        if remote_port > 50000:
            flags.append('ELEVATED_PORT')
        
        # LINUX SPECIFIC CHECKS
        if os.name != 'nt':
            if remote_port == 22:
                flags.append('SSH_CONNECTION')
            if remote_port == 23:
                flags.append('TELNET_CONNECTION')
        
        return flags

    def _capture_packet_sample(self, max_packets: int = 64, timeout_seconds: float = 1.5) -> Dict[str, Any]:
        """
        Best-effort packet capture summary.
        Requires scapy + elevated privileges (Npcap/WinPcap on Windows, root/cap_net_raw on Linux).
        """
        capped_packets = max(8, min(400, int(max_packets or 64)))
        capped_timeout = max(0.5, min(10.0, float(timeout_seconds or 1.5)))
        snapshot_ts = datetime.now(timezone.utc).isoformat()

        try:
            scapy_all = importlib.import_module("scapy.all")
        except Exception:
            return {
                "status": "unavailable",
                "reason": "scapy_not_installed",
                "captured_packets": 0,
                "timestamp": snapshot_ts,
            }

        if os.name != "nt":
            try:
                if hasattr(os, "geteuid") and os.geteuid() != 0:
                    return {
                        "status": "permission_required",
                        "reason": "root_or_cap_net_raw_required",
                        "captured_packets": 0,
                        "timestamp": snapshot_ts,
                    }
            except Exception:
                pass

        protocol_counts: Dict[str, int] = {}
        source_counts: Dict[str, int] = {}
        dest_counts: Dict[str, int] = {}
        captured = 0

        ip_layer = getattr(scapy_all, "IP", None)
        ipv6_layer = getattr(scapy_all, "IPv6", None)
        tcp_layer = getattr(scapy_all, "TCP", None)
        udp_layer = getattr(scapy_all, "UDP", None)
        icmp_layer = getattr(scapy_all, "ICMP", None)
        icmpv6_layer = getattr(scapy_all, "ICMPv6Unknown", None)

        def _inc(bucket: Dict[str, int], key: str) -> None:
            if not key:
                return
            bucket[key] = int(bucket.get(key, 0)) + 1

        def _classify_packet(pkt: Any) -> None:
            nonlocal captured
            captured += 1
            proto = "OTHER"
            src_ip = ""
            dst_ip = ""
            try:
                if tcp_layer and pkt.haslayer(tcp_layer):
                    proto = "TCP"
                elif udp_layer and pkt.haslayer(udp_layer):
                    proto = "UDP"
                elif icmp_layer and pkt.haslayer(icmp_layer):
                    proto = "ICMP"
                elif icmpv6_layer and pkt.haslayer(icmpv6_layer):
                    proto = "ICMPV6"

                if ip_layer and pkt.haslayer(ip_layer):
                    layer = pkt.getlayer(ip_layer)
                    src_ip = str(getattr(layer, "src", "") or "")
                    dst_ip = str(getattr(layer, "dst", "") or "")
                elif ipv6_layer and pkt.haslayer(ipv6_layer):
                    layer = pkt.getlayer(ipv6_layer)
                    src_ip = str(getattr(layer, "src", "") or "")
                    dst_ip = str(getattr(layer, "dst", "") or "")
            except Exception:
                proto = "OTHER"
            _inc(protocol_counts, proto)
            _inc(source_counts, src_ip)
            _inc(dest_counts, dst_ip)

        try:
            scapy_all.sniff(
                store=False,
                timeout=capped_timeout,
                count=capped_packets,
                prn=_classify_packet,
            )
        except Exception as exc:
            return {
                "status": "error",
                "reason": "capture_failed",
                "message": str(exc)[:220],
                "captured_packets": captured,
                "timestamp": snapshot_ts,
            }

        top_sources = [
            {"ip": ip, "count": count}
            for ip, count in sorted(source_counts.items(), key=lambda item: item[1], reverse=True)[:8]
        ]
        top_destinations = [
            {"ip": ip, "count": count}
            for ip, count in sorted(dest_counts.items(), key=lambda item: item[1], reverse=True)[:8]
        ]
        return {
            "status": "ok",
            "captured_packets": int(captured),
            "protocol_counts": protocol_counts,
            "top_sources": top_sources,
            "top_destinations": top_destinations,
            "sample_window_seconds": capped_timeout,
            "timestamp": snapshot_ts,
        }
