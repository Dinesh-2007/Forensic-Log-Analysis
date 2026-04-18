"""
Export Manager: Generate forensic-sound exports with SHA-256 integrity
Supports: CSV, Excel, PDF, JSON formats
Implements: Chain of Custody logging, Case Metadata, MITRE ATT&CK mapping
"""

import os
import json
import hashlib
import csv
from datetime import datetime
from typing import Dict, Optional, List, Any

import pandas as pd

class ExportManager:
    """Generates court-ready forensic exports with integrity seals"""
    
    # Tool metadata
    TOOL_VERSION = "TraceMatrix v1.2"
    TOOL_DEPENDENCIES = {
        'Pandas': '2.x',
        'FastAPI': '0.x',
        'Uvicorn': '0.x',
    }
    
    def __init__(self):
        self.export_log_path = "./forensic_exports/chain_of_custody.csv"
        os.makedirs("./forensic_exports", exist_ok=True)
        self._init_custody_log()
    
    def _init_custody_log(self):
        """Initialize Chain of Custody log"""
        if not os.path.exists(self.export_log_path):
            with open(self.export_log_path, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=[
                    'export_date', 'file_name', 'case_id', 'investigator',
                    'export_format', 'file_hash_sha256', 'file_size_bytes'
                ])
                writer.writeheader()
    
    def generate_export(self, case_id: str, investigator_name: str, 
                       export_format: str, export_type: str, 
                       data: Optional[Dict] = None) -> str:
        """
        Generate forensic export with integrity seal
        Returns: Path to generated file
        """
        
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{case_id}_{export_type}_{timestamp_str}"
        
        # Generate court-ready export
        if export_format == 'csv':
            file_path = self._generate_csv_export(filename, case_id, investigator_name, data)
        elif export_format == 'excel':
            file_path = self._generate_excel_export(filename, case_id, investigator_name, data)
        elif export_format == 'pdf':
            file_path = self._generate_pdf_export(filename, case_id, investigator_name, data)
        elif export_format == 'json':
            file_path = self._generate_json_export(filename, case_id, investigator_name, data)
        else:
            raise ValueError(f"Unsupported export format: {export_format}")
        
        # Calculate integrity hash
        file_hash = self._calculate_file_hash(file_path)
        file_size = os.path.getsize(file_path)
        
        # Log to Chain of Custody
        self._log_to_custody(
            export_date=datetime.now().isoformat(),
            file_name=os.path.basename(file_path),
            case_id=case_id,
            investigator=investigator_name,
            export_format=export_format,
            file_hash=file_hash,
            file_size=file_size
        )
        
        return file_path
    
    def _generate_csv_export(self, filename: str, case_id: str, 
                            investigator: str, data: Optional[Dict]) -> str:
        """Generate CSV export with metadata header"""
        file_path = f"./forensic_exports/{filename}.csv"
        data = data if isinstance(data, dict) else {}
        events: List[Dict[str, Any]] = []
        for key in ("events", "findings", "timeline"):
            source_rows = data.get(key)
            if isinstance(source_rows, list):
                for row in source_rows:
                    if isinstance(row, dict):
                        events.append(row)
                if events:
                    break
        
        with open(file_path, 'w', newline='') as f:
            writer = csv.writer(f)
            
            # Write forensic header
            writer.writerow(['FORENSIC ANALYSIS EXPORT'])
            writer.writerow(['CASE METADATA'])
            writer.writerow(['Case ID', case_id])
            writer.writerow(['Investigator Name', investigator])
            writer.writerow(['Export Date', datetime.now().isoformat()])
            writer.writerow(['Tool Version', self.TOOL_VERSION])
            writer.writerow([''])
            
            writer.writerow(['TOOL DEPENDENCIES'])
            for lib, version in self.TOOL_DEPENDENCIES.items():
                writer.writerow([lib, version])
            writer.writerow([''])
            
            writer.writerow(['EVENTS AND FINDINGS'])
            writer.writerow(['Timestamp', 'Event Type', 'Severity', 'Risk Score', 
                           'Process Name', 'Source IP', 'Destination IP', 
                           'MITRE ATT&CK', 'XAI Justification'])
            
            for event in events:
                writer.writerow([
                    event.get('timestamp', ''),
                    event.get('event_type', event.get('type', '')),
                    event.get('severity', ''),
                    event.get('risk_score', event.get('score', '')),
                    event.get('process_name', ''),
                    event.get('source_ip', ''),
                    event.get('destination_ip', ''),
                    event.get('mitre_technique', ''),
                    event.get('explanation', event.get('details', ''))
                ])
        
        return file_path
    
    def _generate_excel_export(self, filename: str, case_id: str, 
                              investigator: str, data: Optional[Dict]) -> str:
        """Generate Excel export with multiple sheets"""
        file_path = f"./forensic_exports/{filename}.xlsx"
        data = data if isinstance(data, dict) else {}
        
        with pd.ExcelWriter(file_path, engine='openpyxl') as writer:
            # Metadata sheet
            metadata_df = pd.DataFrame([
                {'Parameter': 'Case ID', 'Value': case_id},
                {'Parameter': 'Investigator', 'Value': investigator},
                {'Parameter': 'Export Date', 'Value': datetime.now().isoformat()},
                {'Parameter': 'Tool Version', 'Value': self.TOOL_VERSION},
            ])
            metadata_df.to_excel(writer, sheet_name='Metadata', index=False)
            
            # Findings sheet
            events = data.get("events")
            if not isinstance(events, list):
                events = data.get("findings")
            if isinstance(events, list) and events:
                findings_df = pd.DataFrame(events)
                findings_df.to_excel(writer, sheet_name='Findings', index=False)
            
            # Chain of Custody sheet
            if os.path.exists(self.export_log_path):
                custody_df = pd.read_csv(self.export_log_path)
                custody_df.to_excel(writer, sheet_name='Chain of Custody', index=False)
        
        return file_path
    
    def _generate_pdf_export(self, filename: str, case_id: str, 
                            investigator: str, data: Optional[Dict]) -> str:
        """Generate PDF report with infection timeline visualization"""
        file_path = f"./forensic_exports/{filename}.pdf"
        data = data if isinstance(data, dict) else {}
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.pdfgen import canvas
        except Exception as exc:
            raise RuntimeError("PDF export requires reportlab; install backend dependencies.") from exc

        findings = data.get("findings")
        if not isinstance(findings, list):
            findings = data.get("events")
        if not isinstance(findings, list):
            findings = []

        pdf = canvas.Canvas(file_path, pagesize=A4)
        width, height = A4
        y = height - 48
        line_height = 16

        def write_line(text: str, font: str = "Helvetica", size: int = 10):
            nonlocal y
            if y < 60:
                pdf.showPage()
                y = height - 48
            pdf.setFont(font, size)
            pdf.drawString(40, y, str(text)[:1200])
            y -= line_height

        write_line("FORENSIC ANALYSIS REPORT", "Helvetica-Bold", 14)
        write_line(f"Case ID: {case_id}")
        write_line(f"Investigator: {investigator}")
        write_line(f"Export Date: {datetime.now().isoformat()}")
        write_line(f"Tool Version: {self.TOOL_VERSION}")
        write_line("")
        write_line("Top Findings", "Helvetica-Bold", 12)
        if findings:
            for idx, finding in enumerate(findings[:50], start=1):
                if not isinstance(finding, dict):
                    write_line(f"{idx}. {str(finding)}")
                    continue
                ts = finding.get("timestamp") or finding.get("Timestamp") or ""
                sev = finding.get("severity") or finding.get("Level") or "unknown"
                details = finding.get("details") or finding.get("event_type") or finding.get("type") or ""
                write_line(f"{idx}. [{sev}] {ts} {details}")
        else:
            write_line("No findings included in export payload.")
        write_line("")
        write_line("Recommendations", "Helvetica-Bold", 12)
        write_line("1. Preserve volatile memory and endpoint logs.")
        write_line("2. Isolate confirmed malicious hosts and IOC destinations.")
        write_line("3. Validate indicators against known-good baseline before containment rollback.")
        pdf.save()
        
        return file_path
    
    def _generate_json_export(self, filename: str, case_id: str, 
                             investigator: str, data: Optional[Dict]) -> str:
        """Generate JSON export for API consumption"""
        file_path = f"./forensic_exports/{filename}.json"
        data = data if isinstance(data, dict) else {}
        raw_risk = float(data.get('risk_score', data.get('score', 0)) or 0)
        confidence = raw_risk / 100.0 if raw_risk > 1 else raw_risk
        confidence = max(0.0, min(1.0, confidence))
        
        export_data = {
            'case_metadata': {
                'case_id': case_id,
                'investigator_name': investigator,
                'export_timestamp': datetime.now().isoformat(),
                'tool_version': self.TOOL_VERSION,
                'dependencies': self.TOOL_DEPENDENCIES
            },
            'ai_verdict': {
                'classification': 'malicious' if confidence >= 0.5 else 'benign',
                'confidence_score': confidence,
                'infection_probability': f"{confidence * 100:.1f}%"
            },
            'findings': data or {},
            'integrity_seal': {
                'algorithm': 'SHA-256',
                'hash': ''  # Will be set after file write
            }
        }
        
        with open(file_path, 'w') as f:
            json.dump(export_data, f, indent=2)

        export_data['integrity_seal']['hash'] = self._calculate_file_hash(file_path)
        with open(file_path, 'w') as f:
            json.dump(export_data, f, indent=2)
        
        return file_path
    
    def _calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA-256 hash of file"""
        sha256_hash = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    
    def _log_to_custody(self, export_date: str, file_name: str, case_id: str,
                       investigator: str, export_format: str, 
                       file_hash: str, file_size: int):
        """Log export to Chain of Custody"""
        with open(self.export_log_path, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'export_date', 'file_name', 'case_id', 'investigator',
                'export_format', 'file_hash_sha256', 'file_size_bytes'
            ])
            writer.writerow({
                'export_date': export_date,
                'file_name': file_name,
                'case_id': case_id,
                'investigator': investigator,
                'export_format': export_format,
                'file_hash_sha256': file_hash,
                'file_size_bytes': file_size
            })
    
    def get_chain_of_custody(self) -> list:
        """Retrieve Chain of Custody log"""
        if os.path.exists(self.export_log_path):
            return pd.read_csv(self.export_log_path).to_dict('records')
        return []
