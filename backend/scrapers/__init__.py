"""
Scrapers package initialization
Windows-specific scrapers are optional (graceful fallback)
"""

import sys
import os

Platform = sys.platform

# 1. PROCESS SCRAPER (Cross-Platform via psutil)
try:
    from .process_scraper import ProcessScraper
except ImportError:
    ProcessScraper = None

# 2. NETWORK SCRAPER (Cross-Platform via psutil)
try:
    from .network_scraper import NetworkScraper
except ImportError:
    NetworkScraper = None

# 3. HISTORY SCRAPER (Windows specific for now, maybe browser later)
try:
    from .history_scraper import AdvancedHistoryScraper
except ImportError:
    AdvancedHistoryScraper = None

# 4. REGISTRY SCRAPER (Windows specific)
try:
    from .registry_scraper import RegistryScraper
except ImportError:
    RegistryScraper = None

# 5. EVENT LOG SCRAPER (Windows specific)
try:
    from .event_log_scraper import EventLogScraper
except ImportError:
    EventLogScraper = None

try:
    from .forensic_image_analyzer import ForensicImageAnalyzer
except ImportError:
    ForensicImageAnalyzer = None

try:
    from .linux_scrapers import LinuxEventLogScraper, LinuxPersistenceScraper, LinuxHistoryScraper
except ImportError:
    LinuxEventLogScraper = None
    LinuxPersistenceScraper = None
    LinuxHistoryScraper = None

__all__ = [
    'ProcessScraper',
    'RegistryScraper',
    'NetworkScraper',
    'EventLogScraper',
    'AdvancedHistoryScraper',
    'ForensicImageAnalyzer',
    'LinuxEventLogScraper',
    'LinuxPersistenceScraper',
    'LinuxHistoryScraper',
]
