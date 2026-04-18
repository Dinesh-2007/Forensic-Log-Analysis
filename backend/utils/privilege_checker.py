"""
Privilege Checker: Verify and handle admin privileges for forensic scraping
Provides graceful error handling and instructions for UAC elevation
"""

import os
import ctypes
import logging
from typing import Dict, Tuple

logger = logging.getLogger(__name__)

def is_admin() -> bool:
    """Check if the current process has admin privileges"""
    try:
        if os.name == 'nt':
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except:
        return False

def get_privilege_status() -> Dict:
    """Return detailed privilege status and instructions"""
    admin = is_admin()
    current_user = os.getenv('USERNAME') or os.getenv('USER') or 'Unknown'
    is_windows = os.name == 'nt'
    elevation_method = "UAC (User Account Control)" if is_windows else "sudo"
    if is_windows:
        instructions = (
            "To enable full forensic scraping capabilities:\n\n"
            "1. Close all TraceMatrix windows\n"
            "2. Right-click on Command Prompt/PowerShell\n"
            "3. Select 'Run as Administrator'\n"
            "4. Navigate to the backend folder:\n"
            f"   cd {os.getcwd()}\n"
            "5. Start the server:\n"
            "   python main.py\n\n"
            "Then refresh your browser and try Live Scraping again."
        )
    else:
        instructions = (
            "To enable full forensic scraping capabilities on Linux:\n\n"
            "1. Stop the backend if running\n"
            "2. Start backend with sudo:\n"
            f"   cd {os.getcwd()}\n"
            "   sudo ./run_linux.sh\n"
            "3. Refresh the dashboard and run Live Scan again."
        )
    
    status = {
        "has_admin": admin,
        "message": "Admin privileges detected - Full scraping enabled" if admin else "Admin privileges required - Limited functionality",
        "details": {
            "current_user": current_user,
            "admin_required": True,
            "elevation_method": elevation_method
        },
        "instructions": instructions if not admin else None
    }
    
    # Keep privilege logging concise to avoid high-volume log overhead.
    if admin:
        logger.debug(
            "Privilege check: admin=%s user=%s os=%s method=%s",
            status["has_admin"],
            status["details"]["current_user"],
            os.name,
            status["details"]["elevation_method"],
        )
    
    return status

def check_scraping_permission(scrape_type: str) -> Tuple[bool, str]:
    """
    Check if specific scraping is allowed
    Returns: (allowed: bool, message: str)
    """
    admin = is_admin()
    
    permissions = {
        'event_logs': True, # Try best effort
        'registry': True,   # Try best effort
        'network': True,    # Try best effort
        'processes': True,
        'disks': True
    }
    
    allowed = permissions.get(scrape_type, False)
    
    # Keep permission logs concise; full metadata is not needed on every call.
    if admin and allowed:
        logger.debug("Scraping permission granted: %s", scrape_type)
    
    if not allowed:
        return False, f"{scrape_type.replace('_', ' ').title()} scraping requires admin privileges"
    
    return True, f"{scrape_type.replace('_', ' ').title()} scraping enabled"
