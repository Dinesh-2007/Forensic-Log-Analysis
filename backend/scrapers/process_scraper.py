"""
Process Tree Scraper: Extract parent/child process relationships
"""

import psutil
import os
from typing import Dict, List
from datetime import datetime

class ProcessScraper:
    """Collects live process tree data with forensic details"""
    
    def __init__(self):
        self.processes = {}
    
    def get_process_tree(self) -> Dict:
        """Build parent-child process tree"""
        tree = {}
        parent_name_cache: Dict[int, str] = {}
        try:
            for proc in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'cmdline', 'create_time']):
                try:
                    proc_info = proc.info
                    pid = proc_info['pid']
                    created = ''
                    try:
                        raw_created = proc_info.get('create_time')
                        if raw_created:
                            created = datetime.fromtimestamp(float(raw_created)).isoformat()
                    except Exception:
                        created = ''
                    tree[pid] = {
                        'pid': pid,
                        'ppid': proc_info['ppid'],
                        'name': proc_info['name'],
                        'exe': proc_info['exe'],
                        'cmdline': ' '.join(proc_info['cmdline']) if proc_info['cmdline'] else '',
                        'created': created,
                        'forensic_flags': self._check_forensic_flags(proc_info, parent_name_cache),
                        'context_flags': self._build_context_flags(proc_info),
                    }
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            
            return self._build_hierarchy(tree)
        except Exception as e:
            return {"error": str(e)}
    
    def _build_hierarchy(self, flat_tree: Dict) -> Dict:
        """Convert flat process list to hierarchical tree"""
        root_processes = []
        
        for pid, proc_info in flat_tree.items():
            ppid = proc_info['ppid']
            if ppid is None or ppid not in flat_tree:
                root_processes.append(proc_info)
            else:
                if 'children' not in flat_tree[ppid]:
                    flat_tree[ppid]['children'] = []
                flat_tree[ppid]['children'].append(proc_info)
        
        return {"root_processes": root_processes}
    
    def _check_forensic_flags(self, proc_info: Dict, parent_name_cache: Dict[int, str]) -> List[str]:
        """Flag suspicious process patterns"""
        flags = []
        exe = proc_info['exe'] or ''
        name = proc_info['name'] or ''
        lower_name = name.lower()
        cmdline = ' '.join(proc_info['cmdline']) if proc_info['cmdline'] else ''

        # Suspicious process names
        suspicious_processes = {
            'psexec.exe',
            'mimikatz.exe',
            'lazagne.exe',
            'xmrig',
            'kinsing',
            'masscan',
        }

        # Suspicious command patterns
        suspicious_patterns = [
            'base64',
            'encoded',
            'obfuscated',
            '-nop',
            '-enc',
            '/dev/tcp/',
            'python -c',
            'perl -e',
            'bash -c',
            'curl http',
            'wget http',
        ]

        if lower_name in suspicious_processes:
            flags.append('MALWARE_SIGNATURE')

        if any(pattern in cmdline.lower() for pattern in suspicious_patterns):
            flags.append('OBFUSCATED_COMMAND')

        if 'temp' in exe.lower() or 'appdata' in exe.lower():
            flags.append('NON_STANDARD_PATH')

        # LINUX SPECIFIC CHECKS
        if os.name != 'nt':
            # Check for deleted executables (common in Linux malware)
            # cmdline often shows " (deleted)"
            if ' (deleted)' in exe:
                flags.append('DELETED_EXECUTABLE_RUNNING')

            # Check for dev/shm execution (common tmpfs location for malware)
            if '/dev/shm' in exe:
                flags.append('DEV_SHM_EXECUTION')

            # Suspicious parents on Linux
            # e.g. web server spawning shell
            ppid = proc_info.get('ppid')
            if ppid and isinstance(ppid, int):
                parent_name = parent_name_cache.get(ppid)
                if parent_name is None:
                    try:
                        parent_name = psutil.Process(ppid).name().lower()
                    except Exception:
                        parent_name = ''
                    parent_name_cache[ppid] = parent_name
                if parent_name in {'apache2', 'nginx', 'httpd', 'www-data'} and \
                   lower_name in {'sh', 'bash', 'dash', 'python', 'perl', 'php'}:
                    flags.append('WEB_SERVER_SPAWN')

        return flags

    def _build_context_flags(self, proc_info: Dict) -> List[str]:
        """Add non-alerting context tags for process visibility in UI."""
        tags: List[str] = []
        exe = str(proc_info.get('exe') or '')
        cmdline = ' '.join(proc_info.get('cmdline') or []) if proc_info.get('cmdline') else ''
        name = str(proc_info.get('name') or '')
        lower_name = name.lower()
        ppid = int(proc_info.get('ppid') or 0)

        if os.name != 'nt':
            kernel_prefixes = (
                'kworker',
                'ksoftirqd',
                'migration',
                'rcu',
                'watchdog',
                'cpuhp',
                'kcompactd',
                'kswapd',
                'kthreadd',
            )
            if (not exe) and (not cmdline) and (ppid in {0, 2} or lower_name.startswith(kernel_prefixes)):
                tags.append('KERNEL_THREAD')

        lower_exe = exe.lower()
        if lower_exe:
            if lower_exe.startswith(('/usr/bin/', '/usr/sbin/', '/bin/', '/sbin/', '/usr/lib/')):
                tags.append('SYSTEM_BINARY')
            elif lower_exe.startswith(('/home/', '/tmp/', '/var/tmp/', '/dev/shm/')):
                tags.append('USER_SPACE_BINARY')
        elif cmdline:
            tags.append('CMDLINE_ONLY')

        # Keep stable and compact.
        deduped: List[str] = []
        seen = set()
        for tag in tags:
            if tag in seen:
                continue
            seen.add(tag)
            deduped.append(tag)
        return deduped[:4]
