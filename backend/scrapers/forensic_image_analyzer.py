"""
Forensic Image Analyzer (Option 3)
Best-effort parser for disk images:
- E01 (via optional pyewf + pytsk3)
- DD/RAW/IMG (via optional pytsk3)
- VHD/VHDX (metadata + optional pytsk3 attempt)
"""

from __future__ import annotations

import hashlib
import importlib
import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


class ForensicImageAnalyzer:
    """Analyze forensic disk images and extract high-value artifacts."""

    SUPPORTED_EXTENSIONS = {
        ".e01": "E01",
        ".ex01": "E01",
        ".dd": "DD",
        ".img": "RAW",
        ".raw": "RAW",
        ".001": "RAW",
        ".vhd": "VHD",
        ".vhdx": "VHDX",
        ".vmdk": "VMDK",
    }

    REGISTRY_HIVE_NAMES = {"SYSTEM", "SOFTWARE", "SAM", "SECURITY", "NTUSER.DAT", "USRCLASS.DAT"}

    def analyze_image(self, image_path: str, max_entries: int = 2000) -> Dict[str, Any]:
        """Analyze a single forensic image path."""
        if not image_path:
            return {"error": "No image path provided"}
        if not os.path.exists(image_path):
            return {"error": f"Image not found: {image_path}"}

        fmt = self.detect_format(image_path)
        size_bytes = os.path.getsize(image_path)
        result: Dict[str, Any] = {
            "image_path": image_path,
            "format": fmt,
            "size_bytes": size_bytes,
            "sha256_head": self._sha256_head(image_path),
            "timestamp": datetime.utcnow().isoformat(),
            "artifacts": {
                "files": [],
                "event_logs": [],
                "registry_hives": [],
            },
            "warnings": [],
        }

        pytsk3 = self._optional_module("pytsk3")
        pyewf = self._optional_module("pyewf")

        if pytsk3 is None:
            result["warnings"].append("pytsk3 is not installed; filesystem extraction is metadata-only")
            return result

        try:
            if fmt == "E01":
                if pyewf is None:
                    result["warnings"].append("pyewf is not installed; cannot parse E01 directly")
                    return result
                img_info = self._open_e01_image(pytsk3, pyewf, image_path)
                if img_info is None:
                    result["warnings"].append("Failed to open E01 image")
                    return result
                files, evtx, hives, warns = self._extract_files_from_img_info(pytsk3, img_info, max_entries=max_entries)
                result["artifacts"]["files"] = files
                result["artifacts"]["event_logs"] = evtx
                result["artifacts"]["registry_hives"] = hives
                result["warnings"].extend(warns)
                try:
                    img_info.close()
                except Exception:
                    pass
                return result

            # DD/RAW/VHD/VHDX best-effort through pytsk3 Img_Info
            img_info = pytsk3.Img_Info(image_path)
            files, evtx, hives, warns = self._extract_files_from_img_info(pytsk3, img_info, max_entries=max_entries)
            result["artifacts"]["files"] = files
            result["artifacts"]["event_logs"] = evtx
            result["artifacts"]["registry_hives"] = hives
            result["warnings"].extend(warns)
            try:
                img_info.close()
            except Exception:
                pass
        except Exception as exc:
            result["warnings"].append(f"Image parse failed: {exc}")

        return result

    def analyze_many(self, paths: List[str], max_entries_per_image: int = 800) -> List[Dict[str, Any]]:
        out = []
        for path in paths:
            out.append(self.analyze_image(path, max_entries=max_entries_per_image))
        return out

    def discover_images(self, search_dir: str = "./datasets", max_files: int = 10) -> List[str]:
        if not os.path.isdir(search_dir):
            return []
        found: List[str] = []
        for name in os.listdir(search_dir):
            ext = os.path.splitext(name)[1].lower()
            if ext in self.SUPPORTED_EXTENSIONS:
                found.append(os.path.join(search_dir, name))
            if len(found) >= max_files:
                break
        return found

    def detect_format(self, image_path: str) -> str:
        ext = os.path.splitext(image_path)[1].lower()
        return self.SUPPORTED_EXTENSIONS.get(ext, "UNKNOWN")

    @staticmethod
    def _optional_module(name: str):
        try:
            return importlib.import_module(name)
        except Exception:
            return None

    def _sha256_head(self, image_path: str, read_bytes: int = 1024 * 1024) -> str:
        hasher = hashlib.sha256()
        try:
            with open(image_path, "rb") as fh:
                chunk = fh.read(read_bytes)
                hasher.update(chunk)
        except Exception:
            return ""
        return hasher.hexdigest()

    def _open_e01_image(self, pytsk3, pyewf, image_path: str):
        try:
            ewf_filenames = pyewf.glob(image_path)
            ewf_handle = pyewf.handle()
            ewf_handle.open(ewf_filenames)
        except Exception:
            return None

        class EWFImgInfo(pytsk3.Img_Info):
            def __init__(self, ewf_handle):
                self._ewf_handle = ewf_handle
                super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

            def close(self):
                self._ewf_handle.close()

            def read(self, offset, size):
                self._ewf_handle.seek(offset)
                return self._ewf_handle.read(size)

            def get_size(self):
                return self._ewf_handle.get_media_size()

        return EWFImgInfo(ewf_handle)

    def _extract_files_from_img_info(self, pytsk3, img_info, max_entries: int = 1500) -> Tuple[List[Dict[str, Any]], List[str], List[str], List[str]]:
        warnings: List[str] = []
        files: List[Dict[str, Any]] = []
        event_logs: List[str] = []
        registry_hives: List[str] = []

        fs_objects = []
        try:
            fs_objects.append(pytsk3.FS_Info(img_info))
        except Exception:
            # Try partition-aware read
            try:
                volume = pytsk3.Volume_Info(img_info)
                for part in volume:
                    desc = part.desc.decode("utf-8", errors="ignore") if isinstance(part.desc, bytes) else str(part.desc)
                    if part.len <= 0:
                        continue
                    if "Unallocated" in desc or "Meta" in desc:
                        continue
                    try:
                        fs_objects.append(pytsk3.FS_Info(img_info, offset=part.start * 512))
                    except Exception:
                        continue
            except Exception as exc:
                warnings.append(f"Unable to enumerate filesystem: {exc}")

        if not fs_objects:
            return files, event_logs, registry_hives, warnings

        for fs in fs_objects:
            if len(files) >= max_entries:
                break
            self._walk_fs(pytsk3, fs, "/", files, event_logs, registry_hives, max_entries=max_entries, max_depth=3)

        # Deduplicate quickly
        files = self._dedup_by_key(files, key_fields=["path", "modified"])
        event_logs = sorted(set(event_logs))
        registry_hives = sorted(set(registry_hives))
        return files[:max_entries], event_logs[:max_entries], registry_hives[:max_entries], warnings

    def _walk_fs(
        self,
        pytsk3,
        fs,
        path: str,
        files: List[Dict[str, Any]],
        event_logs: List[str],
        registry_hives: List[str],
        max_entries: int,
        max_depth: int,
        depth: int = 0,
    ):
        if depth > max_depth or len(files) >= max_entries:
            return
        try:
            directory = fs.open_dir(path=path)
        except Exception:
            return

        for entry in directory:
            if len(files) >= max_entries:
                break
            try:
                if not hasattr(entry, "info") or entry.info.name is None:
                    continue
                raw_name = entry.info.name.name
                if raw_name in (b".", b"..", ".", ".."):
                    continue
                name = raw_name.decode("utf-8", errors="ignore") if isinstance(raw_name, bytes) else str(raw_name)
                if not name:
                    continue

                full_path = path.rstrip("/") + "/" + name if path != "/" else "/" + name

                meta = entry.info.meta
                if meta is None:
                    continue
                is_dir = meta.type == pytsk3.TSK_FS_META_TYPE_DIR
                size = int(meta.size or 0)

                created = self._epoch_to_iso(meta.crtime)
                modified = self._epoch_to_iso(meta.mtime)
                accessed = self._epoch_to_iso(meta.atime)
                deleted = bool(meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)

                files.append({
                    "path": full_path,
                    "name": name,
                    "size_bytes": size,
                    "created": created,
                    "modified": modified,
                    "accessed": accessed,
                    "deleted": deleted,
                    "timestamp": modified or created or datetime.utcnow().isoformat(),
                })

                low_name = name.lower()
                if low_name.endswith(".evtx"):
                    event_logs.append(full_path)
                if name.upper() in self.REGISTRY_HIVE_NAMES:
                    registry_hives.append(full_path)

                if is_dir and depth < max_depth:
                    self._walk_fs(
                        pytsk3,
                        fs,
                        full_path,
                        files,
                        event_logs,
                        registry_hives,
                        max_entries=max_entries,
                        max_depth=max_depth,
                        depth=depth + 1,
                    )
            except Exception:
                continue

    @staticmethod
    def _epoch_to_iso(epoch_val: Any) -> Optional[str]:
        try:
            epoch = int(epoch_val or 0)
            if epoch <= 0:
                return None
            return datetime.utcfromtimestamp(epoch).isoformat()
        except Exception:
            return None

    @staticmethod
    def _dedup_by_key(rows: List[Dict[str, Any]], key_fields: List[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        seen = set()
        for row in rows:
            key = "|".join(str(row.get(k, "")) for k in key_fields)
            if key in seen:
                continue
            seen.add(key)
            out.append(row)
        return out

