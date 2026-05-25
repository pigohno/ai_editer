"""
AI Editer -- 삼국지14 메모리 에디터 (Layer 1)
설치: pip install pymem psutil
실행: python main.py
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog
import json, os, threading, time, struct, ctypes, ctypes.wintypes
from dataclasses import dataclass, asdict
from typing import Optional, List, Dict, Tuple

try:
    import pymem, pymem.process
    PYMEM_OK = True
except ImportError:
    PYMEM_OK = False

try:
    import psutil
    PSUTIL_OK = True
except ImportError:
    PSUTIL_OK = False

PROFILE_DIR = "profiles"
PROFILE_FILE = os.path.join(PROFILE_DIR, "samgukji14.json")
GAME_PROCESSES = ["RTK14.exe", "RTK14PKE.exe", "RTK14With.exe", "삼국지14.exe"]


# ── 데이터 ──────────────────────────────────────────
@dataclass
class SavedAddress:
    label: str
    address: int
    value_type: str = "int32"
    def to_dict(self): return asdict(self)
    @staticmethod
    def from_dict(d): return SavedAddress(**d)


# ── 프로파일 ────────────────────────────────────────
class ProfileManager:
    def __init__(self):
        os.makedirs(PROFILE_DIR, exist_ok=True)
        self.addresses: Dict[str, SavedAddress] = {}
        self.auto_fill_config = {
            "enabled": False, "address_label": "금(군주성)",
            "target_value": 9999999, "threshold": 500000, "interval_sec": 5,
        }
        self.load()

    def load(self):
        if os.path.exists(PROFILE_FILE):
            try:
                with open(PROFILE_FILE, encoding="utf-8") as f:
                    data = json.load(f)
                self.addresses = {
                    k: SavedAddress.from_dict(v)
                    for k, v in data.get("addresses", {}).items()
                }
                self.auto_fill_config.update(data.get("auto_fill_config", {}))
            except Exception:
                pass

    def save(self):
        data = {
            "addresses": {k: v.to_dict() for k, v in self.addresses.items()},
            "auto_fill_config": self.auto_fill_config,
        }
        with open(PROFILE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def add_address(self, label, address):
        self.addresses[label] = SavedAddress(label=label, address=address)
        self.save()

    def remove_address(self, label):
        self.addresses.pop(label, None)
        self.save()

    def labels(self):
        return list(self.addresses.keys())

    def export_to_file(self, filepath, profile_name=""):
        """주소 세트를 외부 파일로 내보내기"""
        import datetime
        data = {
            "name": profile_name or "AI Editer 프로필",
            "game": "삼국지14",
            "exported": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "version": "1.0",
            "addresses": {k: v.to_dict() for k, v in self.addresses.items()},
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def import_from_file(self, filepath):
        """외부 파일에서 주소 세트 가져오기 (기존 주소에 병합)"""
        with open(filepath, encoding="utf-8") as f:
            data = json.load(f)
        imported = 0
        for k, v in data.get("addresses", {}).items():
            self.addresses[k] = SavedAddress.from_dict(v)
            imported += 1
        self.save()
        return imported, data.get("name", ""), data.get("exported", "")

    def import_from_cheat_engine(self, filepath):
        """치트 엔진 .CT 파일에서 주소+라벨 가져오기"""
        import xml.etree.ElementTree as ET
        tree = ET.parse(filepath)
        root = tree.getroot()
        imported = 0
        skipped = 0
        for entry in root.iter("CheatEntry"):
            desc_el = entry.find("Description")
            addr_el = entry.find("Address")
            if desc_el is None or addr_el is None:
                continue
            addr_text = (addr_el.text or "").strip()
            # 포인터 경로(+, 모듈명 포함)는 건너뜀 — 직접 주소만
            valid_hex = set("0123456789ABCDEFabcdef")
            if not addr_text or not all(c in valid_hex for c in addr_text):
                skipped += 1
                continue
            try:
                addr = int(addr_text, 16)
            except ValueError:
                skipped += 1
                continue
            label = (desc_el.text or "").strip().strip('"').strip()
            if not label:
                label = f"CE_{addr_text}"
            self.addresses[label] = SavedAddress(label=label, address=addr)
            imported += 1
        self.save()
        return imported, skipped


# ── 메모리 매니저 ────────────────────────────────────
class MemoryManager:
    def __init__(self):
        self.pm = None
        self.process_name = ""
        self.scan_results: List[int] = []
        self.scan_snapshots: Dict[int, int] = {}  # addr -> value at last scan

    def connect(self, proc_name):
        try:
            self.pm = pymem.Pymem(proc_name)
            self.process_name = proc_name
            self.scan_results = []
            self.scan_snapshots = {}
            return True
        except Exception:
            self.pm = None
            return False

    def disconnect(self):
        self.pm = None
        self.process_name = ""
        self.scan_results = []
        self.scan_snapshots = {}

    def is_connected(self):
        return self.pm is not None

    def _rpm(self, address) -> Optional[bytes]:
        """주소에서 4바이트 읽기 (ctypes 직접)"""
        if not self.pm:
            return None
        buf = (ctypes.c_char * 4)()
        br = ctypes.c_size_t(0)
        ok = ctypes.windll.kernel32.ReadProcessMemory(
            self.pm.process_handle, ctypes.c_void_p(address),
            buf, 4, ctypes.byref(br))
        if ok and br.value == 4:
            return bytes(buf)
        return None

    def read_value(self, address) -> Optional[int]:
        raw = self._rpm(address)
        if raw is None:
            return None
        return struct.unpack("<i", raw)[0]

    def write_int(self, address, value):
        if not self.pm:
            return False
        try:
            self.pm.write_int(address, value)
            return True
        except Exception:
            return False

    def _readable_regions(self):
        regions = []
        address = 0

        class MBI(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", ctypes.wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", ctypes.wintypes.DWORD),
                ("Protect", ctypes.wintypes.DWORD),
                ("Type", ctypes.wintypes.DWORD),
            ]

        mbi = MBI()
        MEM_COMMIT = 0x1000
        PAGE_GUARD = 0x100
        # 0x08=PAGE_WRITECOPY 추가, 64MB 제한 제거 (큰 힙도 스캔)
        READABLE = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80
        CHUNK = 16 * 1024 * 1024  # 16MB 청크로 분할

        while True:
            r = ctypes.windll.kernel32.VirtualQueryEx(
                self.pm.process_handle, ctypes.c_void_p(address),
                ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not r:
                break
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize
            if (mbi.State == MEM_COMMIT and mbi.Protect & READABLE
                    and not mbi.Protect & PAGE_GUARD and size > 0):
                # 큰 영역은 청크로 분할 (메모리 부족 방지)
                offset = 0
                while offset < size:
                    chunk = min(CHUNK, size - offset)
                    regions.append((base + offset, chunk))
                    offset += chunk
            nxt = base + size
            if nxt <= address:
                break
            address = nxt
            if address >= 0x7FFFFFFFFFFF:
                break
        return regions

    def first_scan(self, value, progress_cb=None):
        if not self.pm:
            return []
        results = []
        try:
            target = struct.pack("<i", value)
        except struct.error:
            return []
        try:
            regions = self._readable_regions()
            total = len(regions)
            RPM = ctypes.windll.kernel32.ReadProcessMemory
            for i, (base, size) in enumerate(regions):
                if progress_cb:
                    progress_cb(int(i / total * 100))
                try:
                    buf = (ctypes.c_char * size)()
                    br = ctypes.c_size_t(0)
                    ok = RPM(self.pm.process_handle, ctypes.c_void_p(base),
                             buf, size, ctypes.byref(br))
                    if not ok or br.value == 0:
                        continue
                    data = bytes(buf[:br.value])
                    pos = 0
                    while True:
                        pos = data.find(target, pos)
                        if pos == -1:
                            break
                        results.append(base + pos)
                        pos += 4
                except Exception:
                    continue
        except Exception as e:
            print(f"스캔 오류: {e}")
        self.scan_results = results
        self.scan_snapshots = {addr: value for addr in results}
        return results

    def next_scan_exact(self, value, progress_cb=None):
        """정확한 값으로 필터링"""
        if not self.pm or not self.scan_results:
            return []
        t_signed = None
        t_unsigned = None
        try:
            t_signed = struct.pack("<i", value)
        except struct.error:
            pass
        try:
            t_unsigned = struct.pack("<I", value)
        except struct.error:
            pass

        RPM = ctypes.windll.kernel32.ReadProcessMemory
        buf = (ctypes.c_char * 4)()
        br = ctypes.c_size_t(0)
        new_results = []
        new_snapshots = {}
        total = len(self.scan_results)

        for i, addr in enumerate(self.scan_results):
            if progress_cb and i % 1000 == 0:
                progress_cb(int(i / total * 100))
            ok = RPM(self.pm.process_handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(br))
            if ok and br.value == 4:
                raw = bytes(buf)
                if raw == t_signed or raw == t_unsigned:
                    new_results.append(addr)
                    new_snapshots[addr] = value

        self.scan_results = new_results
        self.scan_snapshots = new_snapshots
        return new_results

    def next_scan_changed(self, progress_cb=None):
        """이전 스냅샷과 달라진 주소만 필터링"""
        if not self.pm or not self.scan_results:
            return []

        RPM = ctypes.windll.kernel32.ReadProcessMemory
        buf = (ctypes.c_char * 4)()
        br = ctypes.c_size_t(0)
        new_results = []
        new_snapshots = {}
        total = len(self.scan_results)

        for i, addr in enumerate(self.scan_results):
            if progress_cb and i % 1000 == 0:
                progress_cb(int(i / total * 100))
            ok = RPM(self.pm.process_handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(br))
            if ok and br.value == 4:
                cur = struct.unpack("<i", bytes(buf))[0]
                prev = self.scan_snapshots.get(addr)
                if prev is not None and cur != prev:
                    new_results.append(addr)
                    new_snapshots[addr] = cur

        self.scan_results = new_results
        self.scan_snapshots = new_snapshots
        return new_results

    def next_scan_changed_to(self, value, progress_cb=None):
        """변화됨 + 새 값이 value인 주소만 필터링 (노이즈 제거)"""
        if not self.pm or not self.scan_results:
            return []
        try:
            target = struct.pack("<i", value)
        except struct.error:
            return []
        RPM = ctypes.windll.kernel32.ReadProcessMemory
        buf = (ctypes.c_char * 4)()
        br = ctypes.c_size_t(0)
        new_results = []
        new_snapshots = {}
        total = len(self.scan_results)
        for i, addr in enumerate(self.scan_results):
            if progress_cb and i % 1000 == 0:
                progress_cb(int(i / total * 100))
            ok = RPM(self.pm.process_handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(br))
            if ok and br.value == 4:
                raw = bytes(buf)
                cur = struct.unpack("<i", raw)[0]
                prev = self.scan_snapshots.get(addr)
                if prev is not None and cur != prev and raw == target:
                    new_results.append(addr)
                    new_snapshots[addr] = cur
        self.scan_results = new_results
        self.scan_snapshots = new_snapshots
        return new_results

    def next_scan_unchanged(self, progress_cb=None):
        """이전 스냅샷과 같은 주소만 필터링"""
        if not self.pm or not self.scan_results:
            return []

        RPM = ctypes.windll.kernel32.ReadProcessMemory
        buf = (ctypes.c_char * 4)()
        br = ctypes.c_size_t(0)
        new_results = []
        new_snapshots = {}
        total = len(self.scan_results)

        for i, addr in enumerate(self.scan_results):
            if progress_cb and i % 1000 == 0:
                progress_cb(int(i / total * 100))
            ok = RPM(self.pm.process_handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(br))
            if ok and br.value == 4:
                cur = struct.unpack("<i", bytes(buf))[0]
                prev = self.scan_snapshots.get(addr)
                if prev is not None and cur == prev:
                    new_results.append(addr)
                    new_snapshots[addr] = cur

        self.scan_results = new_results
        self.scan_snapshots = new_snapshots
        return new_results

    def quick_rescan_label(self, value, page_offset=None, progress_cb=None):
        """저장 라벨 재스캔: 전체 메모리에서 value 탐색.
        page_offset 지정 시 (addr & 0xFFF == page_offset) 인 주소만 반환."""
        if not self.pm:
            return []
        results = []
        try:
            target = struct.pack("<i", value)
        except struct.error:
            return []
        try:
            regions = self._readable_regions()
            total = len(regions)
            RPM = ctypes.windll.kernel32.ReadProcessMemory
            for i, (base, size) in enumerate(regions):
                if progress_cb:
                    progress_cb(int(i / total * 100))
                try:
                    buf = (ctypes.c_char * size)()
                    br = ctypes.c_size_t(0)
                    ok = RPM(self.pm.process_handle, ctypes.c_void_p(base),
                             buf, size, ctypes.byref(br))
                    if not ok or br.value == 0:
                        continue
                    data = bytes(buf[:br.value])
                    pos = 0
                    while True:
                        pos = data.find(target, pos)
                        if pos == -1:
                            break
                        addr = base + pos
                        if page_offset is None or (addr & 0xFFF) == page_offset:
                            results.append(addr)
                        pos += 4
                except Exception:
                    continue
        except Exception:
            pass
        return results

    def read_current_values(self, addresses: List[int]) -> Dict[int, Optional[int]]:
        """여러 주소 현재값 일괄 읽기"""
        result = {}
        RPM = ctypes.windll.kernel32.ReadProcessMemory
        buf = (ctypes.c_char * 4)()
        br = ctypes.c_size_t(0)
        for addr in addresses:
            ok = RPM(self.pm.process_handle, ctypes.c_void_p(addr), buf, 4, ctypes.byref(br))
            if ok and br.value == 4:
                result[addr] = struct.unpack("<i", bytes(buf))[0]
            else:
                result[addr] = None
        return result


# ── 자동 채우기 ─────────────────────────────────────
class AutoFiller:
    def __init__(self, mm, pm):
        self.mm = mm
        self.pm = pm
        self._thread = None
        self._stop_ev = threading.Event()
        self.log_cb = None

    def start(self, label, target, threshold, interval):
        self.stop()
        self._stop_ev.clear()
        self._thread = threading.Thread(
            target=self._loop,
            args=(label, target, threshold, interval),
            daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_ev.set()
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None

    def _loop(self, label, target, threshold, interval):
        while not self._stop_ev.wait(interval):
            addr_obj = self.pm.addresses.get(label)
            if not addr_obj:
                if self.log_cb:
                    self.log_cb(f"라벨 '{label}' 없음")
                continue
            cur = self.mm.read_value(addr_obj.address)
            if cur is None:
                if self.log_cb:
                    self.log_cb("읽기 실패")
                continue
            if cur < threshold:
                ok = self.mm.write_int(addr_obj.address, target)
                if self.log_cb:
                    msg = f"{label}: {cur:,} -> {target:,}" if ok else "쓰기 실패"
                    self.log_cb(msg)


# ── 프로세스 선택 다이얼로그 ────────────────────────
class ProcessPickerDialog:
    def __init__(self, parent):
        self.result = None
        self.top = tk.Toplevel(parent)
        self.top.title("프로세스 선택")
        parent.update_idletasks()
        pw, ph = 500, 400
        x = parent.winfo_x() + (parent.winfo_width() - pw) // 2
        y = parent.winfo_y() + (parent.winfo_height() - ph) // 2
        self.top.geometry(f"{pw}x{ph}+{x}+{y}")
        self.top.grab_set()

        tk.Label(self.top, text="실행 중인 프로세스 목록", font=("", 11, "bold")).pack(pady=(10, 2))
        tk.Label(self.top, text="(창 있는 프로세스 + 메모리 50MB 이상만 표시)", font=("", 8), fg="gray").pack(pady=(0, 4))

        sf = tk.Frame(self.top)
        sf.pack(fill=tk.X, padx=10, pady=4)
        tk.Label(sf, text="검색:").pack(side=tk.LEFT)
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", self._filter)
        ttk.Entry(sf, textvariable=self.search_var, width=30).pack(side=tk.LEFT, padx=4)
        ttk.Button(sf, text="새로고침", command=self._load).pack(side=tk.LEFT)

        lf = tk.Frame(self.top)
        lf.pack(fill=tk.BOTH, expand=True, padx=10, pady=4)
        self.listbox = tk.Listbox(lf, font=("Consolas", 9))
        sb = ttk.Scrollbar(lf, orient=tk.VERTICAL, command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=sb.set)
        self.listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.listbox.bind("<Double-Button-1>", self._select)

        bf = tk.Frame(self.top)
        bf.pack(pady=6)
        ttk.Button(bf, text="선택", command=self._select).pack(side=tk.LEFT, padx=4)
        ttk.Button(bf, text="전체 보기", command=self._show_all).pack(side=tk.LEFT, padx=4)
        ttk.Button(bf, text="취소", command=self.top.destroy).pack(side=tk.LEFT, padx=4)

        self.all_procs = []
        self._load()

    # 창이 있는 프로세스 PID 집합 수집 (ctypes EnumWindows)
    @staticmethod
    def _get_windowed_pids():
        windowed = set()
        try:
            import ctypes
            import ctypes.wintypes
            GetWindowThreadProcessId = ctypes.windll.user32.GetWindowThreadProcessId
            IsWindowVisible = ctypes.windll.user32.IsWindowVisible
            pids_found = []
            WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)
            def cb(hwnd, _):
                if IsWindowVisible(hwnd):
                    pid = ctypes.wintypes.DWORD()
                    GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    pids_found.append(pid.value)
                return True
            ctypes.windll.user32.EnumWindows(WNDENUMPROC(cb), 0)
            windowed = set(pids_found)
        except Exception:
            pass
        return windowed

    # 시스템 프로세스 블랙리스트
    _SYS_BLACKLIST = {
        # Windows 시스템
        "svchost.exe", "csrss.exe", "lsass.exe", "smss.exe", "wininit.exe",
        "winlogon.exe", "services.exe", "lsm.exe", "dwm.exe", "spoolsv.exe",
        "audiodg.exe", "conhost.exe", "fontdrvhost.exe", "sihost.exe",
        "taskhostw.exe", "ctfmon.exe", "searchindexer.exe", "wuauclt.exe",
        "msdtc.exe", "sppsvc.exe", "vssvc.exe", "dllhost.exe", "rundll32.exe",
        "regsvr32.exe", "wermgr.exe", "WerFault.exe", "RuntimeBroker.exe",
        "ShellExperienceHost.exe", "StartMenuExperienceHost.exe",
        "SearchHost.exe", "TextInputHost.exe", "SecurityHealthHost.exe",
        "SecurityHealthService.exe", "MsMpEng.exe", "NisSrv.exe",
        "Registry", "System", "Idle",
        # 개발/유틸리티 (게임 에디터 대상 아님)
        "python.exe", "pythonw.exe", "python3.exe",
        "node.exe", "Code.exe", "code.exe",
        "git.exe", "bash.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
    }

    def _load(self):
        self.all_procs = []
        windowed_pids = self._get_windowed_pids()
        try:
            if PSUTIL_OK:
                seen = set()
                for p in psutil.process_iter(["pid", "name", "memory_info"]):
                    try:
                        name = p.info["name"]
                        pid  = p.info["pid"]
                        if not name or name in self._SYS_BLACKLIST:
                            continue
                        # 창이 있는 프로세스만 OR 메모리 50MB 이상
                        has_window = pid in windowed_pids
                        mem_mb = (p.info["memory_info"].rss // (1024*1024)
                                  if p.info["memory_info"] else 0)
                        if not has_window and mem_mb < 50:
                            continue
                        if name not in seen:
                            seen.add(name)
                            self.all_procs.append((pid, name, mem_mb))
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
            else:
                import subprocess
                out = subprocess.check_output(
                    ["tasklist", "/fo", "csv", "/nh"],
                    encoding="cp949", errors="ignore")
                seen = set()
                for line in out.strip().splitlines():
                    parts = line.strip('"').split('","')
                    if len(parts) >= 5:
                        name = parts[0]
                        if name in self._SYS_BLACKLIST:
                            continue
                        try:
                            pid = int(parts[1])
                            mem_kb_str = parts[4].replace(",", "").replace(" K", "").strip()
                            mem_mb = int(mem_kb_str) // 1024
                        except ValueError:
                            continue
                        has_window = pid in windowed_pids
                        if not has_window and mem_mb < 50:
                            continue
                        if name not in seen:
                            seen.add(name)
                            self.all_procs.append((pid, name, mem_mb))
        except Exception as e:
            print(f"프로세스 목록 오류: {e}")
        self.all_procs.sort(key=lambda x: x[1].lower())
        self._filter()

    def _filter(self, *_):
        kw = self.search_var.get().lower()
        self.listbox.delete(0, tk.END)
        for pid, name, mem_mb in self.all_procs:
            if kw in name.lower():
                self.listbox.insert(tk.END, f"{name}  (PID {pid})  [{mem_mb} MB]")

    def _select(self, event=None):
        sel = self.listbox.curselection()
        if not sel:
            return
        text = self.listbox.get(sel[0])
        self.result = text.split("  (PID")[0].strip()
        self.top.destroy()

    def _show_all(self):
        """필터 없이 모든 프로세스 보기 (토글)"""
        if hasattr(self, "_show_all_mode") and self._show_all_mode:
            self._show_all_mode = False
            self._load()
        else:
            self._show_all_mode = True
            # 전체 목록 다시 로드 (필터 없이)
            self.all_procs_backup = list(self.all_procs)
            all_procs_full = []
            try:
                if PSUTIL_OK:
                    seen = set()
                    for p in psutil.process_iter(["pid", "name", "memory_info"]):
                        try:
                            name = p.info["name"]
                            pid = p.info["pid"]
                            if not name:
                                continue
                            mem_mb = (p.info["memory_info"].rss // (1024*1024)
                                      if p.info["memory_info"] else 0)
                            if name not in seen:
                                seen.add(name)
                                all_procs_full.append((pid, name, mem_mb))
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
            except Exception:
                pass
            all_procs_full.sort(key=lambda x: x[1].lower())
            self.all_procs = all_procs_full
            self._filter()

    @staticmethod
    def ask(parent):
        dlg = ProcessPickerDialog(parent)
        parent.wait_window(dlg.top)
        return dlg.result


# ── 메인 앱 ─────────────────────────────────────────
class AIEditerApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("AI Editer v0.1 - 삼국지14")
        self.root.geometry("760x580")

        self.profile = ProfileManager()
        self.memory_mgr = MemoryManager()
        self.auto_filler = AutoFiller(self.memory_mgr, self.profile)
        self._live_refresh_on = False

        self._build_ui()
        self._schedule_live_refresh()

    def _build_ui(self):
        top = tk.Frame(self.root, bg="#f0f0f0", pady=6)
        top.pack(fill=tk.X, padx=10)
        self.conn_lbl = tk.Label(top, text="● 미연결", fg="red", bg="#f0f0f0", font=("", 10, "bold"))
        self.conn_lbl.pack(side=tk.LEFT, padx=6)
        ttk.Button(top, text="프로세스 선택 & 연결", command=self._pick).pack(side=tk.LEFT, padx=4)
        ttk.Button(top, text="연결 해제", command=self._disconnect).pack(side=tk.LEFT, padx=4)

        nb = ttk.Notebook(self.root)
        nb.pack(fill=tk.BOTH, expand=True, padx=10, pady=6)

        self._build_scan(nb)
        self._build_resource(nb)
        self._build_autofill(nb)

        self.sv = tk.StringVar(value="준비")
        tk.Label(self.root, textvariable=self.sv,
                 relief=tk.SUNKEN, anchor=tk.W, padx=8).pack(fill=tk.X, side=tk.BOTTOM)

    def _build_scan(self, nb):
        tab = ttk.Frame(nb)
        nb.add(tab, text="주소 스캔")

        # 안내
        tk.Label(tab,
            text="① 첫 스캔(현재값)  ② 게임에서 값 변경  ③ 새 값 입력 후 [변화됨] 또는 [정확한 값]  ④ 반복 → 1~3개로 좁히기",
            fg="#555", font=("", 9)).pack(anchor=tk.W, padx=10, pady=(8, 2))

        # 첫 스캔 행
        row1 = tk.Frame(tab)
        row1.pack(fill=tk.X, padx=10, pady=2)
        tk.Label(row1, text="라벨:").pack(side=tk.LEFT)
        self.scan_label = tk.StringVar()
        ttk.Entry(row1, textvariable=self.scan_label, width=12).pack(side=tk.LEFT, padx=(2, 8))
        tk.Label(row1, text="값:").pack(side=tk.LEFT)
        self.scan_val = tk.StringVar()
        ttk.Entry(row1, textvariable=self.scan_val, width=12).pack(side=tk.LEFT, padx=4)
        ttk.Button(row1, text="첫 스캔", command=self._first_scan).pack(side=tk.LEFT, padx=2)
        ttk.Separator(row1, orient=tk.VERTICAL).pack(side=tk.LEFT, padx=6, fill=tk.Y)
        ttk.Button(row1, text="변화됨(+값)", command=self._next_changed,
                   style="Accent.TButton").pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="정확한 값", command=self._next_exact).pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="변화 없음", command=self._next_unchanged).pack(side=tk.LEFT, padx=2)
        ttk.Separator(row1, orient=tk.VERTICAL).pack(side=tk.LEFT, padx=6, fill=tk.Y)
        ttk.Button(row1, text="초기화", command=self._reset_scan).pack(side=tk.LEFT, padx=2)

        # 결과 카운트 + 자동갱신 토글
        row2 = tk.Frame(tab)
        row2.pack(fill=tk.X, padx=10, pady=2)
        self.scan_cnt = tk.Label(row2, text="결과: -", fg="blue", font=("", 9, "bold"))
        self.scan_cnt.pack(side=tk.LEFT)
        self.live_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(row2, text="현재값 자동갱신 (500ms)",
                        variable=self.live_var).pack(side=tk.LEFT, padx=12)

        self.scan_prog = ttk.Progressbar(tab, mode="determinate")
        self.scan_prog.pack(fill=tk.X, padx=10, pady=2)

        # 트리: 주소 | 이전값 | 현재값
        rf = tk.Frame(tab)
        rf.pack(fill=tk.BOTH, expand=True, padx=10, pady=4)
        self.scan_tree = ttk.Treeview(
            rf, columns=("주소", "이전값", "현재값"), show="headings", height=9)
        cols = [("주소", 170), ("이전값", 130), ("현재값", 130)]
        for col, w in cols:
            self.scan_tree.heading(col, text=col)
            self.scan_tree.column(col, width=w)
        sb = ttk.Scrollbar(rf, orient=tk.VERTICAL, command=self.scan_tree.yview)
        self.scan_tree.configure(yscrollcommand=sb.set)
        self.scan_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.scan_tree.bind("<Double-Button-1>", self._scan_dbl_click)

        # 변경 이력 로그
        tk.Label(tab, text="변경 이력", fg="#555", font=("", 9)).pack(anchor=tk.W, padx=10)
        self.edit_log = scrolledtext.ScrolledText(
            tab, height=4, state=tk.DISABLED, font=("Consolas", 8), bg="#f8f8f8")
        self.edit_log.pack(fill=tk.X, padx=10, pady=(0, 6))

    def _build_resource(self, nb):
        tab = ttk.Frame(nb)
        nb.add(tab, text="자원 관리")
        tk.Label(tab, text="저장된 주소에 값을 직접 입력하여 즉시 적용합니다.",
                 fg="#555", font=("", 9)).pack(anchor=tk.W, padx=10, pady=(10, 4))

        lf = tk.Frame(tab)
        lf.pack(fill=tk.BOTH, expand=True, padx=10, pady=4)
        tk.Label(lf, text="저장된 주소 목록").pack(anchor=tk.W)
        self.res_tree = ttk.Treeview(
            lf, columns=("라벨", "주소", "현재값"), show="headings", height=8)
        for col, w in [("라벨", 150), ("주소", 160), ("현재값", 130)]:
            self.res_tree.heading(col, text=col)
            self.res_tree.column(col, width=w)
        sb2 = ttk.Scrollbar(lf, orient=tk.VERTICAL, command=self.res_tree.yview)
        self.res_tree.configure(yscrollcommand=sb2.set)
        self.res_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb2.pack(side=tk.RIGHT, fill=tk.Y)

        rf = tk.Frame(tab)
        rf.pack(fill=tk.X, padx=10, pady=4)
        tk.Label(rf, text="적용할 값:").pack(side=tk.LEFT)
        self.res_val = tk.StringVar()
        ttk.Entry(rf, textvariable=self.res_val, width=14).pack(side=tk.LEFT, padx=4)
        ttk.Button(rf, text="선택 주소에 적용", command=self._apply_val).pack(side=tk.LEFT, padx=3)
        ttk.Button(rf, text="주소 삭제", command=self._del_addr).pack(side=tk.LEFT, padx=3)
        ttk.Button(rf, text="새로고침", command=self._refresh_res).pack(side=tk.LEFT, padx=3)

        # 재스캔 도우미 + 도시 배열 탐색 - 별도 행
        rescan_row = tk.Frame(tab)
        rescan_row.pack(fill=tk.X, padx=10, pady=(0, 2))
        ttk.Button(rescan_row, text="🔄 재스캔 도우미",
                   command=self._open_rescan_helper).pack(side=tk.LEFT)
        tk.Label(rescan_row, text="게임 재시작 후 주소 재탐색",
                 fg="#888", font=("", 8)).pack(side=tk.LEFT, padx=(2,12))
        ttk.Button(rescan_row, text="🏙 도시 배열 탐색",
                   command=self._open_city_scan).pack(side=tk.LEFT)
        tk.Label(rescan_row, text="선택 주소 기준으로 인접 도시 자동 탐색",
                 fg="#888", font=("", 8)).pack(side=tk.LEFT, padx=(2,0))

        # 내보내기 / 가져오기
        io_frame = tk.Frame(tab)
        io_frame.pack(fill=tk.X, padx=10, pady=(0, 4))
        ttk.Separator(io_frame, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=4)
        iof = tk.Frame(io_frame)
        iof.pack(fill=tk.X)
        tk.Label(iof, text="프로필:", fg="#555").pack(side=tk.LEFT)
        ttk.Button(iof, text="📤 내보내기", command=self._export_profile).pack(side=tk.LEFT, padx=4)
        ttk.Button(iof, text="📥 가져오기", command=self._import_profile).pack(side=tk.LEFT, padx=2)
        ttk.Separator(iof, orient=tk.VERTICAL).pack(side=tk.LEFT, padx=8, fill=tk.Y)
        tk.Label(iof, text="치트 엔진:", fg="#555").pack(side=tk.LEFT)
        ttk.Button(iof, text="🎮 .CT 파일 가져오기", command=self._import_cheat_engine).pack(side=tk.LEFT, padx=4)
        tk.Label(iof, text="← CE 저장파일 직접 임포트", fg="#888", font=("", 8)).pack(side=tk.LEFT, padx=4)

        self._refresh_res()

    def _build_autofill(self, nb):
        tab = ttk.Frame(nb)
        nb.add(tab, text="자동 채우기")
        tk.Label(tab, text="군주 거주 도시의 금을 자동으로 채웁니다.",
                 fg="#555", font=("", 9)).pack(anchor=tk.W, padx=10, pady=(10, 4))

        cf = tk.Frame(tab)
        cf.pack(fill=tk.X, padx=10, pady=4)

        def labeled_entry(parent, lbl, default):
            f = tk.Frame(parent)
            f.pack(fill=tk.X, pady=2)
            tk.Label(f, text=lbl, width=16, anchor=tk.W).pack(side=tk.LEFT)
            v = tk.StringVar(value=str(default))
            ttk.Entry(f, textvariable=v, width=16).pack(side=tk.LEFT)
            return v

        self.af_label = tk.StringVar(value=self.profile.auto_fill_config.get("address_label", "금(군주성)"))
        lf2 = tk.Frame(cf)
        lf2.pack(fill=tk.X, pady=2)
        tk.Label(lf2, text="대상 라벨", width=16, anchor=tk.W).pack(side=tk.LEFT)
        ttk.Entry(lf2, textvariable=self.af_label, width=16).pack(side=tk.LEFT)

        self.af_target = labeled_entry(cf, "목표값", self.profile.auto_fill_config.get("target_value", 9999999))
        self.af_thresh = labeled_entry(cf, "최솟값(임계)", self.profile.auto_fill_config.get("threshold", 500000))
        self.af_interval = labeled_entry(cf, "주기(초)", self.profile.auto_fill_config.get("interval_sec", 5))

        bf2 = tk.Frame(tab)
        bf2.pack(fill=tk.X, padx=10, pady=6)
        self.af_start = ttk.Button(bf2, text="자동 채우기 시작", command=self._start_af)
        self.af_start.pack(side=tk.LEFT, padx=4)
        self.af_stop = ttk.Button(bf2, text="중지", command=self._stop_af, state=tk.DISABLED)
        self.af_stop.pack(side=tk.LEFT, padx=4)

        self.af_log = scrolledtext.ScrolledText(tab, height=8, state=tk.DISABLED, font=("Consolas", 9))
        self.af_log.pack(fill=tk.BOTH, expand=True, padx=10, pady=4)
        self.auto_filler.log_cb = self._af_log

    # ── 연결 ─────────────────────────────────────────
    def _pick(self):
        proc = ProcessPickerDialog.ask(self.root)
        if not proc:
            return
        self._status(f"연결 중: {proc}")
        ok = self.memory_mgr.connect(proc)
        if ok:
            self._set_conn(True, proc)
            self._status(f"연결됨: {proc}")
        else:
            self._set_conn(False)
            messagebox.showerror("연결 실패",
                f"'{proc}' 연결 실패.\n관리자 권한으로 실행하거나 프로세스명을 확인하세요.")

    def _disconnect(self):
        self.auto_filler.stop()
        self.memory_mgr.disconnect()
        self._set_conn(False)
        self._status("연결 해제됨")

    def _set_conn(self, ok, proc=""):
        if ok:
            self.conn_lbl.config(text=f"● 연결됨: {proc}", fg="green")
        else:
            self.conn_lbl.config(text="● 미연결", fg="red")

    # ── 실시간 현재값 갱신 ────────────────────────────
    def _schedule_live_refresh(self):
        self._do_live_refresh()
        self.root.after(500, self._schedule_live_refresh)

    def _do_live_refresh(self):
        if not self.live_var.get():
            return
        if not self.memory_mgr.is_connected():
            return
        items = self.scan_tree.get_children()
        if not items:
            return

        # 현재 보이는 주소만 읽기 (최대 200개)
        addr_map = {}
        for item in items[:200]:
            vals = self.scan_tree.item(item, "values")
            if vals and vals[0]:
                try:
                    addr_map[item] = int(vals[0], 16)
                except Exception:
                    pass

        if not addr_map:
            return

        addrs = list(addr_map.values())
        cur_vals = self.memory_mgr.read_current_values(addrs)

        for item, addr in addr_map.items():
            cur = cur_vals.get(addr)
            vals = self.scan_tree.item(item, "values")
            if vals:
                new_cur = f"{cur:,}" if cur is not None else "?"
                if vals[2] != new_cur:
                    self.scan_tree.item(item, values=(vals[0], vals[1], new_cur))

    # ── 스캔 공통 ─────────────────────────────────────
    def _run_scan(self, scan_fn, status_msg):
        self.scan_prog["value"] = 0
        self._status(status_msg)

        def cb(p):
            self.root.after(0, lambda: self.scan_prog.configure(value=p))

        def run():
            results = scan_fn(progress_cb=cb)
            self.root.after(0, lambda: self._show_scan(results))

        threading.Thread(target=run, daemon=True).start()

    def _first_scan(self):
        if not self._need_conn():
            return
        val = self._int(self.scan_val.get(), "값")
        if val is None:
            return
        self.scan_tree.delete(*self.scan_tree.get_children())
        self._run_scan(
            lambda progress_cb: self.memory_mgr.first_scan(val, progress_cb=progress_cb),
            f"첫 스캔 중... (찾는 값: {val:,})")

    def _next_exact(self):
        if not self._need_conn():
            return
        if not self.memory_mgr.scan_results:
            messagebox.showwarning("없음", "먼저 첫 스캔을 실행하세요.")
            return
        val = self._int(self.scan_val.get(), "값")
        if val is None:
            return
        prev = len(self.memory_mgr.scan_results)
        self._run_scan(
            lambda progress_cb: self.memory_mgr.next_scan_exact(val, progress_cb=progress_cb),
            f"정확한 값 스캔 중... ({prev:,}개 -> {val:,})")

    def _next_changed(self):
        if not self._need_conn():
            return
        if not self.memory_mgr.scan_results:
            messagebox.showwarning("없음", "먼저 첫 스캔을 실행하세요.")
            return
        prev = len(self.memory_mgr.scan_results)
        val_txt = self.scan_val.get().strip()
        if val_txt:
            # 값 입력된 경우: 변화됨 + 이 값으로 좁힘 (게임 내부 노이즈 제거)
            val = self._int(val_txt, "값")
            if val is None:
                return
            self._run_scan(
                lambda progress_cb, v=val: self.memory_mgr.next_scan_changed_to(v, progress_cb=progress_cb),
                f"변화됨+값 스캔 중... ({prev:,}개 -> {val:,})")
        else:
            # 값 없는 경우: 순수 변화됨 (모든 변경된 주소)
            self._run_scan(
                lambda progress_cb: self.memory_mgr.next_scan_changed(progress_cb=progress_cb),
                f"변화된 값 스캔 중... ({prev:,}개 필터링)")

    def _next_unchanged(self):
        if not self._need_conn():
            return
        if not self.memory_mgr.scan_results:
            messagebox.showwarning("없음", "먼저 첫 스캔을 실행하세요.")
            return
        prev = len(self.memory_mgr.scan_results)
        self._run_scan(
            lambda progress_cb: self.memory_mgr.next_scan_unchanged(progress_cb=progress_cb),
            f"변화 없는 값 스캔 중... ({prev:,}개 필터링)")

    def _reset_scan(self):
        self.memory_mgr.scan_results = []
        self.memory_mgr.scan_snapshots = {}
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.scan_cnt.config(text="결과: -")
        self.scan_prog["value"] = 0
        self._status("스캔 초기화")

    def _show_scan(self, results):
        self.scan_tree.delete(*self.scan_tree.get_children())
        n = len(results)
        self.scan_cnt.config(text=f"결과: {n:,}개")
        snapshots = self.memory_mgr.scan_snapshots

        for addr in results[:200]:
            prev_v = snapshots.get(addr)
            cur_v = self.memory_mgr.read_value(addr)
            prev_str = f"{prev_v:,}" if prev_v is not None else "?"
            cur_str = f"{cur_v:,}" if cur_v is not None else "?"
            self.scan_tree.insert("", tk.END, values=(
                f"0x{addr:08X}", prev_str, cur_str))

        if n > 200:
            self._status(f"결과 {n:,}개 | [변화됨] 또는 [정확한 값]으로 좁히세요.")
        elif n == 0:
            self._status("결과 없음 | 스캔 타입을 바꾸거나 초기화 후 재시도.")
        else:
            self._status(f"스캔 완료: {n:,}개")
        self.scan_prog["value"] = 100

    def _scan_dbl_click(self, event=None):
        sel = self.scan_tree.selection()
        if not sel:
            return
        vals = self.scan_tree.item(sel[0], "values")
        addr = int(vals[0], 16)
        cur_val_str = vals[2] if len(vals) > 2 else ""  # 현재값 컬럼
        preset_label = self.scan_label.get().strip()
        self._open_edit_popup(addr, preset_val=cur_val_str, preset_label=preset_label)

    def _open_edit_popup(self, addr, preset_val="", preset_label=""):
        popup = tk.Toplevel(self.root)
        popup.title(f"주소 편집  0x{addr:08X}")
        popup.resizable(False, False)
        self._center_on_root(popup, 320, 280)
        popup.grab_set()

        tk.Label(popup, text=f"주소:  0x{addr:08X}", font=("Consolas", 10, "bold")).pack(pady=(14, 2))

        cur_var = tk.StringVar(value="읽는 중...")
        cur_lbl = tk.Label(popup, textvariable=cur_var, font=("", 11), fg="#0055aa")
        cur_lbl.pack()

        def refresh_cur():
            v = self.memory_mgr.read_value(addr)
            cur_var.set(f"현재값:  {v:,}" if v is not None else "현재값:  읽기 실패")
            if popup.winfo_exists():
                popup.after(400, refresh_cur)
        refresh_cur()

        ttk.Separator(popup, orient=tk.HORIZONTAL).pack(fill=tk.X, padx=16, pady=8)

        # 값 입력 + 즉시 적용
        vf = tk.Frame(popup)
        vf.pack(pady=4)
        tk.Label(vf, text="새 값:").pack(side=tk.LEFT)
        new_val_var = tk.StringVar(value=preset_val.replace(",", ""))
        ttk.Entry(vf, textvariable=new_val_var, width=14).pack(side=tk.LEFT, padx=6)

        def apply_val():
            txt = new_val_var.get().replace(",", "").strip()
            try:
                val = int(txt)
            except ValueError:
                messagebox.showerror("오류", "숫자를 입력하세요.", parent=popup)
                return
            old = self.memory_mgr.read_value(addr)
            ok = self.memory_mgr.write_int(addr, val)
            if ok:
                self._edit_log(addr, old, val)
                self._status(f"0x{addr:08X}: {old:,} -> {val:,} 적용")
            else:
                messagebox.showerror("실패", "쓰기 실패. 연결 상태를 확인하세요.", parent=popup)

        ttk.Button(popup, text="즉시 적용", command=apply_val).pack(pady=4)

        ttk.Separator(popup, orient=tk.HORIZONTAL).pack(fill=tk.X, padx=16, pady=8)

        # 프로필 저장
        pf = tk.Frame(popup)
        pf.pack(pady=2)
        tk.Label(pf, text="라벨:").pack(side=tk.LEFT)
        lbl_var = tk.StringVar(value=preset_label)
        ttk.Entry(pf, textvariable=lbl_var, width=12).pack(side=tk.LEFT, padx=4)

        def save_profile():
            label = lbl_var.get().strip()
            if not label:
                messagebox.showwarning("라벨 없음", "라벨을 입력하세요.", parent=popup)
                return
            self.profile.add_address(label, addr)
            self._refresh_res()
            self._status(f"프로필 저장: {label} = 0x{addr:08X}")
            # 저장 후 스캔 초기화 + 라벨 필드 초기화
            self._reset_scan()
            self.scan_label.set("")
            self.scan_val.set("")
            popup.destroy()

        ttk.Button(popup, text="프로필에 저장 (자원 관리 탭)", command=save_profile).pack(pady=2)

    def _edit_log(self, addr, old_val, new_val):
        ts = time.strftime("%H:%M:%S")
        old_s = f"{old_val:,}" if old_val is not None else "?"
        msg = f"[{ts}]  0x{addr:08X}  {old_s} -> {new_val:,}\n"
        def go():
            self.edit_log.config(state=tk.NORMAL)
            self.edit_log.insert(tk.END, msg)
            self.edit_log.see(tk.END)
            self.edit_log.config(state=tk.DISABLED)
        self.root.after(0, go)

    # ── 자원 관리 ─────────────────────────────────────
    def _refresh_res(self):
        self.res_tree.delete(*self.res_tree.get_children())
        for label, sa in self.profile.addresses.items():
            cur = self.memory_mgr.read_value(sa.address)
            self.res_tree.insert("", tk.END, values=(
                label,
                f"0x{sa.address:08X}",
                f"{cur:,}" if cur is not None else "?"))

    def _apply_val(self):
        sel = self.res_tree.selection()
        if not sel:
            messagebox.showwarning("선택 없음", "적용할 주소를 선택하세요.")
            return
        val = self._int(self.res_val.get(), "적용할 값")
        if val is None:
            return
        vals = self.res_tree.item(sel[0], "values")
        label = vals[0]
        sa = self.profile.addresses.get(label)
        if not sa:
            return
        ok = self.memory_mgr.write_int(sa.address, val)
        if ok:
            self._status(f"{label} -> {val:,} 적용 완료")
            self._refresh_res()
        else:
            messagebox.showerror("실패", "쓰기 실패. 연결 상태를 확인하세요.")

    def _import_cheat_engine(self):
        path = filedialog.askopenfilename(
            title="치트 엔진 파일 가져오기",
            filetypes=[("Cheat Engine Table", "*.CT *.ct"), ("모든 파일", "*.*")])
        if not path:
            return
        try:
            imported, skipped = self.profile.import_from_cheat_engine(path)
            self._refresh_res()
            msg = f"{imported}개 주소 가져왔습니다."
            if skipped:
                msg += f"\n(포인터 경로 {skipped}개는 건너뜀 — 직접 주소만 지원)"
            self._status(f"CE 가져오기 완료: {imported}개")
            messagebox.showinfo("완료", msg)
        except Exception as e:
            messagebox.showerror("오류", f"파일을 읽을 수 없습니다.\n{e}")

    def _del_addr(self):
        sel = self.res_tree.selection()
        if not sel:
            return
        vals = self.res_tree.item(sel[0], "values")
        label = vals[0]
        self.profile.remove_address(label)
        self._refresh_res()
        self._status(f"삭제됨: {label}")

    def _open_rescan_helper(self):
        """재스캔 도우미 - 라벨 하나씩 주소 재탐색 + 테스트 쓰기 검증"""
        if not self._need_conn():
            return
        if not self.profile.addresses:
            messagebox.showwarning("없음", "저장된 주소가 없습니다.")
            return

        win = tk.Toplevel(self.root)
        win.title("재스캔 도우미")
        win.resizable(True, True)
        self._center_on_root(win, 560, 480)
        win.grab_set()

        # 상단 안내
        tk.Label(win,
            text="라벨 선택 → 현재 게임 값 입력 → 스캔 → 후보 테스트",
            fg="#0055aa", font=("", 9, "bold")).pack(pady=(10, 4))

        # 라벨 선택 콤보
        sel_frame = tk.Frame(win)
        sel_frame.pack(fill=tk.X, padx=14, pady=4)
        tk.Label(sel_frame, text="라벨:").pack(side=tk.LEFT)

        # 현재값 읽어서 ? 라벨 먼저 정렬
        live_vals = {l: self.memory_mgr.read_value(sa.address)
                     for l, sa in self.profile.addresses.items()}
        sorted_labels = (
            [l for l in self.profile.addresses if live_vals[l] is None] +
            [l for l in self.profile.addresses if live_vals[l] is not None])

        label_var = tk.StringVar()
        lbl_combo = ttk.Combobox(sel_frame, textvariable=label_var,
                                  values=sorted_labels, width=18, state="readonly")
        lbl_combo.pack(side=tk.LEFT, padx=6)
        if sorted_labels:
            lbl_combo.current(0)

        cur_addr_lbl = tk.Label(sel_frame, text="", fg="#888", font=("Consolas", 8))
        cur_addr_lbl.pack(side=tk.LEFT, padx=6)

        cur_val_lbl = tk.Label(sel_frame, text="", fg="#555", font=("", 9))
        cur_val_lbl.pack(side=tk.LEFT, padx=4)

        def on_label_change(*_):
            lbl = label_var.get()
            sa = self.profile.addresses.get(lbl)
            if not sa:
                return
            cur_addr_lbl.config(text=f"0x{sa.address:08X}")
            v = self.memory_mgr.read_value(sa.address)
            if v is not None:
                cur_val_lbl.config(text=f"현재값: {v:,}", fg="#006600")
            else:
                cur_val_lbl.config(text="현재값: ? (이전 세션)", fg="#cc4400")
        lbl_combo.bind("<<ComboboxSelected>>", on_label_change)
        on_label_change()

        # 값 입력 + 스캔
        inp_frame = tk.Frame(win)
        inp_frame.pack(fill=tk.X, padx=14, pady=4)
        tk.Label(inp_frame, text="현재 게임 값:").pack(side=tk.LEFT)
        val_var = tk.StringVar()
        ttk.Entry(inp_frame, textvariable=val_var, width=14).pack(side=tk.LEFT, padx=6)
        scan_btn = ttk.Button(inp_frame, text="🔍 스캔")
        scan_btn.pack(side=tk.LEFT, padx=4)

        prog = ttk.Progressbar(win, mode="determinate")
        prog.pack(fill=tk.X, padx=14, pady=4)
        status_lbl = tk.Label(win, text="라벨 선택 후 현재 게임 값을 입력하세요.",
                               fg="#555", font=("", 9))
        status_lbl.pack()

        # 후보 목록
        tk.Label(win, text="후보 주소 목록 (테스트 버튼 클릭 → 게임 확인 → 확정)",
                 fg="#555", font=("", 9)).pack(anchor=tk.W, padx=14, pady=(8, 2))

        cand_frame = tk.Frame(win)
        cand_frame.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 4))
        cand_tree = ttk.Treeview(cand_frame,
            columns=("주소", "현재값", "상태"), show="headings", height=8)
        for col, w in [("주소", 160), ("현재값", 100), ("상태", 160)]:
            cand_tree.heading(col, text=col)
            cand_tree.column(col, width=w)
        csb = ttk.Scrollbar(cand_frame, orient=tk.VERTICAL, command=cand_tree.yview)
        cand_tree.configure(yscrollcommand=csb.set)
        cand_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        csb.pack(side=tk.RIGHT, fill=tk.Y)

        # 하단 버튼
        bot = tk.Frame(win)
        bot.pack(fill=tk.X, padx=14, pady=6)
        test_btn = ttk.Button(bot, text="🧪 테스트 쓰기 (999,999)", state=tk.DISABLED)
        test_btn.pack(side=tk.LEFT, padx=(0, 6))
        confirm_btn = ttk.Button(bot, text="✅ 이 주소로 확정 저장", state=tk.DISABLED)
        confirm_btn.pack(side=tk.LEFT, padx=(0, 6))
        restore_btn = ttk.Button(bot, text="↩ 원래값 복원", state=tk.DISABLED)
        restore_btn.pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(bot, text="닫기", command=win.destroy).pack(side=tk.RIGHT)

        candidate_addrs = []
        test_orig_val = [None]
        test_addr = [None]

        def do_scan():
            lbl = label_var.get()
            if not lbl:
                return
            val_txt = val_var.get().strip()
            try:
                val = int(val_txt.replace(",", ""))
            except ValueError:
                messagebox.showerror("오류", "숫자를 입력하세요.", parent=win)
                return

            scan_btn.config(state=tk.DISABLED)
            test_btn.config(state=tk.DISABLED)
            confirm_btn.config(state=tk.DISABLED)
            cand_tree.delete(*cand_tree.get_children())
            candidate_addrs.clear()
            prog["value"] = 0

            sa = self.profile.addresses.get(lbl)
            old_addr = sa.address if sa else 0

            def cb(p):
                win.after(0, lambda v=p: prog.configure(value=v))

            def run():
                status_lbl.config(text=f"스캔 중... ({lbl} = {val:,})")
                page_off = old_addr & 0xFFF
                results = self.memory_mgr.quick_rescan_label(
                    val, page_offset=page_off, progress_cb=cb)
                if not results:
                    results = self.memory_mgr.quick_rescan_label(val, progress_cb=cb)

                def show(res):
                    candidate_addrs.clear()
                    cand_tree.delete(*cand_tree.get_children())
                    # 다른 라벨에 이미 할당된 주소 맵 빌드
                    used_map = {}
                    for other_lbl, other_sa in self.profile.addresses.items():
                        if other_lbl != lbl and other_sa.address:
                            used_map[other_sa.address] = other_lbl
                    # 이미 사용중인 주소는 맨 뒤로 정렬
                    def sort_key(a):
                        if a == old_addr:
                            return 0  # 기존 주소 최우선
                        if a in used_map:
                            return 2  # 다른 라벨 사용중 → 뒤로
                        return 1
                    sorted_res = sorted(res[:200], key=sort_key)
                    shown = sorted_res[:50]
                    for addr in shown:
                        v = self.memory_mgr.read_value(addr)
                        if addr == old_addr:
                            status_txt = "← 기존 주소"
                        elif addr in used_map:
                            status_txt = f"⚠ {used_map[addr]} 사용중"
                        else:
                            status_txt = ""
                        candidate_addrs.append(addr)
                        cand_tree.insert("", tk.END,
                            values=(f"0x{addr:08X}",
                                    f"{v:,}" if v is not None else "?",
                                    status_txt))
                    n = len(res)
                    used_in_res = sum(1 for a in res if a in used_map)
                    if n == 0:
                        status_lbl.config(text="❌ 결과 없음. 값을 다시 확인하세요.")
                    elif n == 1:
                        status_lbl.config(
                            text=f"✅ 1개 발견! 테스트 후 확정하세요.")
                        test_btn.config(state=tk.NORMAL)
                    else:
                        used_note = f" (⚠ {used_in_res}개 타라벨 사용중)" if used_in_res else ""
                        status_lbl.config(
                            text=f"⚠ {n}개 후보{used_note}. 테스트 버튼으로 정확한 주소 확인하세요.")
                        test_btn.config(state=tk.NORMAL)
                    scan_btn.config(state=tk.NORMAL)
                    prog["value"] = 100

                win.after(0, lambda: show(results))

            threading.Thread(target=run, daemon=True).start()

        scan_btn.config(command=do_scan)

        def do_test():
            sel = cand_tree.selection()
            if not sel:
                messagebox.showwarning("선택", "후보 주소를 선택하세요.", parent=win)
                return
            idx = cand_tree.index(sel[0])
            if idx >= len(candidate_addrs):
                return
            addr = candidate_addrs[idx]
            orig = self.memory_mgr.read_value(addr)
            test_orig_val[0] = orig
            test_addr[0] = addr
            ok = self.memory_mgr.write_int(addr, 999999)
            if ok:
                status_lbl.config(
                    text=f"0x{addr:08X} → 999,999 씀. 게임 확인 후 [확정] 또는 [원래값 복원].")
                confirm_btn.config(state=tk.NORMAL)
                restore_btn.config(state=tk.NORMAL)
                cand_tree.item(sel[0], values=(
                    f"0x{addr:08X}", "999,999 (테스트 중)", "← 게임 확인!"))
            else:
                status_lbl.config(text="쓰기 실패.")

        def do_confirm():
            addr = test_addr[0]
            if addr is None:
                return
            lbl = label_var.get()
            # 원래값 복원
            if test_orig_val[0] is not None:
                self.memory_mgr.write_int(addr, test_orig_val[0])
            self.profile.addresses[lbl].address = addr
            self.profile.save()
            self._refresh_res()
            status_lbl.config(
                text=f"✅ {lbl} → 0x{addr:08X} 저장 완료! 원래값 복원됨.")
            confirm_btn.config(state=tk.DISABLED)
            restore_btn.config(state=tk.DISABLED)
            test_addr[0] = None
            test_orig_val[0] = None
            on_label_change()

        def do_restore():
            addr = test_addr[0]
            if addr is None:
                return
            if test_orig_val[0] is not None:
                ok = self.memory_mgr.write_int(addr, test_orig_val[0])
                if ok:
                    status_lbl.config(
                        text=f"↩ 0x{addr:08X} → {test_orig_val[0]:,} 복원 완료.")
                else:
                    status_lbl.config(text="복원 쓰기 실패.")
            test_addr[0] = None
            test_orig_val[0] = None
            restore_btn.config(state=tk.DISABLED)
            confirm_btn.config(state=tk.DISABLED)

        def on_close():
            # 창 닫을 때 테스트 중인 값 자동 복원
            if test_addr[0] is not None and test_orig_val[0] is not None:
                self.memory_mgr.write_int(test_addr[0], test_orig_val[0])
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", on_close)

        test_btn.config(command=do_test)
        confirm_btn.config(command=do_confirm)
        restore_btn.config(command=do_restore)

    def _open_city_scan(self):
        """선택한 주소를 기준으로 stride 간격으로 도시 배열 자동 탐색"""
        if not self._need_conn():
            return
        sel = self.res_tree.selection()
        if not sel:
            messagebox.showwarning("선택 없음", "기준이 될 주소를 하나 선택하세요.")
            return
        vals = self.res_tree.item(sel[0], "values")
        base_label = vals[0]
        sa = self.profile.addresses.get(base_label)
        if not sa:
            return
        base_addr = sa.address

        win = tk.Toplevel(self.root)
        win.title(f"🏙 도시 배열 탐색  (기준: {base_label})")
        win.resizable(True, True)
        self._center_on_root(win, 620, 540)
        win.grab_set()

        # 설정 행
        cfg = tk.Frame(win)
        cfg.pack(fill=tk.X, padx=12, pady=(10, 4))
        tk.Label(cfg, text="구조체 간격(stride):").pack(side=tk.LEFT)
        stride_var = tk.StringVar(value="704")
        ttk.Entry(cfg, textvariable=stride_var, width=8).pack(side=tk.LEFT, padx=4)
        tk.Label(cfg, text="hex=0x2C0").pack(side=tk.LEFT)
        tk.Label(cfg, text="   탐색 범위:").pack(side=tk.LEFT)
        range_var = tk.StringVar(value="50")
        ttk.Entry(cfg, textvariable=range_var, width=5).pack(side=tk.LEFT, padx=4)
        tk.Label(cfg, text="개 (앞뒤)").pack(side=tk.LEFT)
        scan_btn = ttk.Button(cfg, text="🔍 탐색")
        scan_btn.pack(side=tk.LEFT, padx=10)

        tk.Label(win,
            text=f"기준 주소: 0x{base_addr:08X}  ({base_label})",
            fg="#0055aa", font=("Consolas", 9)).pack(anchor=tk.W, padx=12)

        # 결과 트리
        tf = tk.Frame(win)
        tf.pack(fill=tk.BOTH, expand=True, padx=12, pady=4)
        tree = ttk.Treeview(tf,
            columns=("idx", "주소", "현재값", "라벨"), show="headings", height=14)
        for col, w, anchor in [("idx",50,"center"),("주소",160,"w"),
                                ("현재값",100,"e"),("라벨",180,"w")]:
            tree.heading(col, text=col)
            tree.column(col, width=w, anchor=anchor)
        sb = ttk.Scrollbar(tf, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        # 하단: 라벨 입력 + 저장
        bf = tk.Frame(win)
        bf.pack(fill=tk.X, padx=12, pady=4)
        tk.Label(bf, text="선택 항목 라벨:").pack(side=tk.LEFT)
        lbl_entry = ttk.Entry(bf, width=18)
        lbl_entry.pack(side=tk.LEFT, padx=4)

        status_lbl = tk.Label(win, text="", fg="#555", font=("", 9))
        status_lbl.pack()

        addr_map = {}  # iid -> address

        def do_scan():
            try:
                stride = int(stride_var.get())
                rng = int(range_var.get())
            except ValueError:
                messagebox.showerror("오류", "숫자를 입력하세요.", parent=win)
                return
            tree.delete(*tree.get_children())
            addr_map.clear()
            found = 0
            for i in range(-rng, rng + 1):
                addr = base_addr + stride * i
                val = self.memory_mgr.read_value(addr)
                if val is None:
                    continue
                # 0~10,000,000 범위만 표시 (게임 자원 범위)
                if not (-1 <= val <= 10_000_000):
                    continue
                tag = "base" if i == 0 else ("pos" if val > 0 else "zero")
                iid = tree.insert("", tk.END,
                    values=(f"{i:+d}", f"0x{addr:08X}", f"{val:,}", ""),
                    tags=(tag,))
                addr_map[iid] = addr
                found += 1
            tree.tag_configure("base", background="#cce8ff")
            tree.tag_configure("pos",  background="#f0fff0")
            tree.tag_configure("zero", foreground="#aaa")
            status_lbl.config(text=f"탐색 완료: {found}개 유효 주소 (기준={base_label}, stride={stride})")

        scan_btn.config(command=do_scan)

        def save_selected():
            sel2 = tree.selection()
            if not sel2:
                messagebox.showwarning("없음", "저장할 항목을 선택하세요.", parent=win)
                return
            base_lbl_text = lbl_entry.get().strip()
            saved = 0
            for iid in sel2:
                addr = addr_map.get(iid)
                if addr is None:
                    continue
                row_vals = tree.item(iid, "values")
                idx_str = row_vals[0]  # e.g. "+3" or "-1"
                if len(sel2) == 1 and base_lbl_text:
                    label_to_save = base_lbl_text
                elif base_lbl_text:
                    label_to_save = f"{base_lbl_text}_{idx_str}"
                else:
                    label_to_save = f"{base_label}_{idx_str}"
                self.profile.add_address(label_to_save, addr)
                # 트리에 라벨 표시 업데이트
                tree.item(iid, values=(row_vals[0], row_vals[1], row_vals[2], label_to_save))
                saved += 1
            self._refresh_res()
            status_lbl.config(text=f"{saved}개 저장됨")

        ttk.Button(bf, text="✅ 선택 항목 저장", command=save_selected).pack(side=tk.LEFT, padx=4)
        ttk.Button(bf, text="닫기", command=win.destroy).pack(side=tk.RIGHT, padx=4)

        # 자동으로 탐색 실행
        win.after(100, do_scan)

    def _export_profile(self):
        if not self.profile.addresses:
            messagebox.showwarning("없음", "저장된 주소가 없습니다.\n스캔 탭에서 주소를 저장한 뒤 내보내세요.")
            return
        path = filedialog.asksaveasfilename(
            title="주소 세트 내보내기",
            defaultextension=".json",
            filetypes=[("AI Editer 프로필", "*.json"), ("모든 파일", "*.*")],
            initialfile="삼국지14_주소세트.json")
        if not path:
            return
        try:
            name = os.path.splitext(os.path.basename(path))[0]
            self.profile.export_to_file(path, profile_name=name)
            n = len(self.profile.addresses)
            self._status(f"내보내기 완료: {n}개 주소 → {path}")
            messagebox.showinfo("완료", f"{n}개 주소를 저장했습니다.\n{path}")
        except Exception as e:
            messagebox.showerror("오류", f"내보내기 실패: {e}")

    def _import_profile(self):
        path = filedialog.askopenfilename(
            title="주소 세트 가져오기",
            filetypes=[("AI Editer 프로필", "*.json"), ("모든 파일", "*.*")])
        if not path:
            return
        try:
            n, name, exported = self.profile.import_from_file(path)
            self._refresh_res()
            info = f"프로필: {name}" if name else ""
            date = f"  (저장일: {exported})" if exported else ""
            self._status(f"가져오기 완료: {n}개 주소{date}")
            messagebox.showinfo("완료", f"{n}개 주소를 불러왔습니다.\n{info}{date}")
        except Exception as e:
            messagebox.showerror("오류", f"가져오기 실패: {e}")

    # ── 자동 채우기 ───────────────────────────────────
    def _start_af(self):
        label = self.af_label.get().strip()
        if not label:
            messagebox.showwarning("라벨 없음", "대상 라벨을 입력하세요.")
            return
        tgt = self._int(self.af_target.get(), "목표값")
        thr = self._int(self.af_thresh.get(), "최솟값")
        if tgt is None or thr is None:
            return
        try:
            iv = float(self.af_interval.get())
        except ValueError:
            messagebox.showerror("오류", "주기는 숫자로 입력하세요.")
            return
        self.auto_filler.start(label, tgt, thr, iv)
        self.af_start.config(state=tk.DISABLED)
        self.af_stop.config(state=tk.NORMAL)
        self._af_log(f"시작 | 대상:{label} 목표:{tgt:,} 임계:{thr:,} 주기:{iv}s")

    def _stop_af(self):
        self.auto_filler.stop()
        self.af_start.config(state=tk.NORMAL)
        self.af_stop.config(state=tk.DISABLED)
        self._af_log("중지")

    def _af_log(self, msg):
        def go():
            self.af_log.config(state=tk.NORMAL)
            self.af_log.insert(tk.END, f"[{time.strftime('%H:%M:%S')}] {msg}\n")
            self.af_log.see(tk.END)
            self.af_log.config(state=tk.DISABLED)
            self._status(msg)
        self.root.after(0, go)

    # ── 유틸 ─────────────────────────────────────────
    def _center_on_root(self, win, w, h):
        """팝업을 메인창 중앙에 위치 (듀얼 모니터 이탈 방지)"""
        self.root.update_idletasks()
        rx = self.root.winfo_x()
        ry = self.root.winfo_y()
        rw = self.root.winfo_width()
        rh = self.root.winfo_height()
        x = rx + (rw - w) // 2
        y = ry + (rh - h) // 2
        win.geometry(f"{w}x{h}+{x}+{y}")

    def _need_conn(self):
        if not self.memory_mgr.is_connected():
            messagebox.showwarning("미연결", "먼저 게임 프로세스에 연결하세요.")
            return False
        return True

    def _int(self, text, field):
        try:
            return int(text.replace(",", "").strip())
        except ValueError:
            messagebox.showerror("입력 오류", f"{field}에 숫자를 입력하세요.")
            return None

    def _status(self, msg):
        self.root.after(0, lambda: self.sv.set(msg))

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    app = AIEditerApp()
    app.run()
