import tkinter as tk
from tkinter import filedialog
import subprocess
import threading
import queue
import contextlib
import asyncio
import socket
import ssl
import os
import sys
import csv
import json
import urllib.request
import platform
import time
import shutil
import re
import tempfile
import itertools
import traceback
import signal
import warnings
import shlex
import getpass
import ipaddress
import posixpath
import stat
import configparser
from pathlib import Path
import base64

_PKT_SEND_HELPER = r"""
import sys, json
from scapy.all import conf, Ether, ARP, IP, ICMP, TCP, UDP, DNS, DNSQR, Raw, sr, srp, sendp

params = json.loads(sys.stdin.read())
ptype = params["ptype"]; dst_ip = params["dst_ip"]; src_ip = params.get("src_ip") or None
dst_port = params["dst_port"]; src_port = params["src_port"]; iface = params.get("iface")
payload_bytes = params.get("payload", "").encode(); eth_dst = params["eth_dst"]
count = params.get("count", 1)
responses = []
if iface:
    try:
        conf.iface = iface
    except Exception:
        pass
for _pkt_i in range(count):
    if ptype == "ARP":
        pkt = Ether(dst=eth_dst) / ARP(pdst=dst_ip)
        ans, _ = srp(pkt, timeout=2, iface=iface, verbose=False)
        for _, r in ans:
            responses.append(f"  ARP reply from {r[ARP].psrc}  MAC={r[Ether].src}")
    elif ptype == "ICMP (Ping)":
        pkt = IP(dst=dst_ip, src=src_ip) / ICMP()
        if payload_bytes: pkt = pkt / Raw(load=payload_bytes)
        ans, _ = sr(pkt, timeout=2, verbose=False)
        for _, r in ans:
            responses.append(f"  Reply from {r[IP].src}  type={r[ICMP].type}")
    elif ptype == "TCP SYN":
        pkt = IP(dst=dst_ip, src=src_ip) / TCP(sport=src_port, dport=dst_port, flags="S")
        ans, _ = sr(pkt, timeout=2, verbose=False)
        for _, r in ans:
            flags = r[TCP].flags if TCP in r else "?"
            responses.append(f"  Reply from {r[IP].src}:{r[TCP].sport}  flags={flags}")
    elif ptype == "UDP":
        pkt = IP(dst=dst_ip, src=src_ip) / UDP(sport=src_port, dport=dst_port)
        if payload_bytes: pkt = pkt / Raw(load=payload_bytes)
        ans, _ = sr(pkt, timeout=2, verbose=False)
        for _, r in ans:
            responses.append(f"  Reply from {r[IP].src}")
    elif ptype == "Raw Ethernet":
        pkt = Ether(dst=eth_dst) / Raw(load=payload_bytes or b"SAILFISH")
        sendp(pkt, iface=iface, verbose=False)
        responses.append("  Raw Ethernet frame sent (no reply expected for broadcast).")
    elif ptype == "DNS Query":
        qname = params.get("payload") or "example.com"
        pkt = IP(dst=dst_ip or "8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=qname))
        ans, _ = sr(pkt, timeout=3, verbose=False)
        for _, r in ans:
            if DNS in r and r[DNS].an:
                responses.append(f"  DNS answer: {r[DNS].an.rdata}")
            else:
                responses.append("  DNS: no answer section.")
print(json.dumps({"responses": responses}))
"""

# Frozen executable helper mode: run before display checks, dependency bootstrap, and GUI startup.
# This prevents sudo from launching a second SAILFISH window during raw-packet sends.
if "--sailfish-packet-helper" in sys.argv:
    try:
        _sailfish_helper_namespace = {"__name__": "__main__"}
        exec(compile(_PKT_SEND_HELPER, "<sailfish-packet-helper>", "exec"), _sailfish_helper_namespace)
    except Exception as _sailfish_helper_exc:
        print(json.dumps({"error": f"{type(_sailfish_helper_exc).__name__}: {_sailfish_helper_exc}"}), flush=True)
        raise SystemExit(1)
    raise SystemExit(0)


import hashlib
import importlib
import importlib.util
import xml.etree.ElementTree as ET

# Scapy currently imports a deprecated finite-field Diffie-Hellman primitive through
# its TLS support. This is a dependency warning, not a SAILFISH runtime failure.
try:
    # CryptographyDeprecationWarning is a UserWarning subclass. Avoid hiding
    # unrelated deprecations while keeping this known Scapy/TLS dependency
    # warning from obscuring real SAILFISH startup errors.
    warnings.filterwarnings(
        "ignore",
        message=r"Diffie-Hellman over finite fields .*deprecated.*",
    )
except Exception:
    pass

# ── SAILFISH BOOTSTRAP: install first, import third-party modules second ───────
_IS_WINDOWS = platform.system() == "Windows"
_IS_LINUX   = platform.system() == "Linux"
_IS_GENTOO  = _IS_LINUX and os.path.exists("/etc/gentoo-release")


# GUI preflight must happen BEFORE SAILFISH attempts package installation.
# SAILFISH is a desktop GUI, so a real X11 display (including Xwayland on
# Wayland desktops) is required. We still make startup distro/session-friendly:
# if DISPLAY was not exported, SAILFISH probes local X11 sockets commonly used by
# desktop sessions before reporting that the process is genuinely headless.
def _sailfish_probe_tk_display(display_name):
    previous_display = os.environ.get("DISPLAY")
    try:
        if display_name:
            os.environ["DISPLAY"] = display_name
        probe = tk.Tcl()
        try:
            probe.eval("package require Tk")
            return True
        finally:
            try:
                probe.destroy()
            except Exception:
                pass
    except Exception:
        return False
    finally:
        if previous_display is None:
            os.environ.pop("DISPLAY", None)
        else:
            os.environ["DISPLAY"] = previous_display


def _sailfish_display_candidates():
    candidates = []
    explicit = os.environ.get("DISPLAY", "").strip()
    if explicit:
        candidates.append(explicit)

    # Tk/CustomTkinter currently uses X11/Xwayland. On Linux desktops under
    # Wayland, an Xwayland socket is still commonly available. If the shell
    # lost DISPLAY but the desktop session is local, these sockets give us a
    # safe chance to recover it without guessing at a remote display.
    if _IS_LINUX and not explicit:
        x11_dir = Path("/tmp/.X11-unix")
        try:
            if x11_dir.is_dir():
                for sock in sorted(
                    x11_dir.glob("X[0-9]*"),
                    key=lambda item: int(item.name[1:]) if item.name[1:].isdigit() else 999
                ):
                    number = sock.name[1:]
                    if number.isdigit():
                        candidates.append(f":{number}")
        except Exception:
            pass

    # Preserve order while removing duplicates.
    seen = set()
    return [item for item in candidates if not (item in seen or seen.add(item))]


def _sailfish_gui_display_ready():
    if _IS_WINDOWS:
        return True

    # A real DISPLAY wins immediately. WAYLAND_DISPLAY alone is not enough
    # for Tk; on a Wayland desktop Tk normally talks through Xwayland.
    for candidate in _sailfish_display_candidates():
        if _sailfish_probe_tk_display(candidate):
            if not os.environ.get("DISPLAY"):
                os.environ["DISPLAY"] = candidate
            return True
    return False


def _exit_cleanly_without_display():
    print("=== SAILFISH GUI STARTUP ===", flush=True)
    print("[ERROR] No usable graphical display is available to this process.", flush=True)
    print("[INFO] SAILFISH is a desktop Tk/CustomTkinter application and needs an X11 display (including Xwayland on Wayland desktops).", flush=True)
    if _IS_LINUX:
        print("[INFO] If you are on the Linux desktop, launch SAILFISH from a terminal opened inside that desktop session.", flush=True)
        print("[INFO] If you are in SSH, use X forwarding (ssh -X/-Y) with a working local X server.", flush=True)
        print("[INFO] If you are inside Docker/chroot/another container, pass the host X11 socket and DISPLAY/Xauthority into the container.", flush=True)
        print("[INFO] If you are testing headlessly, use the SAILFISH_OC-Rv1 build smoke test.", flush=True)
        print("[INFO] A headless process cannot display a Tk GUI by itself; no Linux distribution can remove that operating-system requirement.", flush=True)
    raise SystemExit(2)


if not _sailfish_gui_display_ready():
    _exit_cleanly_without_display()


# ---------------------------------------------------------------------------
# PRIVILEGE HELPER (rewritten)
# A GUI app has no terminal, so a bare `sudo nft ...` silently fails whenever the
# account needs a password (the normal case on WSL/Ubuntu). This version:
#   1) uses root directly when already root,
#   2) uses passwordless sudo (sudo -n) when it is configured,
#   3) otherwise asks ONCE in a GUI password box and feeds sudo through SUDO_ASKPASS.
# The password is kept only in this process's memory/environment and is removed on exit.
# ---------------------------------------------------------------------------
_SUDO_MODE = None            # None = unknown, "root", "nopass", "askpass", "unavailable"
_SUDO_LOCK = threading.RLock()
_SUDO_ASKPASS_PATH = None


def _sudo_write_askpass():
    global _SUDO_ASKPASS_PATH
    if _SUDO_ASKPASS_PATH and os.path.isfile(_SUDO_ASKPASS_PATH):
        return _SUDO_ASKPASS_PATH
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "sailfish"
    base.mkdir(parents=True, exist_ok=True)
    path = base / "askpass.sh"
    path.write_text('#!/bin/sh\nprintf \'%s\\n\' "$SAILFISH_SUDO_PW"\n', encoding="utf-8")
    os.chmod(path, 0o700)
    _SUDO_ASKPASS_PATH = str(path)
    return _SUDO_ASKPASS_PATH


def _sudo_forget_password():
    os.environ.pop("SAILFISH_SUDO_PW", None)


try:
    import atexit as _atexit
    _atexit.register(_sudo_forget_password)
except Exception:
    pass


def _sudo_ask_password_dialog(message):
    """Show a masked password prompt on the Tk main thread and return the text (or None)."""
    holder = {"value": None}
    done = threading.Event()

    def ask():
        try:
            from tkinter import simpledialog
            parent = globals().get("gui_init")
            holder["value"] = simpledialog.askstring(
                "SAILFISH needs administrator rights", message, show="*", parent=parent
            )
        except Exception:
            holder["value"] = None
        finally:
            done.set()

    if threading.current_thread() is threading.main_thread():
        ask()
    else:
        try:
            _schedule_ui(ask)
        except Exception:
            return None
        done.wait(timeout=180)
    return holder["value"]


def _sudo_ensure_ready():
    """Return the privilege mode that works on this machine, prompting once if needed."""
    global _SUDO_MODE
    with _SUDO_LOCK:
        if _SUDO_MODE in ("root", "nopass", "askpass"):
            return _SUDO_MODE
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            _SUDO_MODE = "root"
            return _SUDO_MODE
        if not shutil.which("sudo"):
            _SUDO_MODE = "unavailable"
            return _SUDO_MODE
        try:
            probe = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True, timeout=10)
            if probe.returncode == 0:
                _SUDO_MODE = "nopass"
                return _SUDO_MODE
        except Exception:
            pass
        askpass = _sudo_write_askpass()
        os.environ["SUDO_ASKPASS"] = askpass
        message = "SAILFISH needs your Linux (sudo) password to manage the firewall / install packages.\n\nIt is used only for sudo, kept in memory, and never written to disk."
        for _attempt in range(3):
            pw = _sudo_ask_password_dialog(message)
            if pw is None:
                break
            os.environ["SAILFISH_SUDO_PW"] = pw
            try:
                check = subprocess.run(["sudo", "-A", "-k", "true"], capture_output=True, text=True, timeout=20)
                if check.returncode == 0:
                    _SUDO_MODE = "askpass"
                    return _SUDO_MODE
            except Exception:
                pass
            _sudo_forget_password()
            message = "That password did not work. Try again (attempt %d of 3)." % (_attempt + 2)
        _SUDO_MODE = None
        return "unavailable"


def _privileged_command(cmd):
    mode = _sudo_ensure_ready()
    if mode == "root":
        return list(cmd)
    if mode == "nopass":
        return ["sudo", "-n", *cmd]
    if mode == "askpass":
        return ["sudo", "-A", *cmd]
    if shutil.which("pkexec"):
        return ["pkexec", *cmd]
    return list(cmd)


def _valid_local_port(value, default):
    """Parse a local listening port and enforce the TCP/UDP port range."""
    value = (value or "").strip()
    if not value:
        return int(default)
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError("Port must be an integer from 1 to 65535.")
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    return port


def _python_importable(module_name):
    try:
        return importlib.util.find_spec(module_name) is not None
    except (ImportError, ValueError):
        return False


_LAST_INSTALL_OUTPUT = ""   # tail of the most recent failed install command, for the GUI to show

def _run_install_command(cmd, timeout=900):
    global _LAST_INSTALL_OUTPUT
    try:
        print("[SAILFISH INSTALL] $ " + " ".join(shlex.quote(str(x)) for x in cmd), flush=True)
        # Captured (not streamed straight to the console) so a GUI caller can show the
        # real failure — a from-source build (which is all llama-cpp-python ships on
        # Linux; there's no prebuilt wheel) fails with a specific compiler/cmake error
        # that "installation failed" alone doesn't tell you, and the console output was
        # otherwise only visible if SAILFISH happened to be launched from a terminal.
        r = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        print(f"[SAILFISH INSTALL] exit={r.returncode}", flush=True)
        if r.stdout:
            print(r.stdout, flush=True)
        if r.stderr:
            print(r.stderr, file=sys.stderr, flush=True)
        if r.returncode != 0:
            _LAST_INSTALL_OUTPUT = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()[-2000:]
        return r.returncode == 0
    except Exception as exc:
        _LAST_INSTALL_OUTPUT = f"{type(exc).__name__}: {exc}"
        print(f"[SAILFISH INSTALL] {_LAST_INSTALL_OUTPUT}", file=sys.stderr, flush=True)
        return False


def _pip_install(packages):
    if not packages:
        return True

    # Some minimal/containerized Python installs (common on rented GPU "playground"
    # images running as root with no venv) ship without pip at all — every install
    # attempt below would just fail with "No module named pip" / "pip: command not
    # found", which is what actually breaks "Install HF Extras" there, not the lack
    # of a venv itself. ensurepip is part of the Python standard library and bootstraps
    # a working pip in place, with no venv and no extra network access beyond what's
    # already bundled with the interpreter — try that first instead of failing outright.
    try:
        probe = subprocess.run([sys.executable, "-m", "pip", "--version"], capture_output=True, text=True, timeout=20)
        pip_missing = probe.returncode != 0
    except Exception:
        pip_missing = True
    if pip_missing:
        print("[SAILFISH INSTALL] pip not available for this interpreter — bootstrapping with ensurepip.", flush=True)
        try:
            subprocess.run([sys.executable, "-m", "ensurepip", "--upgrade"], capture_output=True, text=True, timeout=120)
        except Exception as exc:
            print(f"[SAILFISH INSTALL] ensurepip failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)

    # In a virtualenv/venv, install directly into that environment.
    # `pip --user` is deliberately avoided there because Python rejects it.
    in_venv = bool(getattr(sys, "base_prefix", sys.prefix) != sys.prefix or os.environ.get("VIRTUAL_ENV"))
    if in_venv:
        return _run_install_command(
            [sys.executable, "-m", "pip", "install", "--upgrade", *packages],
            timeout=900,
        )

    # Prefer a user install for normal non-venv Linux users.
    if _IS_LINUX:
        try:
            user = subprocess.run(
                [sys.executable, "-m", "pip", "install", "--user", "--upgrade", *packages],
                capture_output=True,
                text=True,
                timeout=900,
            )
        except subprocess.TimeoutExpired as exc:
            print(f"[SAILFISH INSTALL] pip --user timed out: {exc}", file=sys.stderr, flush=True)
            user = None
        if user is not None and user.returncode == 0:
            return True

        err = ((user.stdout if user is not None else "") or "") + "\n" + ((user.stderr if user is not None else "") or "")
        try:
            help_r = subprocess.run(
                [sys.executable, "-m", "pip", "install", "--help"],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except Exception:
            help_r = None
        help_text = ((help_r.stdout if help_r is not None else "") or "") + "\n" + ((help_r.stderr if help_r is not None else "") or "")
        if "--break-system-packages" in help_text:
            return _run_install_command(
                [sys.executable, "-m", "pip", "install", "--break-system-packages", "--upgrade", *packages],
                timeout=900,
            )

        # Final normal pip attempt, useful on distributions that permit it.
        normal = _run_install_command(
            [sys.executable, "-m", "pip", "install", "--upgrade", *packages],
            timeout=900,
        )
        if normal:
            return True
        print(err[-4000:], file=sys.stderr, flush=True)
        return False

    return _run_install_command(
        [sys.executable, "-m", "pip", "install", "--upgrade", *packages],
        timeout=900,
    )


def _auto_install_deps():
    # Keep large AI packages optional; core GUI/network pieces are installed here.
    required = {
        "customtkinter": "customtkinter",
        "scapy": "scapy",
        "pyshark": "pyshark",
        "paramiko": "paramiko",
        "nmap": "python-nmap",
        "cryptography": "cryptography",
        "requests": "requests",
    }
    missing = [pkg for mod, pkg in required.items() if not _python_importable(mod)]
    if missing:
        print(f"[SAILFISH] Installing missing Python packages: {missing}", flush=True)
        _pip_install(missing)


def _auto_install_linux_sys():
    """Install native runtime tools across common Linux distributions.

    The application does not assume Debian/Ubuntu. It detects the available
    package manager and installs only missing runtime commands. Unknown Linux
    distributions are still allowed to start; the GUI reports missing tools.
    """
    if not _IS_LINUX:
        return

    if _IS_GENTOO and shutil.which("emerge"):
        tools = [
            ("nmap", "net-analyzer/nmap"),
            ("ssh", "net-misc/openssh"),
            ("scp", "net-misc/openssh"),
            ("sftp", "net-misc/openssh"),
            ("sshd", "net-misc/openssh"),
            ("ss", "sys-apps/iproute2"),
            ("ansible", "app-admin/ansible"),
            ("sshpass", "net-misc/sshpass"),
            ("traceroute", "net-analyzer/traceroute"),
        ]
        missing_atoms = []
        for command, atom in tools:
            if not shutil.which(command) and atom not in missing_atoms:
                missing_atoms.append(atom)
        if missing_atoms:
            _run_install_command(
                _privileged_command(["emerge", "--ask=n", "--oneshot", *missing_atoms]),
                timeout=1800,
            )
        return

    # Debian / Ubuntu / Mint / Pop!
    if shutil.which("apt-get"):
        mapping = {
            "nmap": "nmap",
            "sshd": "openssh-server",
            "ssh": "openssh-client",
            "scp": "openssh-client",
            "sftp": "openssh-client",
            "ss": "iproute2",
            "nft": "nftables",
            "ansible": "ansible",
            "sshpass": "sshpass",
            "traceroute": "traceroute",
        }
        missing = sorted({pkg for cmd, pkg in mapping.items() if not shutil.which(cmd)})
        if missing:
            _run_install_command(_privileged_command(["apt-get", "update"]), timeout=600)
            _run_install_command(_privileged_command(["apt-get", "install", "-y", *missing]), timeout=1200)
        return

    # Fedora / RHEL / Rocky / Alma / openSUSE MicroOS derivatives that expose dnf.
    if shutil.which("dnf"):
        pkgs = [
            "nmap", "openssh-server", "openssh-clients", "iproute",
            "nftables", "ansible", "sshpass", "traceroute",
        ]
        # Do not force the whole stack when the user already has most of it.
        required_commands = [
            ("nmap", "nmap"), ("openssh-server", "sshd"),
            ("openssh-clients", "ssh"), ("openssh-clients", "scp"),
            ("openssh-clients", "sftp"), ("pipewire", "wpctl"),
            ("wireplumber", "wireplumber"), ("iproute", "ss"),
            ("nftables", "nft"), ("ansible", "ansible"),
            ("sshpass", "sshpass"), ("traceroute", "traceroute"),
        ]
        missing = []
        for package, command in required_commands:
            if not shutil.which(command) and package not in missing:
                missing.append(package)
        _run_install_command(_privileged_command(["dnf", "install", "-y", *(missing or pkgs)]), timeout=1500)
        return

    # Fedora/RHEL systems still shipping yum.
    if shutil.which("yum"):
        _run_install_command(
            _privileged_command([
                "yum", "install", "-y", "nmap", "openssh-server",
                "openssh-clients",
                "wireplumber", "iproute", "nftables", "ansible", "sshpass", "traceroute",
            ]),
            timeout=1500,
        )
        return

    # Arch / Manjaro / EndeavourOS.
    if shutil.which("pacman"):
        _run_install_command(
            _privileged_command([
                "pacman", "-Sy", "--noconfirm", "nmap",
                "openssh",
                "wireplumber", "iproute2", "nftables", "ansible", "sshpass", "traceroute",
            ]),
            timeout=1500,
        )
        return

    # openSUSE / SUSE.
    if shutil.which("zypper"):
        _run_install_command(
            _privileged_command([
                "zypper", "--non-interactive", "install", "--no-recommends",
                "nmap", "openssh",
                "iproute2", "nftables", "ansible", "sshpass", "traceroute",
            ]),
            timeout=1500,
        )
        return

    # Alpine.
    if shutil.which("apk"):
        _run_install_command(
            _privileged_command([
                "apk", "add", "nmap", "openssh",
                "iproute2", "nftables", "ansible", "sshpass", "traceroute",
            ]),
            timeout=1500,
        )
        return

    # Void Linux.
    if shutil.which("xbps-install"):
        _run_install_command(
            _privileged_command([
                "xbps-install", "-Sy", "nmap", "openssh", "iproute2",
                "nftables", "ansible", "sshpass",
            ]),
            timeout=1500,
        )
        return

    # Solus.
    if shutil.which("eopkg"):
        _run_install_command(
            _privileged_command([
                "eopkg", "install", "-y", "nmap", "openssh", "iproute2",
                "nftables", "ansible", "sshpass",
            ]),
            timeout=1500,
        )
        return

    print(
        "[SAILFISH] Linux detected, but no supported package manager was found. "
        "The GUI will still launch; missing native tools must be installed manually.",
        flush=True,
    )

# PyInstaller already carries the Python interpreter and modules. Never run pip using
# the frozen app executable itself; `SAILFISH_OC-Rv1 -m pip` would relaunch the GUI.
_BUILD_IS_FROZEN = bool(getattr(sys, "frozen", False))
if not _BUILD_IS_FROZEN:
    _auto_install_deps()

# On source launches keep the existing one-time native bootstrap behavior. In the
# packaged executable, defer it until after the GUI is visible so apt/dnf/pacman and
# privilege prompts cannot hold the first window behind a long blocking operation.
_SYS_DEPS_MARKER = os.path.join(os.path.expanduser("~"), ".sailfish", ".sys_deps_checked")
_DEFERRED_NATIVE_BOOTSTRAP = bool(_BUILD_IS_FROZEN and _IS_LINUX and not os.path.exists(_SYS_DEPS_MARKER))
if not _BUILD_IS_FROZEN and not os.path.exists(_SYS_DEPS_MARKER):
    _auto_install_linux_sys()
    try:
        os.makedirs(os.path.dirname(_SYS_DEPS_MARKER), exist_ok=True)
        with open(_SYS_DEPS_MARKER, "w", encoding="utf-8") as _f:
            _f.write("checked\n")
    except Exception:
        pass

# Third-party imports happen only after bootstrap.
try:
    import customtkinter as ct
except ImportError as exc:
    raise SystemExit(f"SAILFISH cannot start: customtkinter is still unavailable: {exc}")

# CTk runs its own internal DPI-scaling watcher on Linux (polls xrandr/Xft.dpi on a
# timer and can trigger a full widget rescale + redraw entirely on its own, with no
# code of ours involved). On some Linux setups this misfires or fires concurrently
# with the window's own first paint, producing exactly "window appears, then goes
# blank/glitches" on launch — not a SAILFISH bug, a known CTk-on-Linux interaction.
# Turning it off is the documented fix; SAILFISH doesn't rely on live DPI rescaling.
try:
    ct.deactivate_automatic_dpi_awareness()
except Exception:
    pass


def _patch_ctk_scrollableframe_tk_compat():
    """Make CTkScrollableFrame wheel handling tolerant of Tk returning widget paths.

    Some newer Tk/Python combinations can deliver event.widget as a Tcl path string.
    CustomTkinter's stock scroll check assumes it is already a widget object and then
    accesses .master, producing: AttributeError: 'str' object has no attribute 'master'.
    Resolve the path first and retain the normal parent-chain check.
    """
    try:
        from customtkinter.windows.widgets import ctk_scrollable_frame as _ctk_sf

        def _safe_check_if_valid_scroll(self, widget):
            if isinstance(widget, str):
                try:
                    widget = self.winfo_toplevel().nametowidget(widget)
                except Exception:
                    try:
                        widget = self.nametowidget(widget)
                    except Exception:
                        return False
            if widget is self:
                return True
            parent = getattr(widget, "master", None)
            if parent is None:
                return False
            if parent is self:
                return True
            return _safe_check_if_valid_scroll(self, parent)

        _ctk_sf.CTkScrollableFrame._check_if_valid_scroll = _safe_check_if_valid_scroll
    except Exception as exc:
        print(f"[SAILFISH] CTkScrollableFrame compatibility patch unavailable: {exc}", file=sys.stderr, flush=True)


_patch_ctk_scrollableframe_tk_compat()
try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    nmap = None
    NMAP_AVAILABLE = False
try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    pyshark = None
    PYSHARK_AVAILABLE = False

# (The rest of the AI/local-model stack — torch, transformers, diffusers,
# huggingface_hub — was removed along with the Second Thought panel.)

PARAMIKO_AVAILABLE = False
SCAPY_AVAILABLE = False
CRYPTOGRAPHY_AVAILABLE = False

ansible_process = None
ansible_stop_event = threading.Event()

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    paramiko = None

try:
    import scapy.all as scapy_core
    SCAPY_AVAILABLE = True
except ImportError:
    scapy_core = None

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    Fernet = InvalidToken = None


# Explicitly managed local host-service state.
ssh_host_process = None
ssh_host_config_path = None
remote_host_socket = None
remote_host_thread = None
remote_host_stop_event = threading.Event()

# ── WSL WARM-UP: boots WSL in background so Ansible is instant ────────────
_wsl_warm    = threading.Event()
_wsl_warm_ok = [False]

def _do_wsl_warmup():
    if not _IS_WINDOWS or not shutil.which("wsl"):
        _wsl_warm_ok[0] = True
        _wsl_warm.set()
        return
    try:
        r = subprocess.run(["wsl","echo","sailfish_ready"],
                           capture_output=True, timeout=90)
        _wsl_warm_ok[0] = (r.returncode == 0)
    except Exception:
        _wsl_warm_ok[0] = False
    _wsl_warm.set()

threading.Thread(target=_do_wsl_warmup, name="SAILFISH-WSLWarm", daemon=True).start()

def _wait_for_wsl(ui_cb):
    if _wsl_warm.is_set():
        return _wsl_warm_ok[0]
    ui_cb("[INFO] Warming up WSL (~20 s first time)...\n")
    _wsl_warm.wait(timeout=90)
    if not _wsl_warm_ok[0]:
        ui_cb("[ERROR] WSL did not start. Open a WSL terminal once then retry.\n")
        return False
    ui_cb("[INFO] WSL ready.\n")
    return True

def _ansible_env():
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"]          = "1"
    env["ANSIBLE_FORCE_COLOR"]       = "0"
    env["ANSIBLE_NOCOLOR"]           = "1"
    env["ANSIBLE_HOST_KEY_CHECKING"] = "False"
    return env

_ANSIBLE_CRED_FILE = {"path": None}

def _ansible_cleanup_cred_file():
    p = _ANSIBLE_CRED_FILE.get("path")
    _ANSIBLE_CRED_FILE["path"] = None
    if p:
        try:
            os.remove(p)
        except Exception:
            pass

try:
    import atexit as _atexit_cred
    _atexit_cred.register(_ansible_cleanup_cred_file)
except Exception:
    pass

def _ansible_credentials_args():
    """GUI SSH user/password are used as DEFAULTS only.

    FIX: they used to be passed with -e (extra vars), which has the HIGHEST Ansible
    precedence and therefore overwrote every per-host ansible_user / ansible_ssh_pass in
    the inventory - so devices with different logins all got the same one and failed.
    Now they go into a small private temporary inventory as [all:vars]. Ansible gives
    host vars and specific group vars priority over [all:vars], so any login written in
    your real inventory still wins; the GUI values only fill in hosts that have none.
    The password is also no longer shown in the command line printed in the output box.
    """
    try:
        user   = ansible_ssh_user_entry.get().strip()
        passwd = ansible_ssh_pass_entry.get().strip()
    except Exception:
        return []
    if not user and not passwd:
        return []

    def _q(v):
        return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"

    lines = ["[all:vars]"]
    if user:
        lines.append(f"ansible_user={_q(user)}")
    if passwd:
        lines.append(f"ansible_ssh_pass={_q(passwd)}")
        lines.append(f"ansible_become_pass={_q(passwd)}")
    try:
        _ansible_cleanup_cred_file()
        fd, path = tempfile.mkstemp(prefix="sailfish_ansible_defaults_", suffix=".ini")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
        _ANSIBLE_CRED_FILE["path"] = path
        return ["-i", path]
    except Exception:
        # Fallback to the old behaviour if the temp file cannot be written
        args = []
        if user:
            args += ["-e", f"ansible_user={user}"]
        if passwd:
            args += ["-e", f"ansible_ssh_pass={passwd}", "-e", f"ansible_become_pass={passwd}"]
        return args


# --- UI UPDATE QUEUE: prevents flooding gui_init.after(0,...) which freezes the window ---
_ui_q: "queue.Queue[callable]" = queue.Queue()

def _schedule_ui(fn):
    """Queue a callable to run on the main thread. Thread-safe, non-blocking."""
    _ui_q.put_nowait(fn)

def _ui_flush():
    """Drain up to 80 queued UI updates per frame (~60 fps). Called by mainloop timer.

    BUG THIS FIXES: the old version wrapped the WHOLE for-loop in one try/except, so if
    any single queued update raised, every OTHER update still queued in that batch got
    silently dropped too — nothing shown in the GUI, nothing printed anywhere. Each
    callback now gets its own try/except so one bad update can't take out its neighbors,
    and errors get at least a one-line note on stderr instead of vanishing completely.
    """
    for _ in range(80):
        try:
            fn = _ui_q.get_nowait()
        except queue.Empty:
            break
        try:
            fn()
        except Exception as exc:
            try:
                print(f"[SAILFISH UI update error] {type(exc).__name__}: {exc}", file=sys.stderr)
            except Exception:
                pass
    try:
        gui_init.after(16, _ui_flush)
    except Exception:
        pass

_CONSOLE_MAX_LINES = 2000   # hard cap on scrollback kept in any console/output textbox
_CONSOLE_TRIM_TO = 1200     # trimmed down to this many lines once the cap is hit

def _trim_console(widget):
    """Cap scrollback on a console/output textbox so it stays fast no matter how long a
    capture/run goes on. A tkinter Text widget (what every CTkTextbox wraps) gets slower
    to insert into and re-render as its total content grows, with no built-in limit —
    that unbounded growth is what caused severe slowdowns/freezes under heavy, sustained
    output (live remote packet capture especially, since it can run indefinitely). Every
    high-volume console in SAILFISH funnels through one of a small number of UI-update
    helpers, so capping scrollback here fixes all of them at once instead of one at a
    time. Safe to call often — it's a no-op until the cap is actually exceeded."""
    try:
        line_count = int(widget.index("end-1c").split(".")[0])
        if line_count > _CONSOLE_MAX_LINES:
            widget.delete("1.0", f"{line_count - _CONSOLE_TRIM_TO}.0")
    except Exception:
        pass

import contextlib

@contextlib.contextmanager
def _lb_unlocked(widget):
    """Deliberately a no-op today. An earlier pass here tried disabling widget
    `state` outright around writes — the textbook-correct way to make a Tk text
    widget read-only-but-copyable — but this codebase has ~20 direct
    widget.insert()/.delete() calls scattered outside the handful of funnel
    functions wired up to this helper (placeholder/ready text set at widget
    creation, tool-check output, scan start/stop messages, etc.). Any of those
    firing after the widget had been left disabled would silently do nothing —
    a real regression, not a visible error, so it could ship unnoticed. Rather
    than audit every call site under time pressure, this stays a harmless
    pass-through; the actual fix for the reported bug (middle-click paste
    editing a result pane — see _lb_protect_output_console) doesn't need
    widget state touched at all, so it carries none of that risk."""
    yield

# --- OPTIONAL FRAMEWORK & PROTOCOL IMPORTS (defined once above) ---

# Set general appearance
ct.set_default_color_theme("blue")

# =============================================================================
# SAILFISH THEME LAYER  (visual only — no application logic lives here)
#
# One place that controls how SAILFISH looks. It recolours the widgets through a
# single palette, so the rest of the program is untouched:
#   * Light  = white + electric blue  (default)
#   * Dark   = SpaceX-style black + white + blue  (toggle with the THEME button)
# Switch live with the "THEME" button, or start with  SAILFISH_THEME=dark|light.
# Emergency fallback to the old look:  SAILFISH_THEME=classic
# =============================================================================
_LB_THEME_ENABLED = os.environ.get("SAILFISH_THEME", "").strip().lower() not in ("classic", "off", "0", "old")
_LB_PREF_FILE = os.path.join(os.path.expanduser("~"), ".sailfish_theme")
_LB_FONT_BUMP = 1.28            # overall text size boost (A-/A+ still works on top) — bumped for readability
_LB_UI_FONTS = ("Inter", "Segoe UI", "SF Pro Display", "Helvetica Neue", "Roboto", "Noto Sans",
                "Ubuntu", "Cantarell", "DejaVu Sans", "Helvetica", "Arial")
_LB_MONO_FONTS = ("JetBrains Mono", "Cascadia Mono", "Cascadia Code", "Fira Code", "Source Code Pro",
                  "Consolas", "DejaVu Sans Mono", "Liberation Mono", "Menlo", "Courier New")


def _lb_load_mode():
    env = os.environ.get("SAILFISH_THEME", "").strip().lower()
    if env in ("light", "dark"):
        return env
    try:
        with open(_LB_PREF_FILE, "r", encoding="utf-8") as fh:
            saved = fh.read().strip().lower()
        if saved in ("light", "dark"):
            return saved
    except Exception:
        pass
    return "light"


_LB_MODE = "dark"  # SAILFISH: single matte-black theme, no light mode to load/save

# category -> (fill_light, fill_dark, hover_light, hover_dark, text_light, text_dark)
_LB_CAT = {
    # (fill_light, fill_dark, hover_light, hover_dark, text_light, text_dark)
    # SAILFISH palette: matte black, green, cool corporate blue. One theme only —
    # both slots of every tuple carry the SAME value on purpose, so any leftover
    # light/dark branch elsewhere in the app still renders identically instead of
    # needing every such branch hunted down individually. Red/amber are kept for
    # Stop/error/warning only, since reskinning those to green would break the
    # universal "red = stop, danger" convention users already rely on.
    "accent":  ("#22c55e", "#22c55e", "#16a34a", "#16a34a", "#22c55e", "#34d67a"),
    "success": ("#22c55e", "#22c55e", "#16a34a", "#16a34a", "#22c55e", "#34d67a"),
    "warning": ("#d97706", "#d97706", "#b45309", "#b45309", "#d97706", "#f5a524"),
    "danger":  ("#dc2626", "#dc2626", "#b91c1c", "#b91c1c", "#dc2626", "#ff6b6b"),
    "neutral": ("#3b82f6", "#3b82f6", "#2563eb", "#2563eb", "#3b82f6", "#5b9dfb"),
    "info":    ("#3b82f6", "#3b82f6", "#2563eb", "#2563eb", "#3b82f6", "#5b9dfb"),
    "text":    ("#0a0c0c", "#0a0c0c", "#121716", "#121716", "#e9f3ee", "#e9f3ee"),
    "muted":   ("#0a0c0c", "#0a0c0c", "#121716", "#121716", "#8fa89d", "#8fa89d"),
    "well":    ("#0a0c0c", "#0a0c0c", "#101514", "#101514", "#e9f3ee", "#e9f3ee"),
    "card":    ("#121716", "#121716", "#182020", "#182020", "#e9f3ee", "#e9f3ee"),
    "panel":   ("#121716", "#121716", "#1a211f", "#1a211f", "#e9f3ee", "#e9f3ee"),
    "line":    ("#24332c", "#24332c", "#2d443a", "#2d443a", "#e9f3ee", "#e9f3ee"),
    "white":   ("#121716", "#121716", "#182020", "#182020", "#e9f3ee", "#e9f3ee"),
    "sel":     ("#1d3a2c", "#1d3a2c", "#1d3a2c", "#1d3a2c", "#e9f3ee", "#e9f3ee"),
}
# every colour the old UI used -> what it MEANS (so it can be re-expressed in the new palette)
_LB_HEX_CAT = {}
for _cat, _hexes in {
    "well":    "101318 0f141a 10151b 11161d 11151a",
    "card":    "14181f 151a21 1b2027",
    "panel":   "1f242d 1f2630 202631",
    "line":    "343b47 3a4652",
    "text":    "dcdde1 d4d4d4 c0c6cf b8bec8 aab2bd",
    "muted":   "9aa4ad 8f98a6",
    "info":    "9cdcfe",
    "accent":  "3498db 8e44ad 732d91 2980b9 2471a3 d4ac0d f1c40f b8890a",
    "warning": "e67e22 f39c12 d35400",
    "success": "2ecc71 27ae60 16a085 13866f",
    "danger":  "e74c3c 8e2f2f 6e2424",
    "neutral": "34495e 2c3e50 8e6d1f 6e551a",
    "white":   "ffffff",
}.items():
    for _h in _hexes.split():
        _LB_HEX_CAT["#" + _h] = _cat


def _lb_guess_cat(h):
    """Fallback for any colour not in the table (keeps future code themed too)."""
    try:
        import colorsys
        r, g, b = (int(h[i:i + 2], 16) / 255.0 for i in (1, 3, 5))
        hue, sat, val = colorsys.rgb_to_hsv(r, g, b)
        if sat < 0.22:
            return "panel" if val < 0.45 else "text"
        deg = hue * 360
        if deg < 20 or deg >= 340:
            return "danger"
        if deg < 70:
            return "warning"
        if deg < 170:
            return "success"
        return "accent"
    except Exception:
        return "panel"


def _lb_kind(name):
    n = str(name).lower()
    if n == "selectbackground":
        return "sel"
    if "text_color" in n or n in ("fg", "foreground", "selectforeground"):
        return "text"
    if "hover" in n:
        return "hover"
    if "border" in n or n in ("highlightbackground", "highlightcolor"):
        return "border"
    if n.endswith("color") or n in ("bg", "background", "selectbackground"):
        return "fill"
    return None


def _lb_row(value):
    h = value.lower()
    if len(h) == 4:
        h = "#" + "".join(c * 2 for c in h[1:])
    return _LB_CAT[_LB_HEX_CAT.get(h) or _lb_guess_cat(h)], _LB_HEX_CAT.get(h) or _lb_guess_cat(h)


def _lb_pair(kind, value):
    """Old hex colour -> (light, dark) tuple for customtkinter."""
    if kind == "sel":
        s = _LB_CAT["sel"]
        return (s[0], s[1])
    row, cat = _lb_row(value)
    if kind == "text":
        return (row[4], row[5])
    if kind == "hover":
        return (row[2], row[3])
    if kind == "border" and cat not in ("accent", "success", "warning", "danger"):
        line = _LB_CAT["line"]
        return (line[0], line[1])
    return (row[0], row[1])


def _lb_single(kind, value):
    """Old hex colour -> one colour for the CURRENT mode (for plain tk widgets)."""
    light, dark = _lb_pair(kind, value)
    return light if _LB_MODE == "light" else dark


_LB_FONT_CACHE = {}


def _lb_pick_font(kind):
    if kind in _LB_FONT_CACHE:
        return _LB_FONT_CACHE[kind]
    candidates = _LB_UI_FONTS if kind == "ui" else _LB_MONO_FONTS
    try:
        import tkinter.font as _tkfont
        have = {f.lower(): f for f in _tkfont.families()}
        for name in candidates:
            if name.lower() in have:
                _LB_FONT_CACHE[kind] = have[name.lower()]
                return _LB_FONT_CACHE[kind]
        _LB_FONT_CACHE[kind] = candidates[-1]
        return _LB_FONT_CACHE[kind]
    except Exception:
        return candidates[-1]


def _lb_font(f):
    try:
        if (isinstance(f, (tuple, list)) and len(f) >= 2
                and isinstance(f[0], str) and isinstance(f[1], (int, float))):
            family = f[0].lower()
            kind = "mono" if family in ("consolas", "courier", "courier new", "monospace", "menlo", "monaco") else "ui"
            size = f[1]
            if size > 0:
                size = max(9, int(round(size * _LB_FONT_BUMP)))
            return (_lb_pick_font(kind), size) + tuple(f[2:])
    except Exception:
        pass
    return f


def _lb_fix_kwargs(kw):
    for key in list(kw):
        value = kw[key]
        if key == "font":
            kw[key] = _lb_font(value)
            continue
        if isinstance(value, str) and value.startswith("#") and len(value) in (4, 7):
            kind = _lb_kind(key)
            if kind:
                kw[key] = _lb_pair(kind, value)
    return kw


_LB_TK_WIDGETS = []   # (weakref, original kwargs) for plain-tk widgets that can't hold a (light, dark) pair


def _lb_install_widget_patches():
    import weakref
    size_defaults = {"CTkButton": {"height": 36}, "CTkEntry": {"height": 36}, "CTkOptionMenu": {"height": 36}}
    names = ("CTk", "CTkToplevel", "CTkFrame", "CTkScrollableFrame", "CTkButton", "CTkLabel", "CTkEntry",
             "CTkTextbox", "CTkOptionMenu", "CTkCheckBox", "CTkTabview", "CTkSwitch", "CTkRadioButton",
             "CTkComboBox")
    line = _LB_CAT["line"]

    def make(cls_name, orig_init, orig_cfg):
        def __init__(self, *args, **kw):
            try:
                had_hex_fill = isinstance(kw.get("fg_color"), str) and kw["fg_color"].startswith("#")
                _lb_fix_kwargs(kw)
                for k, v in size_defaults.get(cls_name, {}).items():
                    kw.setdefault(k, v)
                if cls_name == "CTkFrame" and had_hex_fill:
                    kw.setdefault("border_width", 1)
                    kw.setdefault("border_color", (line[0], line[1]))
                if cls_name == "CTkTextbox":
                    kw.setdefault("border_width", 1)
                    kw.setdefault("border_color", (line[0], line[1]))
            except Exception:
                pass
            orig_init(self, *args, **kw)
            if cls_name == "CTkTabview":
                try:
                    self._segmented_button.configure(font=(_lb_pick_font("ui"), 15, "bold"), height=40)
                except Exception:
                    pass

        def configure(self, *args, **kw):
            try:
                _lb_fix_kwargs(kw)
            except Exception:
                pass
            return orig_cfg(self, *args, **kw)

        return __init__, configure

    for name in names:
        cls = getattr(ct, name, None)
        if cls is None or cls.__dict__.get("_lb_patched"):
            continue
        try:
            cls.__init__, cls.configure = make(name, cls.__init__, cls.configure)
            cls._lb_patched = True
        except Exception:
            pass

    # plain tk.Listbox: needs single colours, re-applied on theme toggle (kept generic in
    # case a future panel adds one; nothing currently uses tk.Listbox)
    try:
        if not tk.Listbox.__dict__.get("_lb_patched"):
            orig_lb_init = tk.Listbox.__init__

            def lb_init(self, *args, **kw):
                original = {}
                try:
                    for key in ("bg", "fg", "selectbackground", "selectforeground", "background", "foreground"):
                        if isinstance(kw.get(key), str) and kw[key].startswith("#"):
                            original[key] = kw[key]
                            kw[key] = _lb_single(_lb_kind(key), kw[key])
                    kw.setdefault("highlightthickness", 1)
                    kw.setdefault("highlightbackground", _lb_single("border", "#343b47"))
                    kw.setdefault("highlightcolor", _lb_single("border", "#343b47"))
                    kw.setdefault("relief", "flat")
                except Exception:
                    pass
                orig_lb_init(self, *args, **kw)
                try:
                    if "selectbackground" not in original:
                        original["selectbackground"] = "#34495e"
                        self.configure(selectbackground=_lb_single("sel", "#34495e"))
                    if "selectforeground" not in original:
                        original["selectforeground"] = "#dcdde1"
                        self.configure(selectforeground=_lb_single("text", "#dcdde1"))
                    _LB_TK_WIDGETS.append((weakref.ref(self), original))
                except Exception:
                    pass

            tk.Listbox.__init__ = lb_init
            tk.Listbox._lb_patched = True
    except Exception:
        pass


def _lb_apply_theme_defaults():
    """Default look for every widget that does NOT hard-code its own colours.

    SAILFISH theme: matte black base, green as the primary brand/action color,
    cool blue as the secondary accent — one theme only, no light mode. Every
    tuple below deliberately repeats the same value in both slots (rather than
    removing the light/dark tuple structure outright) so any other part of the
    app that still branches on light vs dark renders identically either way,
    without needing every such branch hunted down and rewritten individually.
    """
    T = ct.ThemeManager.theme

    def setk(section, **values):
        d = T.get(section)
        if isinstance(d, dict):
            for k, v in values.items():
                if k in d:
                    d[k] = list(v) if isinstance(v, tuple) else v

    GREEN = ("#22c55e", "#22c55e"); GREEN_H = ("#16a34a", "#16a34a")
    BLACK = ("#0a0c0c", "#0a0c0c")
    CARD = ("#121716", "#121716"); CARD_TOP = ("#1a211f", "#1a211f")
    line = ("#24332c", "#24332c")
    text = ("#e9f3ee", "#e9f3ee")
    muted = ("#8fa89d", "#8fa89d")
    # Bright green/blue accent fills both read well with near-black text.
    btn_text = ("#07120d", "#07120d")
    setk("CTk", fg_color=BLACK)
    setk("CTkToplevel", fg_color=BLACK)
    setk("CTkFrame", fg_color=BLACK, top_fg_color=CARD,
         border_color=line, corner_radius=6)
    setk("CTkButton", fg_color=GREEN, hover_color=GREEN_H, border_color=line, corner_radius=4,
         text_color=btn_text, text_color_disabled=("#4a5a52", "#4a5a52"))
    setk("CTkLabel", text_color=text)
    setk("CTkEntry", fg_color=CARD, border_color=line, text_color=text,
         placeholder_text_color=muted, corner_radius=4, border_width=1)
    setk("CTkCheckBox", fg_color=GREEN, hover_color=GREEN_H, border_color=line,
         checkmark_color=btn_text, text_color=text, corner_radius=3)
    setk("CTkSwitch", progress_color=GREEN, button_color=CARD_TOP, text_color=text)
    setk("CTkOptionMenu", fg_color=GREEN, button_color=GREEN_H, button_hover_color=("#16a34a", "#16a34a"),
         text_color=btn_text, corner_radius=4)
    setk("CTkComboBox", fg_color=CARD, border_color=line,
         button_color=GREEN, button_hover_color=GREEN_H, text_color=text)
    setk("CTkTextbox", fg_color=("#070908", "#070908"), border_color=line, text_color=text,
         scrollbar_button_color=line, scrollbar_button_hover_color=("#2d443a", "#2d443a"),
         corner_radius=4, border_width=1)
    setk("CTkScrollbar", button_color=line, button_hover_color=("#2d443a", "#2d443a"))
    setk("CTkScrollableFrame", label_fg_color=CARD_TOP)
    setk("CTkTabview", fg_color=("#070908", "#070908"), border_color=line,
         segmented_button_fg_color=BLACK,
         segmented_button_selected_color=("#1d3a2c", "#1d3a2c"),
         segmented_button_selected_hover_color=("#24472f", "#24472f"),
         segmented_button_unselected_color=CARD,
         segmented_button_unselected_hover_color=CARD_TOP,
         text_color=text, text_color_disabled=muted)
    setk("DropdownMenu", fg_color=CARD, hover_color=("#1d3a2c", "#1d3a2c"), text_color=text)


def _lb_after_root():
    """Called right after the main window exists: default font family/size need a live Tk root."""
    try:
        font_cfg = ct.ThemeManager.theme.get("CTkFont")
        if isinstance(font_cfg, dict):
            for platform_key, cfg in font_cfg.items():
                if isinstance(cfg, dict):
                    if "size" in cfg and isinstance(cfg["size"], (int, float)):
                        cfg["size"] = int(round(cfg["size"] * _LB_FONT_BUMP))
                    if platform_key in ("Linux", "linux", "Windows", "macOS") and "family" in cfg:
                        cfg["family"] = _lb_pick_font("ui")
    except Exception:
        pass


def sailfish_toggle_theme():
    """Switch Light <-> Dark live and remember the choice."""
    global _LB_MODE
    _LB_MODE = "dark" if _LB_MODE == "light" else "light"
    try:
        ct.set_appearance_mode(_LB_MODE)
    except Exception:
        pass
    for ref, original in list(_LB_TK_WIDGETS):
        widget = ref()
        if widget is None:
            continue
        try:
            for key, hex_value in original.items():
                widget.configure(**{key: _lb_single(_lb_kind(key), hex_value)})
            widget.configure(highlightbackground=_lb_single("border", "#343b47"),
                             highlightcolor=_lb_single("border", "#343b47"))
        except Exception:
            pass
    try:
        with open(_LB_PREF_FILE, "w", encoding="utf-8") as fh:
            fh.write(_LB_MODE)
    except Exception:
        pass
    try:
        # Every CTk widget colored with a (light, dark) tuple is supposed to repaint
        # itself live when the mode switches — but CTk draws rounded-corner frames and
        # labels onto an internal Canvas, and on some Linux/X11 window managers that
        # canvas doesn't fully redraw on a live appearance-mode change: it can leave
        # faint stale-color "ghosting" behind (most visible on big flat areas like
        # panel headers) until something forces a real repaint. A 1px resize-and-back
        # forces every widget to re-layout and redraw, clearing it out.
        gui_init.update_idletasks()
        _w, _h = gui_init.winfo_width(), gui_init.winfo_height()
        if _w > 1 and _h > 1:
            gui_init.geometry(f"{_w}x{_h + 1}")
            gui_init.after(30, lambda: gui_init.geometry(f"{_w}x{_h}"))
    except Exception:
        pass



def _sailfish_install_theme():
    if not _LB_THEME_ENABLED:
        ct.set_appearance_mode("Dark")
        return
    try:
        ct.set_appearance_mode(_LB_MODE)
        _lb_apply_theme_defaults()
        _lb_install_widget_patches()
    except Exception as _theme_exc:
        print(f"[THEME] Could not apply the new theme ({type(_theme_exc).__name__}: {_theme_exc}); using the classic look.")
        try:
            ct.set_appearance_mode("Dark")
        except Exception:
            pass


_sailfish_install_theme()


# --- SSH COMMAND EXECUTION (cwd tracked client-side across calls) ---
#
# Earlier this used an interactive PTY shell (invoke_shell) with echo/sentinel
# parsing to fake statefulness. That kept breaking on real hosts — slow MOTD/
# update-motd.d banners, timing-dependent echo stripping, shell-detection races —
# producing garbage like literal "'$?'" or command lines echoed back with nothing
# executed. Meanwhile the plain "Connect" button's initial command, which uses
# paramiko's exec_command() (non-interactive, one-shot, no PTY), has worked
# perfectly and cleanly every single time on the same host. So this now uses that
# exact same reliable mechanism for every command, and fakes "persistent shell"
# behavior by tracking the working directory ourselves and re-`cd`-ing into it
# before each command. Trade-off: things a real interactive shell would remember
# beyond cwd (exported env vars, an activated venv, etc.) do NOT carry between
# commands here — each command is its own fresh exec. If you need a stateful
# multi-step sequence, chain it with && / ; in one call to this box instead of
# spreading it across multiple "Remote Command" clicks.
_SSH_ANSI = re.compile(r'\x1b(?:[@-Z\\-_]|\[[0-9;?]*[@-~]|\][^\x07]*\x07)')
_ssh_shell_lock = threading.Lock()
_ssh_cwd = {"path": None}   # None = whatever directory the SSH login drops you into


def _shell_run(command, stream_cb=None):
    """Run one command over a fresh SSH exec channel.
    Returns (stdout_text, stderr_text, exit_code).
    When stream_cb is provided, stdout is streamed live via the callback AND
    also returned — the caller must decide whether to print it again.
    stderr is ALWAYS returned separately so it is never silently discarded."""
    if ssh_client is None:
        return "", "[ERROR] No active SSH session. Connect first.\n", "N/A"
    with _ssh_shell_lock:
        cwd_marker = "__SAILFISH_CWD__"
        cwd = _ssh_cwd["path"]
        cd_prefix = f"cd {shlex.quote(cwd)} 2>/dev/null; " if cwd else ""
        full_cmd = (
            f"{cd_prefix}{command}; __sailfish_rc=$?; "
            f"printf '\\n{cwd_marker}%s{cwd_marker}\\n' \"$(pwd 2>/dev/null)\"; "
            f"exit $__sailfish_rc"
        )
        try:
            stdin, stdout, stderr = ssh_client.exec_command(full_cmd, get_pty=False, timeout=30)
        except Exception as exc:
            return "", f"[ERROR] exec_command failed: {exc}\n", "error"

        channel = stdout.channel
        channel.settimeout(0.2)
        buf = ""
        flushed_upto = 0

        def _flush_live():
            nonlocal flushed_upto
            if stream_cb is None:
                return
            clean_so_far = _SSH_ANSI.sub("", buf).replace("\r\n", "\n").replace("\r", "\n")
            visible = clean_so_far.split(cwd_marker, 1)[0]
            nl = visible.rfind("\n")
            if nl == -1 or nl + 1 <= flushed_upto:
                return
            new_text = visible[flushed_upto:nl + 1]
            flushed_upto = nl + 1
            if new_text:
                stream_cb(new_text)

        deadline = time.time() + 60
        while time.time() < deadline:
            done_and_drained = channel.exit_status_ready() and not channel.recv_ready()
            if done_and_drained:
                break
            try:
                if channel.recv_ready():
                    chunk = channel.recv(4096).decode("utf-8", errors="replace")
                    if chunk:
                        buf += chunk
                        _flush_live()
                else:
                    time.sleep(0.05)
            except socket.timeout:
                continue
            except Exception:
                break

        try:
            exit_code = channel.recv_exit_status()
        except Exception:
            exit_code = "?"
        try:
            err_data = stderr.read().decode("utf-8", errors="replace").rstrip("\n")
        except Exception:
            err_data = ""

        clean = _SSH_ANSI.sub("", buf).replace("\r\n", "\n").replace("\r", "\n")
        if cwd_marker in clean:
            visible_part, _, marker_tail = clean.partition(cwd_marker)
            new_cwd = marker_tail.split(cwd_marker, 1)[0].strip()
            if new_cwd:
                _ssh_cwd["path"] = new_cwd
        else:
            visible_part = clean

        stdout_text = visible_part.rstrip("\n")
        return stdout_text, err_data, exit_code



def _ssh_connect_failure_hint(exc, host=None, port=None):
    """Return a useful SSH hint using the actual configured target, never a stale example IP."""
    try:
        detail = str(exc or "").strip()
        name = type(exc).__name__
        lower = detail.lower()

        if not host:
            target_match = re.search(r"\[target=([^:\s]+):(\d+)\]", detail)
            if target_match:
                host = target_match.group(1)
                port = port or target_match.group(2)

        host = str(host or "<configured-host>")
        port = str(port or "22")

        if name == "NoValidConnectionsError" or "unable to connect to port" in lower:
            return (
                f"[HINT] SSH could not connect to {host}:{port}. "
                f"Verify that sshd is running on {host}, port {port} is listening, "
                "and the address is reachable from this SAILFISH machine. "
                f"For Docker/container testing, verify that this exact container IP is current. "
                f"Quick check: nc -vz {host} {port}  (or: ssh -vv <user>@{host} -p {port}).\n"
            )
        if "authentication" in lower or name in {"AuthenticationException", "BadAuthenticationType"}:
            return (
                f"[HINT] SSH reached {host}:{port}, but authentication failed. "
                "Check the username, password/private key, and remote SSH authentication settings.\n"
            )
        if name == "BadHostKeyException":
            return (
                f"[HINT] SSH reached {host}:{port}, but the host key could not be verified. "
                "Check the remote host identity and SSH known-host configuration.\n"
            )
        if "timed out" in lower or name == "TimeoutError":
            return (
                f"[HINT] SSH connection to {host}:{port} timed out. "
                "Check routing, firewall rules, and whether sshd is actually listening.\n"
            )
        return (
            f"[HINT] SSH target: {host}:{port}. "
            "Check the host/IP, port, username, credentials/key, routing, and remote sshd service.\n"
        )
    except Exception:
        return "[HINT] Check the configured SSH host/IP, port, credentials, routing, and remote sshd service.\n"


_network_spinner_after_id = None
_network_spinner_generation = 0
_network_mapping_active = False


def _network_status(value, color="#3498db"):
    try:
        gui_init.after(0, lambda: net_status_label.configure(text=value, text_color=color))
    except Exception:
        pass


def _network_spinner(active=True, tick=0, generation=None):
    """Own a single scheduled animation; it cannot survive a completed scan."""
    global _network_spinner_after_id, _network_mapping_active
    if not active:
        _network_mapping_active=False
        if _network_spinner_after_id is not None:
            try: gui_init.after_cancel(_network_spinner_after_id)
            except Exception: pass
            _network_spinner_after_id=None
        _network_status("● READY","#3498db")
        return
    if generation is not None and generation != _network_spinner_generation:
        return
    _network_mapping_active=True
    frames=["◐","◓","◑","◒"]
    _network_status(f"{frames[tick%len(frames)]} MAPPING...","#e67e22")
    try:
        _network_spinner_after_id=gui_init.after(350,lambda:_network_spinner(True,tick+1,generation or _network_spinner_generation))
    except Exception:
        _network_spinner_after_id=None



# --- NETWORK MAPPER: PROTOCOL CONSOLE ---------------------------------------
# Lets the operator pick an open port a scan found, type credentials once, and
# get a small live terminal — instead of switching to a separate ssh/ftp/nc
# session. SSH uses a real interactive shell (Paramiko). FTP logs in and lists
# the directory, then forwards typed commands. HTTP/HTTPS fetches pages and
# treats typed text as the path to request. Everything else (Telnet, SMTP,
# POP3, IMAP, Redis, or anything unrecognised) is a raw TCP terminal: typed
# lines go out, whatever the service sends back is shown — exactly what nc
# would do, so there is still a sane fallback for "all service protocols".
# This never attempts logins on its own: it only sends what the operator
# typed or the credentials the operator entered for THIS session.
_net_services = []          # [{"host","port","proto","service"}, ...] from the last scan
_net_connecting = False
_net_session = {"active": False, "kind": None, "host": None, "port": None,
                "client": None, "shell": None, "ftp": None, "sock": None,
                "stop": None, "scheme": None, "auth": None}

_NET_PORT_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 465: "smtps", 587: "smtp", 993: "imaps", 995: "pop3s",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis", 8080: "http",
    8443: "https", 8000: "http", 8888: "http",
}
# Protocols the Protocol Console speaks natively vs. falls back to a raw terminal for.
_NET_LINE_PROTOCOLS = {"telnet", "smtp", "smtps", "pop3", "pop3s", "imap", "imaps"}


def _net_service_label(svc):
    name = svc.get("service") or _NET_PORT_HINTS.get(svc["port"], "")
    tag = f" ({name})" if name else ""
    return f"{svc['host']}:{svc['port']}{tag} [{svc['proto']}]"


def _net_category(port, service_name=""):
    hint = (service_name or "").lower()
    for key in ("ssh", "ftp", "https", "http"):
        if key in hint:
            return key
    if hint in _NET_LINE_PROTOCOLS:
        return "line"
    port_hint = _NET_PORT_HINTS.get(port, "")
    if port_hint in ("ssh", "ftp", "http", "https"):
        return port_hint
    if port_hint in _NET_LINE_PROTOCOLS:
        return "line"
    return "raw"


def _net_set_services(svcs):
    """Called on the UI thread right after a scan finishes."""
    global _net_services
    _net_services = svcs
    try:
        if svcs:
            labels = [_net_service_label(s) for s in svcs]
            net_connect_menu.configure(values=labels, state="normal")
            net_connect_menu.set(labels[0])
            net_connect_status.configure(text=f"{len(svcs)} open TCP service(s) found — pick one, add credentials if needed, and press Connect.")
        else:
            net_connect_menu.configure(values=["No open TCP services found"], state="disabled")
            net_connect_menu.set("No open TCP services found")
            net_connect_status.configure(text="Run a scan with service ports to populate this list.")
    except Exception:
        pass


def _net_probe(host, port, timeout=4.0):
    """Plain TCP connect + (for known protocols) read whatever greeting the
    service offers on its own. Used as a quick reachability fallback."""
    hint = _NET_PORT_HINTS.get(port, "")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if hint == "https":
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with ctx.wrap_socket(sock, server_hostname=host) as tls:
                        tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                        banner = tls.recv(300).decode(errors="replace").splitlines()[0:1]
                except Exception as tls_exc:
                    return True, f"TCP connect OK, but TLS handshake failed: {type(tls_exc).__name__}: {tls_exc}"
            elif hint == "http" or port in (8080, 8000, 8888):
                sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                banner = sock.recv(300).decode(errors="replace").splitlines()[0:1]
            elif hint in ("ssh", "ftp", "smtp", "smtps", "pop3", "pop3s", "imap", "imaps", "telnet"):
                try:
                    raw = sock.recv(300)
                    banner = raw.decode(errors="replace").splitlines()[0:1]
                except socket.timeout:
                    banner = ["(connected — server did not send a greeting before the timeout)"]
            else:
                try:
                    sock.settimeout(1.5)
                    raw = sock.recv(200)
                    banner = raw.decode(errors="replace").splitlines()[0:1] if raw else []
                except socket.timeout:
                    banner = []
            text = (banner[0].strip() if banner else "")
            return True, (text if text else "Connected (no banner offered).")
    except (socket.timeout, TimeoutError):
        return False, "Timed out — port is likely filtered or the host is unreachable."
    except ConnectionRefusedError:
        return False, "Connection refused — nothing is listening on that port."
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _net_console_write(text):
    try:
        with _lb_unlocked(net_console_box):
            net_console_box.insert("end", text)
            _trim_console(net_console_box)
            net_console_box.see("end")
    except Exception:
        pass


def _net_console_reset(placeholder):
    try:
        net_console_box.configure(state="normal")
        net_console_box.delete("1.0", "end")
        net_console_box.insert("1.0", placeholder)
        net_console_box.see("end")
    except Exception:
        pass


def _net_set_live_state(active, label="Connect"):
    try:
        net_console_entry.configure(state=("normal" if active else "disabled"))
        net_console_send_button.configure(state=("normal" if active else "disabled"))
        net_disconnect_button.configure(state=("normal" if active else "disabled"))
        net_connect_button.configure(text=label, state="normal")
    except Exception:
        pass


def _net_ssh_reader(stop_event):
    shell = _net_session.get("shell")
    while not stop_event.is_set():
        try:
            if shell is None:
                break
            if shell.recv_ready():
                data = shell.recv(8192)
                if not data:
                    break
                _schedule_ui(lambda d=data: _net_console_write(d.decode("utf-8", errors="replace")))
            elif shell.closed or shell.exit_status_ready():
                break
            else:
                time.sleep(0.05)
        except Exception:
            break
    _schedule_ui(lambda: (_net_console_write("\n[SESSION] SSH shell closed.\n"), _net_set_live_state(False)))


def _net_raw_reader(sock, stop_event):
    sock.settimeout(0.3)
    while not stop_event.is_set():
        try:
            data = sock.recv(4096)
            if not data:
                _schedule_ui(lambda: (_net_console_write("\n[SESSION] Connection closed by the remote host.\n"), _net_set_live_state(False)))
                return
            _schedule_ui(lambda d=data: _net_console_write(d.decode("utf-8", errors="replace")))
        except socket.timeout:
            continue
        except OSError:
            if not stop_event.is_set():
                _schedule_ui(lambda: (_net_console_write("\n[SESSION] Connection ended.\n"), _net_set_live_state(False)))
            return


def net_connect_login():
    """CONNECT button: open a real, credentialed session to the selected service."""
    global _net_connecting
    if _net_connecting or _net_session["active"]:
        return
    if not _net_services:
        net_connect_status.configure(text="Run a scan first — nothing to connect to yet.")
        return
    try:
        label = net_connect_menu.get()
        svc = next(s for s in _net_services if _net_service_label(s) == label)
    except StopIteration:
        return
    user = net_connect_user_entry.get().strip()
    password = net_connect_pass_entry.get()
    category = _net_category(svc["port"], svc.get("service", ""))
    _net_connecting = True
    net_connect_button.configure(text="Connecting…", state="disabled")
    net_connect_status.configure(text=f"Connecting to {svc['host']}:{svc['port']} …")
    _net_console_reset(f"Connecting to {svc['host']}:{svc['port']} ({category})…\n")

    def finish_ok(kind, banner):
        global _net_connecting
        _net_connecting = False
        _net_session["active"] = True
        _net_session["kind"] = kind
        _net_session["host"] = svc["host"]
        _net_session["port"] = svc["port"]
        net_connect_status.configure(text=f"[CONNECTED] {svc['host']}:{svc['port']} ({kind})", text_color="#0f7a4f")
        _net_console_write(banner)
        _net_set_live_state(True, "Connected")
        net_textbox.insert("end", f"\n[CONSOLE] Connected to {svc['host']}:{svc['port']} ({kind}).\n")
        net_textbox.see("end")

    def finish_fail(detail):
        global _net_connecting
        _net_connecting = False
        net_connect_status.configure(text=f"[FAILED] {svc['host']}:{svc['port']} — {detail}", text_color="#c62828")
        _net_console_write(f"[FAILED] {detail}\n")
        _net_set_live_state(False, "Connect")

    def worker():
        host, port = svc["host"], svc["port"]
        try:
            if category == "ssh":
                if not PARAMIKO_AVAILABLE:
                    _schedule_ui(lambda: finish_fail("'paramiko' is required for SSH. Run: pip install paramiko")); return
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(host, port=port, username=user or None, password=password or None, timeout=8)
                shell = client.invoke_shell(term="xterm-256color", width=120, height=38)
                shell.settimeout(0.25)
                stop = threading.Event()
                _net_session.update(client=client, shell=shell, stop=stop)
                threading.Thread(target=_net_ssh_reader, args=(stop,), name="SAILFISH-NetSSHReader", daemon=True).start()
                _schedule_ui(lambda: finish_ok("ssh", f"[SUCCESS] Authenticated as '{user or '(default)'}'. Type commands below.\n"))
            elif category == "ftp":
                import ftplib
                ftp = ftplib.FTP()
                ftp.connect(host, port, timeout=8)
                welcome = ftp.getwelcome() or ""
                ftp.login(user or "anonymous", password or "anonymous@sailfish.local")
                listing = []
                try:
                    ftp.retrlines("LIST", listing.append)
                except Exception as list_exc:
                    listing = [f"(could not list directory: {list_exc})"]
                _net_session.update(ftp=ftp)
                body = f"[WELCOME] {welcome}\n[LOGIN OK] as '{user or 'anonymous'}'\n[DIR] {ftp.pwd()}\n" + "\n".join(listing) + "\n"
                _schedule_ui(lambda: finish_ok("ftp", body))
            elif category in ("http", "https"):
                scheme = "https" if category == "https" else "http"
                auth = (user, password) if (user or password) else None
                _net_session.update(scheme=scheme, auth=auth)
                body = _net_http_fetch(host, port, scheme, "/", auth)
                # Web services are the one category where "connect" means something
                # different to a human than to a socket: the useful result is seeing
                # the actual page, not a raw HTTP response dumped in a log. Open it for
                # real in the default browser alongside the existing in-app fetch (kept,
                # since the fetch result is still useful on headless/remote setups where
                # no browser is available). SSH/FTP/everything else is untouched — a
                # browser tab makes no sense for those.
                default_port = 443 if scheme == "https" else 80
                netloc = host if port == default_port else f"{host}:{port}"
                url = f"{scheme}://{netloc}/"
                try:
                    import webbrowser
                    webbrowser.open(url)
                    body = f"[BROWSER] Opened {url} in your default web browser.\n\n" + body
                except Exception as _wb_exc:
                    body = f"[WARN] Could not open a browser ({type(_wb_exc).__name__}: {_wb_exc}) — showing the fetched page below instead.\n\n" + body
                _schedule_ui(lambda: finish_ok(category, body))
            else:
                sock = socket.create_connection((host, port), timeout=8)
                stop = threading.Event()
                _net_session.update(sock=sock, stop=stop)
                threading.Thread(target=_net_raw_reader, args=(sock, stop), name="SAILFISH-NetRawReader", daemon=True).start()
                note = ""
                if category == "line" and (user or password):
                    hint = _NET_PORT_HINTS.get(port, "")
                    try:
                        if hint in ("pop3", "pop3s") and user:
                            sock.sendall(f"USER {user}\r\n".encode())
                            time.sleep(0.2)
                            if password:
                                sock.sendall(f"PASS {password}\r\n".encode())
                        elif hint in ("smtp", "smtps") and user:
                            note = "[INFO] SMTP AUTH is server-specific — type AUTH LOGIN and follow the prompts.\n"
                        elif hint in ("imap", "imaps") and user:
                            sock.sendall(f"a1 LOGIN {user} {password}\r\n".encode())
                    except Exception:
                        pass
                banner = ("Connected (raw terminal — type lines and press Enter, " +
                          "just like netcat; nothing is sent automatically).\n" + note)
                _schedule_ui(lambda b=banner: finish_ok("raw" if category != "line" else "line", b))
        except Exception as exc:
            _schedule_ui(lambda exc=exc: finish_fail(f"{type(exc).__name__}: {exc}"))

    threading.Thread(target=worker, name="SAILFISH-NetConnect", daemon=True).start()


def _net_http_fetch(host, port, scheme, path, auth, method="GET"):
    default_port = 443 if scheme == "https" else 80
    netloc = host if port == default_port else f"{host}:{port}"
    url = f"{scheme}://{netloc}{path if path.startswith('/') else '/' + path}"
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "SAILFISH-ProtocolConsole/1.0"})
    ctx = None
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if auth and (auth[0] or auth[1]):
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            headers = "\n".join(f"{k}: {v}" for k, v in list(resp.headers.items())[:12])
            raw = resp.read(4000)
            try:
                body = raw.decode(resp.headers.get_content_charset() or "utf-8", errors="replace")
            except Exception:
                body = repr(raw[:400])
            return f"[{method} {url}]\n[STATUS] {resp.status} {resp.reason}\n{headers}\n\n{body}\n"
    except urllib.error.HTTPError as exc:
        headers = "\n".join(f"{k}: {v}" for k, v in list(exc.headers.items())[:12]) if exc.headers else ""
        try:
            body = exc.read(2000).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return f"[{method} {url}]\n[STATUS] {exc.code} {exc.reason}\n{headers}\n\n{body}\n"
    except Exception as exc:
        return f"[{method} {url}]\n[ERROR] {type(exc).__name__}: {exc}\n"


def net_console_send(event=None):
    """ENTRY <Return> / SEND button: act on whatever the operator typed, per protocol."""
    line = net_console_entry.get()
    if not _net_session["active"]:
        return
    net_console_entry.delete(0, "end")
    kind = _net_session["kind"]
    _net_console_write(f"\n> {line}\n")

    def worker():
        try:
            if kind == "ssh":
                shell = _net_session.get("shell")
                if shell:
                    shell.send(line + "\n")
            elif kind == "ftp":
                ftp = _net_session.get("ftp")
                if ftp is None:
                    return
                cmd = line.strip()
                low = cmd.lower()
                if low in ("ls", "dir", ""):
                    out = []
                    ftp.retrlines("LIST", out.append)
                    _schedule_ui(lambda o=out: _net_console_write("\n".join(o) + "\n"))
                elif low == "pwd":
                    _schedule_ui(lambda p=ftp.pwd(): _net_console_write(p + "\n"))
                elif low.startswith("cd "):
                    ftp.cwd(cmd[3:].strip())
                    _schedule_ui(lambda p=ftp.pwd(): _net_console_write(f"[OK] now in {p}\n"))
                elif low.startswith("get "):
                    fname = cmd[4:].strip()
                    dest = os.path.join(os.path.expanduser("~"), "Downloads", os.path.basename(fname))
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "wb") as fh:
                        ftp.retrbinary(f"RETR {fname}", fh.write)
                    _schedule_ui(lambda d=dest: _net_console_write(f"[SAVED] {d}\n"))
                else:
                    resp = ftp.sendcmd(cmd)
                    _schedule_ui(lambda r=resp: _net_console_write(r + "\n"))
            elif kind in ("http", "https"):
                path = line.strip() or "/"
                method = "GET"
                if " " in path:
                    maybe_method, rest = path.split(" ", 1)
                    if maybe_method.upper() in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
                        method, path = maybe_method.upper(), rest.strip()
                body = _net_http_fetch(_net_session["host"], _net_session["port"], _net_session["scheme"],
                                       path, _net_session.get("auth"), method)
                _schedule_ui(lambda b=body: _net_console_write(b))
            else:
                sock = _net_session.get("sock")
                if sock:
                    sock.sendall((line + "\r\n").encode())
        except Exception as exc:
            _schedule_ui(lambda exc=exc: _net_console_write(f"[ERROR] {type(exc).__name__}: {exc}\n"))

    threading.Thread(target=worker, name="SAILFISH-NetConsoleSend", daemon=True).start()


def net_disconnect():
    """DISCONNECT button: cleanly close whatever kind of session is open."""
    kind = _net_session.get("kind")
    try:
        if _net_session.get("stop"):
            _net_session["stop"].set()
        if kind == "ssh" and _net_session.get("client"):
            _net_session["client"].close()
        elif kind == "ftp" and _net_session.get("ftp"):
            try:
                _net_session["ftp"].quit()
            except Exception:
                _net_session["ftp"].close()
        elif _net_session.get("sock"):
            _net_session["sock"].close()
    except Exception:
        pass
    _net_session.update(active=False, kind=None, client=None, shell=None, ftp=None, sock=None, stop=None)
    _net_console_write("\n[SESSION] Disconnected.\n")
    _net_set_live_state(False, "Connect")
    net_connect_status.configure(text="Disconnected. Pick a result and press Connect to start a new session.",
                                 text_color="#9aa4ad")








def map_network():
    global _network_spinner_generation, _network_mapping_active
    if _network_mapping_active:
        net_textbox.insert("end","[INFO] A network mapping operation is already running.\n"); return
    target=ip_entry.get().strip().strip('"').strip("'")
    profile=net_scan_profile_menu.get().strip(); discovery=net_discovery_menu.get().strip(); timing=net_timing_menu.get().strip(); ports=net_port_entry.get().strip()
    service_detection=net_service_var.get(); os_detection=net_os_var.get(); scripts=net_script_var.get()
    if not target:
        net_textbox.delete("1.0","end"); net_textbox.insert("end","[ERROR] Target IP, hostname, or CIDR range is required.\n"); return
    if not NMAP_AVAILABLE or not shutil.which("nmap"):
        net_textbox.delete("1.0","end"); net_textbox.insert("end","[ERROR] Nmap is unavailable. Restart SAILFISH after bootstrap installation or use Nmap Tool Check.\n"); return
    profiles={
      "Fast Scan":{"ports":"21-1024","service":False,"os":False,"scripts":False,"trace":False,"timing":"-T4","protocols":"tcp"},
      "Common Services":{"ports":"21,22,23,25,53,80,110,135,139,143,443,445,3389,5900,8080","service":True,"os":False,"scripts":False,"trace":False,"timing":"-T3","protocols":"tcp"},
      "Deep Scan":{"ports":"1-65535","service":True,"os":True,"scripts":True,"timing":"-T3","protocols":"tcp"},
      "All TCP + UDP":{"ports":"1-65535","service":True,"os":False,"scripts":False,"trace":False,"timing":"-T3","protocols":"both"},
      "Comprehensive Network & Services":{"ports":"1-65535","service":True,"os":True,"scripts":True,"timing":"-T3","protocols":"both"},
      "Host Discovery":{"ports":"","service":False,"os":False,"scripts":False,"trace":False,"timing":"-T4","protocols":"tcp"},
      "Custom":{"ports":ports,"service":service_detection,"os":os_detection,"scripts":scripts,"timing":{"T1":"-T1","T2":"-T2","T3":"-T3","T4":"-T4","T5":"-T5"}.get(timing,"-T3"),"protocols":"tcp"},
    }
    selected=profiles.get(profile,profiles["Custom"]); args=[]
    if selected["protocols"]=="both":
        args += ["-sT","-sU"]
        if selected["ports"]: args += ["-p",f"T:{selected['ports']},U:{selected['ports']}"]
    else: args += ["-sT"]
    args += {"Ping + Port Scan":[],"Treat Hosts as Online":["-Pn"],"ARP Discovery (Local Ethernet)":["-PR"],"ICMP Echo Discovery":["-PE"],"TCP SYN Discovery":["-PS80,443"]}.get(discovery,[])
    if profile=="Host Discovery": args.append("-sn")
    elif selected["ports"] and selected["protocols"]!="both": args += ["-p",selected["ports"]]
    if selected["service"]: args += ["-sV","--version-light"]
    if selected["os"]: args += ["-O","--osscan-guess"]
    if selected["scripts"]: args += ["-sC","--reason"]
    args.append(selected["timing"])
    args += ["--max-retries", "1", "--host-timeout", "45s"]
    _network_spinner_generation += 1
    generation=_network_spinner_generation
    def ui_append(value):
        _schedule_ui(lambda value=value:(net_textbox.insert("end",value),net_textbox.see("end")))
    def worker():
        discovered_services=[]
        try:
            scanner=nmap.PortScanner()
            ui_append("=== NETWORK MAPPER ===\n")
            ui_append(f"Target: {target}\nProfile: {profile}\nDiscovery: {discovery}\nPorts: {selected['ports'] or 'host discovery only'}\nProtocol scope: {selected['protocols'].upper()}\nTiming: {selected['timing']}\nNmap arguments: {' '.join(args)}\n\n[RUNNING] Nmap is working...\n")
            # OS detection (-O) and several discovery/scan techniques need raw-socket
            # access — without root, nmap either errors outright or silently degrades
            # (e.g. OS fingerprints come back empty). This was never asking for
            # elevated privileges at all, which is the actual source of the
            # permission errors — not a bug in the password system itself (that part
            # already works and already caches for the rest of the session), just
            # nothing here was calling it. Ask once (reuses the cached answer on every
            # scan after the first) and let nmap run with real privileges when available.
            mode = _sudo_ensure_ready()
            use_sudo = mode in ("nopass", "askpass")
            if mode == "unavailable" and selected["os"]:
                ui_append("[WARN] No administrator privileges available — OS detection will likely return empty/limited results.\n")
            _schedule_ui(lambda g=generation:_network_spinner(True,0,g))
            try:
                scanner.scan(hosts=target,arguments=" ".join(args),sudo=use_sudo)
            finally:
                _schedule_ui(lambda g=generation:_network_spinner(False,generation=g))
            hosts=scanner.all_hosts()
            if not hosts:
                ui_append("[COMPLETE] No responding/identified hosts returned.\n"); return
            ui_append(f"[COMPLETE] Nmap identified {len(hosts)} host(s).\n\n")
            chunks=[]
            for host in hosts:
                entry=scanner[host]
                chunks.append("="*76+"\n"+f"HOST: {host}\n"+f"HOSTNAME: {entry.hostname() or 'No hostname'}\n"+f"STATE: {entry.state()}\n")
                addresses=entry.get("addresses",{}) or {}; vendor=entry.get("vendor",{}) or {}
                if addresses: chunks.append("ADDRESSES: "+", ".join(f"{k}={v}" for k,v in addresses.items())+"\n")
                if vendor: chunks.append("VENDOR: "+", ".join(f"{k}={v}" for k,v in vendor.items())+"\n")
                for os_match in (entry.get("osmatch",[]) or [])[:5]: chunks.append(f"OS: {os_match.get('name','Unknown')} (accuracy {os_match.get('accuracy','N/A')}%)\n")
                for proto in entry.all_protocols():
                    chunks.append(f"\n{proto.upper()} PORTS\n")
                    for port in sorted(entry[proto].keys()):
                        pdata=entry[proto][port]; fields=[f"state={pdata.get('state','unknown')}"]
                        for key in ("name","product","version","extrainfo"):
                            value=pdata.get(key,"")
                            if value: fields.append(f"{key}={value}")
                        chunks.append(f"  {port:<6} "+" | ".join(fields)+"\n")
                        if pdata.get("state")=="open" and proto=="tcp":
                            discovered_services.append({"host":host,"port":int(port),"proto":proto,
                                                        "service":pdata.get("name","") or ""})
            ui_append("".join(chunks)+"\n[SUCCESS] Network mapping completed.\n")
            _schedule_ui(lambda svcs=discovered_services: _net_set_services(svcs))
        except Exception as exc:
            _schedule_ui(lambda:net_textbox.delete("1.0","end"))
            ui_append("=== NETWORK MAPPER ERROR ===\n"+f"[ERROR] {type(exc).__name__}: {exc}\n")
            _network_status("● SCAN ERROR","#e74c3c")
        finally:
            _schedule_ui(lambda g=generation:_network_spinner(False,generation=g))
    threading.Thread(target=worker,name="SAILFISH-NetworkMapper",daemon=True).start()


def stop_network_mapping():
    global _network_spinner_generation
    _network_spinner_generation += 1
    _network_spinner(False)
    _network_status("● STOP REQUESTED","#f39c12")
    _schedule_ui(lambda:net_textbox.insert("end","[INFO] Mapping UI stopped. The underlying python-nmap call cannot be forcibly interrupted by python-nmap itself; it will cleanly release state when Nmap returns.\n"))


def _simple_ansible_inventory_parse(path):
    """Fallback parser for common INI inventories."""
    groups = {"all": []}
    hostvars = {}
    current = "all"
    group_children = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                current = line[1:-1].strip()
                if current.endswith(":children"):
                    group_children.setdefault(current[:-9], [])
                elif current.endswith(":vars"):
                    pass
                else:
                    groups.setdefault(current, [])
                continue
            if current.endswith(":children"):
                group_children[current[:-9]].append(line.split()[0])
                continue
            if current.endswith(":vars"):
                continue
            parts = line.split()
            if not parts:
                continue
            host = parts[0]
            groups.setdefault(current, [])
            if host not in groups[current]:
                groups[current].append(host)
            if host not in groups["all"]:
                groups["all"].append(host)
            hostvars.setdefault(host, {})
            for token in parts[1:]:
                if "=" in token:
                    key, value = token.split("=", 1)
                    hostvars[host][key] = value

    def expand(group, seen=None):
        seen = set(seen or ())
        if group in seen:
            return []
        seen.add(group)
        result = list(groups.get(group, []))
        for child in group_children.get(group, []):
            for host in expand(child, seen):
                if host not in result:
                    result.append(host)
        return result

    return {g: expand(g) for g in groups}, hostvars


def _parse_ansible_inventory(inventory):
    """Return normalized groups and hostvars using ansible-inventory, with an INI fallback."""
    ansible_inventory = shutil.which("ansible-inventory")
    if ansible_inventory:
        r = subprocess.run(
            [ansible_inventory, "-i", inventory, "--list"],
            capture_output=True,
            text=True,
            timeout=60,
            env=_ansible_env(),
        )
        if r.returncode == 0:
            try:
                data = json.loads(r.stdout)
                hostvars = data.get("_meta", {}).get("hostvars", {}) or {}
                raw_groups = {}
                for group, details in data.items():
                    if group.startswith("_"):
                        continue
                    details = details or {}
                    raw_groups[group] = {
                        "hosts": list(details.get("hosts", []) or []),
                        "children": list(details.get("children", []) or []),
                    }

                def expand(group, seen=None):
                    seen = set(seen or ())
                    if group in seen:
                        return []
                    seen.add(group)
                    result = list(raw_groups.get(group, {}).get("hosts", []))
                    for child in raw_groups.get(group, {}).get("children", []):
                        for host in expand(child, seen):
                            if host not in result:
                                result.append(host)
                    return result

                return {group: expand(group) for group in raw_groups}, hostvars
            except json.JSONDecodeError:
                pass

    return _simple_ansible_inventory_parse(inventory)


def _resolve_ansible_targets(inventory, selector):
    groups, hostvars = _parse_ansible_inventory(inventory)
    all_hosts = []
    for hosts in groups.values():
        for host in hosts:
            if host not in all_hosts:
                all_hosts.append(host)

    selectors = [s.strip() for s in re.split(r"[,;]", selector) if s.strip()]
    if not selectors:
        raise RuntimeError("Enter an Ansible host or group to map.")

    resolved = []
    unknown = []
    for item in selectors:
        if item in groups:
            candidates = groups[item]
        elif item in all_hosts:
            candidates = [item]
        else:
            candidates = [
                host for host in all_hosts
                if str((hostvars.get(host, {}) or {}).get("ansible_host", host)) == item
            ]

        if not candidates:
            unknown.append(item)
            continue

        for host in candidates:
            if any(x["inventory_host"] == host for x in resolved):
                continue
            hv = hostvars.get(host, {}) or {}
            resolved.append({
                "inventory_host": host,
                "address": str(hv.get("ansible_host") or host),
                "port": str(hv.get("ansible_port") or "22"),
                "user": str(hv.get("ansible_user") or ""),
            })

    if unknown:
        raise RuntimeError(
            "Inventory selector(s) not found: " + ", ".join(unknown) +
            ". Press Parse / Map to see the available groups and hosts."
        )
    if not resolved:
        raise RuntimeError("The selector resolved to no inventory hosts.")
    return resolved



# --- SHARED TERMINAL BACKEND ---
sailfish_terminal_cwd = os.path.abspath(os.getcwd())
sailfish_terminal_jobs = {}

def _terminal_prompt_text():
    return f"{sailfish_terminal_cwd}> "

def _terminal_output(widget, value):
    gui_init.after(
        0,
        lambda: (
            widget.insert("end", value),
            widget.see("end")
        )
    )

def _terminal_run_command(command, widget, prompt_entry):
    global sailfish_terminal_cwd

    command = command.strip()
    if not command:
        return

    if command.lower() in {"cls", "clear"}:
        gui_init.after(
            0,
            lambda: (
                widget.delete("1.0", "end"),
                widget.insert("end", "Terminal\n\n"),
                prompt_entry.delete(0, "end"),
                prompt_entry.insert(0, _terminal_prompt_text())
            )
        )
        return

    if command.lower() == "pwd":
        _terminal_output(
            widget,
            f"{sailfish_terminal_cwd}\n"
        )
        gui_init.after(
            0,
            lambda: (
                prompt_entry.delete(0, "end"),
                prompt_entry.insert(0, _terminal_prompt_text())
            )
        )
        return

    if command.lower() == "cd" or command.lower().startswith("cd "):
        parts = command.split(maxsplit=1)
        target = os.path.expanduser("~")
        if len(parts) == 2:
            target = parts[1].strip().strip('"')

        if not os.path.isabs(target):
            target = os.path.abspath(
                os.path.join(sailfish_terminal_cwd, target)
            )

        if os.path.isdir(target):
            sailfish_terminal_cwd = target
            _terminal_output(widget, f"{sailfish_terminal_cwd}\n")
        else:
            _terminal_output(
                widget,
                f"The system cannot find the path specified: {target}\n"
            )

        gui_init.after(
            0,
            lambda: (
                prompt_entry.delete(0, "end"),
                prompt_entry.insert(0, _terminal_prompt_text())
            )
        )
        return

    _terminal_output(
        widget,
        f"{sailfish_terminal_cwd}> {command}\n"
    )

    def worker():
        shell_command = (
            ["cmd.exe", "/d", "/s", "/c", command]
            if os.name == "nt"
            else ["/bin/bash", "-lc", command]
        )

        try:
            process = subprocess.Popen(
                shell_command,
                cwd=sailfish_terminal_cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )

            if process.stdout:
                for line in process.stdout:
                    _terminal_output(widget, line)

            code = process.wait()
            _terminal_output(
                widget,
                f"\n[EXIT CODE: {code}]\n"
            )

        except Exception as e:
            _terminal_output(
                widget,
                f"[ERROR] {type(e).__name__}: {e}\n"
            )

        finally:
            gui_init.after(
                0,
                lambda: (
                    prompt_entry.delete(0, "end"),
                    prompt_entry.insert(0, _terminal_prompt_text()),
                    prompt_entry.focus_set()
                )
            )

    threading.Thread(
        target=worker,
        name="TerminalCommand",
        daemon=True
    ).start()

def configure_terminal_output(output_widget, banner="Terminal\n"):
    """Convert an existing output textbox into the shared terminal console."""
    try:
        output_widget.configure(
            fg_color="#1f242d",
            text_color="#dcdde1",
            border_width=1,
            border_color="#3a4652"
        )
    except Exception:
        pass
    try:
        output_widget.delete("1.0", "end")
        output_widget.insert("1.0", banner)
        output_widget.see("end")
    except Exception:
        pass


def attach_terminal_controls(parent, output_widget, row=None):
    """Attach a command prompt to an existing terminal output console."""
    configure_terminal_output(output_widget, "Terminal\n")
    terminal_prompt = ct.CTkEntry(
        parent,
        height=34,
        font=("Consolas", 11),
        fg_color="#1f242d",
        border_width=1,
        border_color="#3a4652",
        text_color="#ffffff"
    )
    terminal_prompt.insert(0, _terminal_prompt_text())

    def run_from_prompt(event=None):
        command = terminal_prompt.get().strip()
        if command:
            _terminal_run_command(command, output_widget, terminal_prompt)
    terminal_prompt.bind("<Return>", run_from_prompt)

    if row is None:
        terminal_prompt.pack(fill="x", padx=5, pady=(2, 5))
    else:
        terminal_prompt.grid(row=row, column=0, columnspan=99,
                             padx=5, pady=(2, 8), sticky="ew")

    return terminal_prompt


# --- SOCKET COMM GLOBALS & LOGIC ---
server_socket = None
active_client_conn = None
last_udp_addr = None
ssh_client = None
ssh_shell = None

def _comm_log(message):
    _schedule_ui(lambda: (comm_textbox.insert("end", message), comm_textbox.see("end")))


def close_socket():
    global server_socket, active_client_conn, last_udp_addr
    closed_any = False
    if active_client_conn is not None:
        try:
            active_client_conn.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            active_client_conn.close()
        except Exception:
            pass
        active_client_conn = None
        closed_any = True
    if server_socket is not None:
        try:
            server_socket.close()
        except Exception:
            pass
        server_socket = None
        closed_any = True
    last_udp_addr = None
    _comm_log("[INFO] Local socket session closed.\n" if closed_any else "[INFO] No local socket session is active.\n")


def _tcp_client_connect(host, port, payload, timeout):
    global active_client_conn, server_socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((host, port))
    active_client_conn = sock
    _comm_log(f"[CONNECTED] TCP -> {host}:{port}\n")
    if payload:
        sock.sendall(payload.encode("utf-8"))
        _comm_log(f"[SENT] {len(payload.encode('utf-8'))} bytes\n")
    try:
        data = sock.recv(4096)
        if data:
            _comm_log("[RECV] " + data.decode("utf-8", errors="replace") + "\n")
        else:
            _comm_log("[INFO] Remote TCP peer closed the receive side.\n")
    except socket.timeout:
        _comm_log("[INFO] TCP connection established; no response before timeout.\n")


def _udp_client_connect(host, port, payload, timeout):
    global active_client_conn, last_udp_addr
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    sock.connect((host, port))
    active_client_conn = sock
    last_udp_addr = (host, port)
    _comm_log(f"[CONNECTED] UDP endpoint -> {host}:{port}\n")
    if payload:
        sock.send(payload.encode("utf-8"))
        _comm_log(f"[SENT] {len(payload.encode('utf-8'))} bytes\n")
    try:
        data = sock.recv(4096)
        if data:
            _comm_log("[RECV] " + data.decode("utf-8", errors="replace") + "\n")
    except socket.timeout:
        _comm_log("[INFO] UDP datagram sent; no response before timeout.\n")


def _http_request(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": "SAILFISH/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        body = response.read(2048)
        _comm_log(
            f"[HTTP] {response.status} {response.reason}\n"
            f"[HTTP] Content-Type: {response.headers.get('Content-Type', 'unknown')}\n"
            f"[HTTP] Preview:\n{body.decode('utf-8', errors='replace')}\n"
        )


def _tls_probe(host, port, timeout=8):
    context = __import__('ssl').create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert()
            _comm_log(
                f"[TLS] Connected to {host}:{port}\n"
                f"[TLS] Version: {tls_sock.version()}\n"
                f"[TLS] Cipher: {tls_sock.cipher()[0] if tls_sock.cipher() else 'unknown'}\n"
                f"[TLS] Certificate subject: {cert.get('subject', 'unavailable')}\n"
            )


def start_listener():
    global server_socket, active_client_conn, last_udp_addr
    role = comm_role_menu.get().strip()
    proto = proto_menu.get().strip()
    host = comm_host_entry.get().strip() or "127.0.0.1"
    port_str = comm_port_entry.get().strip()
    payload = msg_entry.get().strip()
    timeout_str = comm_timeout_entry.get().strip()
    try:
        port = int(port_str)
        timeout = max(1.0, float(timeout_str or "5"))
    except ValueError:
        _comm_log("[ERROR] Port or timeout is invalid.\n")
        return
    if not (1 <= port <= 65535):
        _comm_log("[ERROR] Port must be between 1 and 65535.\n")
        return

    def worker():
        global server_socket, active_client_conn, last_udp_addr
        try:
            _comm_log(f"[START] Role={role} Protocol={proto} Endpoint={host}:{port}\n")
            if role == "Listener" and proto in {"TCP", "UDP"}:
                if proto == "TCP":
                    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    server_socket.settimeout(timeout)
                    bind_host = host if host not in {"localhost", "127.0.0.1"} else "0.0.0.0"
                    server_socket.bind((bind_host, port))
                    server_socket.listen(1)
                    _comm_log(f"[LISTENING] TCP on {bind_host}:{port}\n")
                    active_client_conn, addr = server_socket.accept()
                    active_client_conn.settimeout(timeout)
                    _comm_log(f"[CONNECTED] TCP peer {addr}\n")
                    while server_socket is not None and active_client_conn is not None:
                        try:
                            data = active_client_conn.recv(4096)
                        except socket.timeout:
                            _comm_log("[INFO] TCP receive timeout.\n")
                            break
                        if not data:
                            break
                        _comm_log(f"[RECV TCP] {data.decode('utf-8', errors='replace')}\n")
                else:
                    server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    server_socket.settimeout(timeout)
                    bind_host = host if host not in {"localhost", "127.0.0.1"} else "0.0.0.0"
                    server_socket.bind((bind_host, port))
                    _comm_log(f"[LISTENING] UDP on {bind_host}:{port}\n")
                    while server_socket is not None:
                        try:
                            data, last_udp_addr = server_socket.recvfrom(4096)
                        except socket.timeout:
                            _comm_log("[INFO] UDP receive timeout.\n")
                            break
                        _comm_log(f"[RECV UDP {last_udp_addr}] {data.decode('utf-8', errors='replace')}\n")
            elif role == "Client" and proto == "TCP":
                _tcp_client_connect(host, port, payload, timeout)
            elif role == "Client" and proto == "UDP":
                _udp_client_connect(host, port, payload, timeout)
            elif role == "Client" and proto == "HTTP":
                _http_request(host if host.startswith(('http://', 'https://')) else f"http://{host}:{port}", timeout)
            elif role == "Client" and proto == "HTTPS":
                url = host if host.startswith(('http://', 'https://')) else f"https://{host}:{port}"
                _http_request(url, timeout)
            elif role == "Client" and proto == "TLS":
                _tls_probe(host.replace('https://', '').replace('http://', '').split('/')[0], port, timeout)
        except Exception as exc:
            _comm_log(f"[ERROR] {proto} operation failed: {type(exc).__name__}: {exc}\n")
        finally:
            if role == "Listener":
                if active_client_conn is not None:
                    try: active_client_conn.close()
                    except Exception: pass
                    active_client_conn = None
                if server_socket is not None:
                    try: server_socket.close()
                    except Exception: pass
                    server_socket = None

    threading.Thread(target=worker, name="PortComm", daemon=True).start()


def send_message():
    global active_client_conn, last_udp_addr
    msg = msg_entry.get()
    if not msg:
        _comm_log("[ERROR] Payload cannot be empty.\n")
        return
    try:
        data = msg.encode("utf-8")
        if active_client_conn is None:
            _comm_log("[ERROR] No active TCP/UDP connection. Start a Client connection first.\n")
            return
        active_client_conn.send(data) if proto_menu.get().strip() == "UDP" else active_client_conn.sendall(data)
        _comm_log(f"[SENT] {len(data)} bytes\n")
    except Exception as exc:
        _comm_log(f"[ERROR] Transmission failed: {type(exc).__name__}: {exc}\n")

def browse_output_folder():
    folder_selected = filedialog.askdirectory()
    if folder_selected:
        ml_out_entry.delete(0, "end")
        ml_out_entry.insert(0, folder_selected)

def browse_packet_output_folder():
    folder_selected = filedialog.askdirectory()
    if folder_selected:
        pkt_out_entry.delete(0, "end")
        pkt_out_entry.insert(0, folder_selected)

def browse_sniffer_output_folder():
    folder_selected = filedialog.askdirectory()
    if folder_selected:
        sniff_out_entry.delete(0, "end")
        sniff_out_entry.insert(0, folder_selected)

def parse_and_map_ansible_inventory_general():
    inventory = ansible_inventory_entry.get().strip().strip('"').strip("'")
    selector = ansible_limit_entry.get().strip()
    if not inventory or not os.path.isfile(inventory):
        _ansible_ui_append("[ERROR] Choose a valid Ansible inventory file first.\n", clear=True)
        return
    try:
        groups, hostvars = _parse_ansible_inventory(inventory)
        _ansible_ui_append("=== ANSIBLE INVENTORY PARSER / ADDRESS MAP ===\n", clear=True)
        _ansible_ui_append(f"Inventory: {inventory}\n")
        _ansible_ui_append("\nGROUPS:\n" + "\n".join(f"  [{g}] -> {len(v)} host(s)" for g,v in sorted(groups.items())) + "\n")
        if selector:
            mapped = _resolve_ansible_targets(inventory, selector)
            _ansible_ui_append("\nFILTERED ADDRESS MAP:\n" + "\n".join(
                f"  {x['inventory_host']} -> {x['address']}:{x['port']}" + (f" user={x['user']}" if x['user'] else "")
                for x in mapped
            ) + "\n")
        else:
            _ansible_ui_append("\n[INFO] Enter a host/group in Limit Host / Group to filter the mapped addresses.\n")
    except Exception as exc:
        _ansible_ui_append(f"[ERROR] Inventory parse/map failed: {type(exc).__name__}: {exc}\n")


# --- ANSIBLE AUTOMATION WORKSPACE ---
def check_ansible_installation():
    ansible_output_box.delete("1.0", "end")
    executable = shutil.which("ansible-playbook")
    if executable:
        try:
            result = subprocess.run(
                [executable, "--version"],
                capture_output=True, text=True, timeout=10
            )
            ansible_output_box.insert(
                "end",
                "[SUCCESS] ansible-playbook found.\n"
                f"Executable: {executable}\n\n"
                f"{result.stdout}"
            )
        except Exception as e:
            ansible_output_box.insert(
                "end", f"[ERROR] Could not query Ansible: {str(e)}\n"
            )
    else:
        ansible_output_box.insert(
            "end",
            "[ERROR] ansible-playbook was not found on PATH.\n"
            "[INFO] Install Ansible on the control environment.\n"
        )


def browse_ansible_inventory():
    path = filedialog.askopenfilename(
        title="Select Ansible Inventory",
        filetypes=[("Inventory files", "*.*")]
    )
    if path:
        ansible_inventory_entry.delete(0, "end")
        ansible_inventory_entry.insert(0, path)
        # Inventory parsing is automatic when a file is selected.
        try:
            parse_and_map_ansible_inventory_general()
        except Exception:
            pass


def browse_sniff_inventory():
    """Choose the sniffer inventory and immediately parse/map it."""
    path = filedialog.askopenfilename(
        title="Select Ansible Inventory",
        filetypes=[("Inventory files", "*.*")]
    )
    if path:
        sniff_inventory_entry.delete(0, "end")
        sniff_inventory_entry.insert(0, path)
        parse_and_map_sniffer_inventory()


def browse_ansible_playbook():
    path = filedialog.askopenfilename(
        title="Select Ansible Playbook",
        filetypes=[("Ansible YAML", "*.yml *.yaml"), ("All files", "*.*")]
    )
    if path:
        ansible_playbook_entry.delete(0, "end")
        ansible_playbook_entry.insert(0, path)


def _ansible_ui_append(value, clear=False):
    try:
        def update():
            with _lb_unlocked(ansible_output_box):
                if clear:
                    ansible_output_box.delete("1.0", "end")
                ansible_output_box.insert("end", value)
                _trim_console(ansible_output_box)
                ansible_output_box.see("end")
        _schedule_ui(update)
    except Exception:
        pass


def stop_ansible_operation():
    global ansible_process
    ansible_stop_event.set()
    proc = ansible_process
    if proc is not None:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
        except Exception as exc:
            _ansible_ui_append(f"[ERROR] Stop failed: {exc}\n")
        finally:
            ansible_process = None
    _ansible_ui_append("[STOPPED] Ansible operation stopped.\n")


def ansible_install_sshpass():
    """Install sshpass in WSL (Windows) or natively (Linux)."""
    _ansible_ui_append("=== INSTALLING sshpass ===\n", clear=True)
    if sys.platform == "win32":
        wsl = shutil.which("wsl")
        if not wsl:
            _ansible_ui_append("[ERROR] WSL not found. Install WSL2 first.\n"); return
        cmd = ["wsl", "bash", "-lc", "sudo apt-get install -y sshpass"]
    else:
        pkg_map = {
            "emerge": ["emerge", "--ask=n", "--oneshot", "net-misc/sshpass"],
            "apt-get": ["apt-get", "install", "-y", "sshpass"],
            "dnf": ["dnf", "install", "-y", "sshpass"],
            "yum": ["yum", "install", "-y", "sshpass"],
            "pacman": ["pacman", "-Sy", "--noconfirm", "sshpass"],
            "zypper": ["zypper", "--non-interactive", "install", "sshpass"],
            "apk": ["apk", "add", "sshpass"],
        }
        cmd = None
        for manager, base_cmd in pkg_map.items():
            if shutil.which(manager):
                cmd = _privileged_command(base_cmd)
                break
        if cmd is None:
            _ansible_ui_append("[ERROR] No supported system package manager was found for sshpass.\n"); return
    def worker():
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in proc.stdout:
                _ansible_ui_append(line)
            proc.wait()
            _ansible_ui_append(f"\n[EXIT CODE] {proc.returncode}\n")
            if proc.returncode == 0:
                _ansible_ui_append("[OK] sshpass installed. Password-based Ansible should now work.\n")
        except Exception as exc:
            _ansible_ui_append(f"[ERROR] {exc}\n")
    threading.Thread(target=worker, name="SAILFISH-InstallSshpass", daemon=True).start()


def _ansible_command(base_args, label):
    exe = base_args[0]
    if _IS_WINDOWS:
        wsl = shutil.which("wsl")
        if not wsl:
            return None, (
                "[ERROR] Ansible needs WSL2 on Windows.\n"
                "Run:  wsl --install\n"
                "Then in WSL:  sudo apt update && sudo apt install ansible sshpass\n"
            )
        wsl_args = []
        for arg in base_args:
            if arg.startswith("-"):
                wsl_args.append(arg)
            elif len(arg) >= 2 and arg[1] == ":" and arg[0].isalpha():
                wsl_args.append(_to_wsl_path(arg))
            else:
                wsl_args.append(arg)
        cmd_str = " ".join(shlex.quote(a) for a in wsl_args)
        shell_str = (
            "PYTHONUNBUFFERED=1 ANSIBLE_FORCE_COLOR=0 "
            "ANSIBLE_NOCOLOR=1 ANSIBLE_HOST_KEY_CHECKING=False "
            f"stdbuf -oL -eL {cmd_str}"
        )
        return ["wsl", "bash", "-lc", shell_str], None
    else:
        if not shutil.which(exe):
            return None, f"[ERROR] '{exe}' not found.\nInstall: sudo apt install ansible\n"
        return base_args, None


def ansible_ping():
    inventory = ansible_inventory_entry.get().strip().strip('"').strip("'")
    target = ansible_limit_entry.get().strip() or "all"
    if not inventory or not os.path.isfile(inventory):
        _ansible_ui_append("[ERROR] Inventory file is required.\n", clear=True); return
    base = ["ansible","-i",inventory,target,"-m","ping"] + _ansible_credentials_args()
    cmd, err = _ansible_command(base, "ping")
    if err: _ansible_ui_append(err, clear=True); return
    _ansible_ui_append("=== ANSIBLE PING ===\n"+" ".join(cmd)+"\n\n", clear=True)
    ansible_stop_event.clear()
    def worker():
        global ansible_process
        if _IS_WINDOWS and not _wait_for_wsl(_ansible_ui_append): return
        try:
            ansible_process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, env=_ansible_env())
            for line in iter(ansible_process.stdout.readline,""):
                _ansible_ui_append(line)
                if "sshpass" in line.lower() and "must install" in line.lower():
                    _ansible_ui_append("[HINT] Run: wsl -- sudo apt install sshpass\n")
                if ansible_stop_event.is_set(): break
            rc = ansible_process.poll()
            if rc is None:
                try: rc = ansible_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    ansible_process.kill(); rc = ansible_process.wait(timeout=5)
            _ansible_ui_append(f"\n[EXIT CODE] {rc}\n")
        except Exception as exc:
            _exc = f"[ERROR] {type(exc).__name__}: {exc}\n"
            _ansible_ui_append(_exc)
        finally:
            ansible_process = None; ansible_stop_event.clear()
    threading.Thread(target=worker,name="SAILFISH-AnsiblePing",daemon=True).start()


def ansible_syntax_check():
    inventory = ansible_inventory_entry.get().strip().strip('"').strip("'")
    playbook = ansible_playbook_entry.get().strip().strip('"').strip("'")
    if not inventory or not os.path.isfile(inventory):
        _ansible_ui_append("[ERROR] Inventory file is required.\n", clear=True); return
    if not playbook or not os.path.isfile(playbook):
        _ansible_ui_append("[ERROR] Playbook file is required.\n", clear=True); return
    base = ["ansible-playbook", "-i", inventory, playbook, "--syntax-check"] + _ansible_credentials_args()
    cmd, err = _ansible_command(base, "syntax-check")
    if err:
        _ansible_ui_append(err, clear=True); return
    def worker():
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=_ansible_env())
            out = "=== ANSIBLE SYNTAX CHECK ===\n" + (r.stdout or "")
            if r.stderr: out += "\n[STDERR]\n" + r.stderr
            out += f"\n[EXIT CODE] {r.returncode}\n"
            _ansible_ui_append(out, clear=True)
        except Exception as exc:
            _ansible_ui_append(f"[ERROR] Syntax check failed: {type(exc).__name__}: {exc}\n", clear=True)
    threading.Thread(target=worker, name="SAILFISH-AnsibleSyntax", daemon=True).start()


def run_ansible_playbook():
    global ansible_process
    ansible_stop_event.clear()
    inventory = ansible_inventory_entry.get().strip().strip('"').strip("'")
    playbook  = ansible_playbook_entry.get().strip().strip('"').strip("'")
    limit_host = ansible_limit_entry.get().strip()
    extra_vars = ansible_vars_entry.get().strip()
    check_mode = ansible_check_var.get()
    ansible_output_box.delete("1.0", "end")
    if not inventory or not os.path.exists(inventory):
        ansible_output_box.insert("end", "[ERROR] Invalid inventory path.\n"); return
    if not playbook or not os.path.isfile(playbook):
        ansible_output_box.insert("end", "[ERROR] Invalid playbook path.\n"); return
    base = ["ansible-playbook", "-i", inventory, playbook] + _ansible_credentials_args()
    if limit_host:  base += ["--limit", limit_host]
    if extra_vars:  base += ["--extra-vars", extra_vars]
    if check_mode:  base.append("--check")
    command, err = _ansible_command(base, "run-playbook")
    if err:
        ansible_output_box.insert("end", err); return
    _ansible_ui_append("=== ANSIBLE EXECUTION ===\n" + " ".join(command) + "\n\n", clear=True)
    def worker():
        global ansible_process
        try:
            # BUG THIS FIXES: this Popen call was missing env=_ansible_env(), unlike
            # ansible_ping. On native Linux, _ansible_command() does no env injection of
            # its own for this branch — it relies entirely on the caller passing this env
            # dict — so PYTHONUNBUFFERED/ANSIBLE_HOST_KEY_CHECKING never got set for an
            # actual playbook run. That's exactly why output looked "stuck" after the
            # first TASK line: ansible-playbook fully buffers stdout when it isn't
            # attached to a real terminal, so nothing appears until the buffer fills or
            # the run ends — and an unanswered host-key prompt can hang it outright.
            ansible_process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, env=_ansible_env())
            for line in iter(ansible_process.stdout.readline, ""):
                _ansible_ui_append(line)
                if ansible_stop_event.is_set():
                    break
            rc = ansible_process.poll()
            if rc is None:
                try:
                    rc = ansible_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    ansible_process.kill(); rc = ansible_process.wait(timeout=5)
            _ansible_ui_append(f"\n[EXIT CODE] {rc}\n")
        except Exception as exc:
            _ansible_ui_append(f"[ERROR] Ansible execution failed: {type(exc).__name__}: {exc}\n")
        finally:
            ansible_process = None
            ansible_stop_event.clear()
    threading.Thread(target=worker, name="SAILFISH-AnsiblePlaybook", daemon=True).start()

# --- DATA ENCRYPTION (symmetric shared-key + RSA hybrid, common algorithms) ---
# Password mode: PBKDF2-HMAC-SHA256 derives a key from a shared password (a random
#   salt is stored with the file so decryption works without transmitting the salt
#   separately); the derived key drives Fernet (AES-128-CBC + HMAC, authenticated).
# Key File mode: same Fernet cipher, but using a raw generated key file instead of
#   a password — for when both sides can exchange a key file over a trusted channel.
# Asymmetric — RSA Keypair (Hybrid) mode: standard hybrid encryption, the same pattern PGP/TLS
#   use — a fresh random AES-256-GCM key encrypts the actual file (fast, any size),
#   and only that small AES key gets RSA-OAEP-encrypted with the recipient's public
#   key. This is how you encrypt FOR someone else without a shared secret: they keep
#   their private key secret, you only ever need their public key.
CRYPTO_MAGIC_PW  = b"LBPW1"
CRYPTO_MAGIC_KEY = b"LBKY1"
CRYPTO_MAGIC_RSA = b"LBRS1"


def _crypto_ui(text, clear=False):
    def update():
        with _lb_unlocked(crypto_output_box):
            if clear:
                crypto_output_box.delete("1.0", "end")
            crypto_output_box.insert("end", text)
            _trim_console(crypto_output_box)
            crypto_output_box.see("end")
    _schedule_ui(update)


def _derive_key_from_password(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000, backend=default_backend())
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def crypto_generate_key():
    if not CRYPTOGRAPHY_AVAILABLE:
        _crypto_ui("[ERROR] 'cryptography' package not installed. Run: pip install cryptography\n", clear=True); return
    save_path = filedialog.asksaveasfilename(
        title="Save new shared key", defaultextension=".key",
        filetypes=[("Key files", "*.key"), ("All files", "*.*")]
    )
    if not save_path:
        return
    key = Fernet.generate_key()
    with open(save_path, "wb") as f:
        f.write(key)
    _crypto_ui(
        "=== SHARED KEY GENERATED ===\n"
        f"Saved to: {save_path}\n\n"
        "Anyone with this file can decrypt anything encrypted with it — keep it\n"
        "secret, back it up, and only share it with a recipient over a channel\n"
        "you already trust (not the same channel as the encrypted file itself).\n",
        clear=True
    )


def crypto_generate_rsa_keypair():
    if not CRYPTOGRAPHY_AVAILABLE:
        _crypto_ui("[ERROR] 'cryptography' package not installed. Run: pip install cryptography\n", clear=True); return
    folder = filedialog.askdirectory(title="Choose a folder to save the new keypair")
    if not folder:
        return
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072, backend=default_backend())
    public_key = private_key.public_key()
    priv_path = os.path.join(folder, "sailfish_private_key.pem")
    pub_path = os.path.join(folder, "sailfish_public_key.pem")
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    _crypto_ui(
        "=== RSA KEYPAIR GENERATED (3072-bit) ===\n"
        f"Private key (keep secret — never share):  {priv_path}\n"
        f"Public key  (share freely with senders):  {pub_path}\n\n"
        "Give people your PUBLIC key so they can encrypt files for you.\n"
        "Only YOUR private key can decrypt what was encrypted with your public key.\n",
        clear=True
    )


def _crypto_default_output(in_path, encrypt):
    if encrypt:
        return in_path + ".sailfishenc"
    if in_path.endswith(".sailfishenc"):
        return in_path[: -len(".sailfishenc")]
    return in_path + ".dec"


def crypto_encrypt_file():
    _crypto_run(encrypt=True)


def crypto_decrypt_file():
    _crypto_run(encrypt=False)


def _crypto_run(encrypt):
    if not CRYPTOGRAPHY_AVAILABLE:
        _crypto_ui("[ERROR] 'cryptography' package not installed. Run: pip install cryptography\n", clear=True); return
    in_path = crypto_input_entry.get().strip().strip('"').strip("'")
    if not in_path or not os.path.isfile(in_path):
        _crypto_ui("[ERROR] Choose a valid input file.\n", clear=True); return
    mode = crypto_mode_menu.get().strip()

    out_path = crypto_result_entry.get().strip().strip('"').strip("'")
    if not out_path:
        out_path = _crypto_default_output(in_path, encrypt)
        crypto_result_entry.delete(0, "end")
        crypto_result_entry.insert(0, out_path)

    def worker():
        try:
            with open(in_path, "rb") as f:
                data = f.read()

            if mode == "Symmetric — Password (Shared Key)":
                password = crypto_password_entry.get()
                if not password:
                    _crypto_ui("[ERROR] Enter a shared password (both sides need the same one).\n", clear=True); return
                if encrypt:
                    salt = os.urandom(16)
                    key = _derive_key_from_password(password, salt)
                    payload = CRYPTO_MAGIC_PW + salt + Fernet(key).encrypt(data)
                else:
                    if data[:len(CRYPTO_MAGIC_PW)] != CRYPTO_MAGIC_PW:
                        _crypto_ui("[ERROR] This file wasn't encrypted in Password mode (or it's not a SAILFISH-encrypted file).\n", clear=True); return
                    salt = data[len(CRYPTO_MAGIC_PW):len(CRYPTO_MAGIC_PW) + 16]
                    token = data[len(CRYPTO_MAGIC_PW) + 16:]
                    key = _derive_key_from_password(password, salt)
                    payload = Fernet(key).decrypt(token)

            elif mode == "Symmetric — Key File (Shared)":
                key_path = crypto_keyfile_entry.get().strip().strip('"').strip("'")
                if not key_path or not os.path.isfile(key_path):
                    _crypto_ui("[ERROR] Choose a valid key file (use 'Generate Key' if you don't have one yet).\n", clear=True); return
                with open(key_path, "rb") as kf:
                    key = kf.read().strip()
                if encrypt:
                    payload = CRYPTO_MAGIC_KEY + Fernet(key).encrypt(data)
                else:
                    if data[:len(CRYPTO_MAGIC_KEY)] != CRYPTO_MAGIC_KEY:
                        _crypto_ui("[ERROR] This file wasn't encrypted in Key File mode.\n", clear=True); return
                    payload = Fernet(key).decrypt(data[len(CRYPTO_MAGIC_KEY):])

            elif mode == "Asymmetric — RSA Keypair (Hybrid)":
                if encrypt:
                    pub_path = crypto_rsa_pub_entry.get().strip().strip('"').strip("'")
                    if not pub_path or not os.path.isfile(pub_path):
                        _crypto_ui("[ERROR] Choose the RECIPIENT's public key file.\n", clear=True); return
                    with open(pub_path, "rb") as pf:
                        public_key = serialization.load_pem_public_key(pf.read(), backend=default_backend())
                    aes_key = AESGCM.generate_key(bit_length=256)
                    nonce = os.urandom(12)
                    ciphertext = AESGCM(aes_key).encrypt(nonce, data, None)
                    wrapped_key = public_key.encrypt(
                        aes_key,
                        asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                    )
                    payload = CRYPTO_MAGIC_RSA + len(wrapped_key).to_bytes(4, "big") + wrapped_key + nonce + ciphertext
                else:
                    priv_path = crypto_rsa_priv_entry.get().strip().strip('"').strip("'")
                    if not priv_path or not os.path.isfile(priv_path):
                        _crypto_ui("[ERROR] Choose YOUR private key file.\n", clear=True); return
                    if data[:len(CRYPTO_MAGIC_RSA)] != CRYPTO_MAGIC_RSA:
                        _crypto_ui("[ERROR] This file wasn't encrypted in RSA Hybrid mode.\n", clear=True); return
                    pos = len(CRYPTO_MAGIC_RSA)
                    wrapped_len = int.from_bytes(data[pos:pos + 4], "big"); pos += 4
                    wrapped_key = data[pos:pos + wrapped_len]; pos += wrapped_len
                    nonce = data[pos:pos + 12]; pos += 12
                    ciphertext = data[pos:]
                    with open(priv_path, "rb") as prf:
                        private_key = serialization.load_pem_private_key(prf.read(), password=None, backend=default_backend())
                    aes_key = private_key.decrypt(
                        wrapped_key,
                        asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                    )
                    payload = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
            else:
                _crypto_ui(f"[ERROR] Unknown mode: {mode}\n", clear=True); return

            with open(out_path, "wb") as f:
                f.write(payload)
            action = "ENCRYPTED" if encrypt else "DECRYPTED"
            _crypto_ui(
                f"=== {action} ===\n"
                f"Mode:   {mode}\n"
                f"Input:  {in_path}  ({len(data):,} bytes)\n"
                f"Output: {out_path}  ({len(payload):,} bytes)\n"
                "[SUCCESS]\n",
                clear=True
            )
        except InvalidToken:
            _crypto_ui("[ERROR] Decryption failed — wrong password/key, or the file was tampered with / corrupted.\n", clear=True)
        except Exception as exc:
            _crypto_ui(f"[ERROR] {type(exc).__name__}: {exc}\n", clear=True)

    threading.Thread(target=worker, name="SAILFISH-Crypto", daemon=True).start()


def crypto_browse_input():
    path = filedialog.askopenfilename(title="Choose a file")
    if path:
        crypto_input_entry.delete(0, "end"); crypto_input_entry.insert(0, path)


def crypto_browse_result():
    path = filedialog.asksaveasfilename(
        title="Choose where to save the encrypted/decrypted result",
        filetypes=[
            ("SAILFISH encrypted files", "*.sailfishenc"),
            ("Decrypted/output files", "*.dec"),
            ("All files", "*.*"),
        ],
    )
    if path:
        crypto_result_entry.delete(0, "end")
        crypto_result_entry.insert(0, path)


def crypto_browse_keyfile():
    path = filedialog.askopenfilename(title="Choose key file", filetypes=[("Key files", "*.key"), ("All files", "*.*")])
    if path:
        crypto_keyfile_entry.delete(0, "end"); crypto_keyfile_entry.insert(0, path)


def crypto_browse_rsa_pub():
    path = filedialog.askopenfilename(title="Choose recipient's PUBLIC key", filetypes=[("PEM files", "*.pem"), ("All files", "*.*")])
    if path:
        crypto_rsa_pub_entry.delete(0, "end"); crypto_rsa_pub_entry.insert(0, path)


def crypto_browse_rsa_priv():
    path = filedialog.askopenfilename(title="Choose your PRIVATE key", filetypes=[("PEM files", "*.pem"), ("All files", "*.*")])
    if path:
        crypto_rsa_priv_entry.delete(0, "end"); crypto_rsa_priv_entry.insert(0, path)


def crypto_mode_changed(mode=None):
    mode = mode or crypto_mode_menu.get()
    for row in (crypto_row_password, crypto_row_keyfile, crypto_row_rsa_pub, crypto_row_rsa_priv):
        row.grid_remove()
    if mode == "Symmetric — Password (Shared Key)":
        crypto_row_password.grid()
    elif mode == "Symmetric — Key File (Shared)":
        crypto_row_keyfile.grid()
    elif mode == "Asymmetric — RSA Keypair (Hybrid)":
        crypto_row_rsa_pub.grid()
        crypto_row_rsa_priv.grid()


# --- LOCAL HOST SERVICE CONTROL REMOVED -------------------------------------

# --- QUICK PROTOCOL CONNECT / LISTEN (TCP, UDP, SSH — client or server-style listener) ---
proto_active_sockets = []


def _proto_ui(text, clear=False):
    def update():
        if clear:
            proto_output_box.delete("1.0", "end")
        proto_output_box.insert("end", text)
        proto_output_box.see("end")
    _schedule_ui(update)


def proto_connect_tcp():
    host = proto_host_entry.get().strip()
    try:
        port = int(proto_port_entry.get().strip())
    except ValueError:
        _proto_ui("[ERROR] Port must be a number.\n", clear=True); return

    def worker():
        try:
            _proto_ui(f"=== TCP CLIENT ===\nConnecting to {host}:{port}...\n", clear=True)
            s = socket.create_connection((host, port), timeout=6)
            _proto_ui(f"[SUCCESS] Connected to {host}:{port} from {s.getsockname()}\n")
            s.settimeout(2)
            try:
                banner = s.recv(4096)
                if banner:
                    _proto_ui(f"[BANNER] {banner!r}\n")
            except socket.timeout:
                pass
            s.close()
        except Exception as exc:
            _proto_ui(f"[ERROR] {type(exc).__name__}: {exc}\n", clear=True)

    threading.Thread(target=worker, name="SAILFISH-ProtoTCPClient", daemon=True).start()


def proto_listen_tcp():
    try:
        port = int(proto_port_entry.get().strip())
    except ValueError:
        _proto_ui("[ERROR] Port must be a number.\n", clear=True); return

    def worker():
        srv = None
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", port))
            srv.listen(1)
            proto_active_sockets.append(srv)
            _proto_ui(f"=== TCP LISTENER ===\nListening on 0.0.0.0:{port} (works for Windows or Unix clients — plain TCP)...\n", clear=True)
            srv.settimeout(30)
            conn, addr = srv.accept()
            _proto_ui(f"[CONNECTED] Peer {addr[0]}:{addr[1]}\n")
            conn.settimeout(3)
            try:
                data = conn.recv(4096)
                if data:
                    _proto_ui(f"[RECEIVED] {data!r}\n")
            except socket.timeout:
                pass
            conn.close()
        except socket.timeout:
            _proto_ui("[TIMEOUT] No incoming connection within 30s.\n")
        except Exception as exc:
            _proto_ui(f"[ERROR] {type(exc).__name__}: {exc}\n", clear=True)
        finally:
            if srv is not None:
                try:
                    srv.close()
                    proto_active_sockets.remove(srv)
                except Exception:
                    pass

    threading.Thread(target=worker, name="SAILFISH-ProtoTCPServer", daemon=True).start()


def proto_connect_udp():
    host = proto_host_entry.get().strip()
    try:
        port = int(proto_port_entry.get().strip())
    except ValueError:
        _proto_ui("[ERROR] Port must be a number.\n", clear=True); return

    def worker():
        try:
            _proto_ui(f"=== UDP CLIENT ===\nSending a datagram to {host}:{port}...\n", clear=True)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            s.sendto(b"SAILFISH-PING\n", (host, port))
            try:
                data, addr = s.recvfrom(4096)
                _proto_ui(f"[REPLY] From {addr}: {data!r}\n")
            except socket.timeout:
                _proto_ui("[INFO] Datagram sent. No reply within 3s (normal for UDP — it doesn't confirm delivery).\n")
            s.close()
        except Exception as exc:
            _proto_ui(f"[ERROR] {type(exc).__name__}: {exc}\n", clear=True)

    threading.Thread(target=worker, name="SAILFISH-ProtoUDPClient", daemon=True).start()


def proto_listen_udp():
    try:
        port = int(proto_port_entry.get().strip())
    except ValueError:
        _proto_ui("[ERROR] Port must be a number.\n", clear=True); return

    def worker():
        srv = None
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", port))
            proto_active_sockets.append(srv)
            _proto_ui(f"=== UDP LISTENER ===\nListening on 0.0.0.0:{port}...\n", clear=True)
            srv.settimeout(30)
            data, addr = srv.recvfrom(4096)
            _proto_ui(f"[RECEIVED] From {addr}: {data!r}\n")
        except socket.timeout:
            _proto_ui("[TIMEOUT] No datagram received within 30s.\n")
        except Exception as exc:
            _proto_ui(f"[ERROR] {type(exc).__name__}: {exc}\n", clear=True)
        finally:
            if srv is not None:
                try:
                    srv.close()
                    proto_active_sockets.remove(srv)
                except Exception:
                    pass

    threading.Thread(target=worker, name="SAILFISH-ProtoUDPServer", daemon=True).start()


def proto_connect_ssh():
    if not PARAMIKO_AVAILABLE:
        _proto_ui("[ERROR] 'paramiko' is required for SSH. Run: pip install paramiko\n", clear=True); return
    host = proto_host_entry.get().strip()
    port_str = proto_port_entry.get().strip()
    user = proto_user_entry.get().strip()
    password = proto_pass_entry.get().strip()

    def worker():
        try:
            port = int(port_str) if port_str else 22
            _proto_ui(f"=== SSH CLIENT ===\nConnecting to {host}:{port} as '{user}'...\n", clear=True)
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(host, port=port, username=user, password=password or None, timeout=8)
            transport = client.get_transport()
            _proto_ui(f"[SUCCESS] Authenticated. Server banner: {transport.remote_version}\n")
            client.close()
        except Exception as exc:
            _proto_ui(f"[ERROR] {type(exc).__name__}: {exc}\n", clear=True)

    threading.Thread(target=worker, name="SAILFISH-ProtoSSHClient", daemon=True).start()


def proto_stop_listeners():
    n = 0
    for s in list(proto_active_sockets):
        try:
            s.close()
            n += 1
        except Exception:
            pass
        try:
            proto_active_sockets.remove(s)
        except Exception:
            pass
    _proto_ui(f"[INFO] Closed {n} active listener socket(s).\n")





# SAILFISH is designed to run as a NORMAL user, not under sudo — it only asks for
# a password for the specific operations that actually need root (OS detection,
# local packet capture, raw packet sends), exactly when they're used, through
# sudo's own real prompt. Running the WHOLE app as root with `sudo python3
# SAILFISH_2.py` is unnecessary, and on many systems actively breaks the GUI
# outright: root usually can't access your regular user's X11 display/session at
# all (it belongs to your login, not root's), which is the single most common
# reason a Tk/customtkinter app crashes instantly when launched via plain sudo.
# Catch that specific failure here and say so plainly, instead of a raw crash.
if hasattr(os, "geteuid") and os.geteuid() == 0 and os.environ.get("SUDO_USER"):
    print("[SAILFISH] Running as root via sudo. This isn't required and can break "
          "the display connection on many systems — SAILFISH normally runs as your "
          "regular user and only asks for a password for the specific actions that "
          "need it. If the window below fails to open, run SAILFISH without sudo "
          "instead: python3 " + os.path.basename(__file__), flush=True)
try:
    gui_init = ct.CTk()
except Exception as exc:
    msg = str(exc).lower()
    if "display" in msg or "tcl" in type(exc).__name__.lower() or "x11" in msg:
        sys.exit(
            "[SAILFISH] Could not open a display window: "
            f"{type(exc).__name__}: {exc}\n\n"
            "This is almost always caused by running SAILFISH with sudo — root does "
            "not have access to your regular desktop session's display by default.\n"
            "Fix: run SAILFISH as your normal user instead, with no sudo:\n"
            f"    python3 {os.path.basename(__file__)}\n"
            "SAILFISH will ask for a password itself, through sudo's own prompt, "
            "only for the specific actions that actually need root — you don't need "
            "to (and shouldn't) launch the whole app elevated."
        )
    raise
# The "glitch" on startup — a flash before the real theme shows up — isn't about
# light vs dark specifically: it happens either way, because the underlying raw
# Tk window has its own native background (usually white/system-gray) that's
# visible for a brief moment before CTk finishes painting its own themed
# fg_color over it. Setting the real Tk-level background immediately, matching
# whichever theme is actually active, closes that gap — there's no native color
# left to flash, since the window never shows anything but the right one.
try:
    gui_init.configure(bg=("#0a0a0b" if _LB_MODE == "dark" else "#ffffff"))
except Exception:
    pass
_lb_after_root()

# Linux/X11 often reports its real screen DPI accurately (unlike Windows, where
# customtkinter already handles this internally) but CTk doesn't act on it unless
# told to — so text renders at a fixed, sometimes tiny, size regardless of your
# actual monitor. This reads the DPI Tk itself reports and scales the whole UI to
# match, which is what was making everything look cramped/undersized.
try:
    _dpi = gui_init.winfo_fpixels("1i")
    _ui_scale = max(1.1, min(2.0, _dpi / 96.0))
    if _ui_scale > 1.02:
        ct.set_widget_scaling(_ui_scale)
        ct.set_window_scaling(_ui_scale)
except Exception:
    pass

gui_init.title("SAILFISH_OC-Rv1 — Network & Systems Toolkit")
_sw=gui_init.winfo_screenwidth(); _sh=gui_init.winfo_screenheight()
_ui_w=min(1920,max(1100,_sw-40)); _ui_h=min(1100,max(720,_sh-90))
gui_init.geometry(f"{_ui_w}x{_ui_h}")
gui_init.minsize(min(1100, gui_init.winfo_screenwidth() - 40), min(720, gui_init.winfo_screenheight() - 80))
gui_init.resizable(True, True)
gui_init.resizable(True, True)
gui_init.grid_columnconfigure(0, weight=1)
gui_init.grid_rowconfigure(0, weight=0)
gui_init.grid_rowconfigure(1, weight=1)

# --- UNIVERSAL COPY / PASTE SUPPORT ---
def _is_entry_widget(widget):
    try:
        return isinstance(widget, tk.Entry) or widget.__class__.__name__ in {"CTkEntry"} or hasattr(widget, "_entry")
    except Exception:
        return False


def _widget_text(widget, selection_only=False):
    try:
        if _is_entry_widget(widget):
            target = getattr(widget, "_entry", widget)
            if selection_only:
                try: return target.selection_get()
                except Exception: return ""
            return target.get()
        if selection_only:
            return widget.get("sel.first", "sel.last")
        return widget.get("1.0", "end-1c")
    except Exception:
        return ""


def copy_widget_text(widget, selection_only=False):
    value = _widget_text(widget, selection_only=selection_only)
    if not value:
        return
    try:
        gui_init.clipboard_clear()
        gui_init.clipboard_append(value)
        gui_init.update_idletasks()
    except Exception:
        pass


def paste_widget_text(widget):
    try:
        value = gui_init.clipboard_get()
        if _is_entry_widget(widget):
            target = getattr(widget, "_entry", widget)
            target.insert("insert", value)
        else:
            widget.insert("insert", value)
    except Exception:
        pass
    return "break"


def select_all_widget_text(widget):
    try:
        if _is_entry_widget(widget):
            target = getattr(widget, "_entry", widget)
            target.select_range(0, "end")
            target.icursor("end")
        else:
            widget.tag_add("sel", "1.0", "end-1c")
            widget.mark_set("insert", "end-1c")
            widget.see("end")
    except Exception:
        try:
            widget.event_generate("<<SelectAll>>")
        except Exception:
            pass
    return "break"


def clear_text_widget(widget):
    try:
        if _is_entry_widget(widget):
            getattr(widget, "_entry", widget).delete(0, "end")
        else:
            widget.delete("1.0", "end")
    except Exception:
        pass


def _clipboard_targets(widget):
    targets = [widget]
    for attr in ("_entry", "_textbox"):
        inner = getattr(widget, attr, None)
        if inner is not None and inner is not widget:
            targets.append(inner)
    return targets


def bind_copy_shortcuts(widget, allow_paste=True):
    try:
        for target in _clipboard_targets(widget):
            target.bind("<Control-Shift-c>", lambda e, w=widget: (copy_widget_text(w), "break")[1])
            target.bind("<Control-Shift-C>", lambda e, w=widget: (copy_widget_text(w), "break")[1])
            target.bind("<Control-Shift-a>", lambda e, w=widget: select_all_widget_text(w))
            target.bind("<Control-Shift-A>", lambda e, w=widget: select_all_widget_text(w))
            if allow_paste:
                target.bind("<Control-Shift-v>", lambda e, w=widget: paste_widget_text(w))
                target.bind("<Control-Shift-V>", lambda e, w=widget: paste_widget_text(w))
    except Exception:
        pass


def bind_copy_shortcuts_recursive(root):
    """Bind Ctrl+Shift+C/V/A to every text-capable widget without adding GUI buttons."""
    def visit(parent):
        try:
            bind_copy_shortcuts(parent, allow_paste=True)
        except Exception:
            pass
        try:
            for child in parent.winfo_children():
                visit(child)
        except Exception:
            pass
    visit(root)


def sailfish_bump_ui_scale(delta):
    """Manual +/- text-size control, since auto-detected DPI won't be right for
    every monitor/desktop-scaling combination."""
    global _ui_scale
    try:
        _ui_scale = max(0.8, min(2.5, _ui_scale + delta))
        ct.set_widget_scaling(_ui_scale)
        ct.set_window_scaling(_ui_scale)
    except Exception:
        pass


# Start the UI update queue flush loop (prevents after(0,...) flooding that freezes the window)
gui_init.after(16, _ui_flush)

_scale_row = ct.CTkFrame(gui_init, fg_color="transparent")
_scale_row.grid(row=0, column=0, sticky="ne", padx=20, pady=(4, 0))
ct.CTkLabel(_scale_row, text="Text size:", font=("Arial", 11)).pack(side="left", padx=(0, 4))
ct.CTkButton(_scale_row, text="A-", width=32, command=lambda: sailfish_bump_ui_scale(-0.1)).pack(side="left", padx=2)
ct.CTkButton(_scale_row, text="A+", width=32, command=lambda: sailfish_bump_ui_scale(0.1)).pack(side="left", padx=2)
                                                                                       # Theme toggle removed — SAILFISH is matte-black-only by design, no light mode.
_brand_row = ct.CTkFrame(gui_init, fg_color="transparent")
_brand_row.grid(row=0, column=0, sticky="nw", padx=18, pady=(4, 1))
_brand_text = ct.CTkFrame(_brand_row, fg_color="transparent")
_brand_text.pack(side="left", anchor="center", pady=(5, 0))
_brand_label = ct.CTkLabel(
    _brand_text, text="SAILFISH_OC-Rv1", font=("Arial", 20, "bold"), text_color="#22c55e"
)
_brand_label.pack(anchor="w")
ct.CTkLabel(
    _brand_text, text="NETWORK  •  PACKET  •  SYSTEMS TOOLKIT",
    font=("Arial", 9, "bold"), text_color="#8fa89d"
).pack(anchor="w", pady=(1, 0))

tabview = ct.CTkTabview(gui_init)
tabview.grid(row=1, column=0, sticky="nsew", padx=18, pady=(10, 18))

# Primary AI, code, networking, automation, and packet engineering workspaces.
# Primary AI, code, networking, automation, and packet engineering workspaces.
tab_net = tabview.add("Net Recon")
tab_ssh = tabview.add("Remote Uplink")
tab_crypto = tabview.add("Cipher Vault")
tab_ansible = tabview.add("Fleet Ops")


def check_nmap_installation():
    """Report Nmap executable/python-nmap availability without starting a scan."""
    try:
        nmap_path = shutil.which("nmap")
    except Exception:
        nmap_path = None
    python_nmap_ok = False
    try:
        if NMAP_AVAILABLE:
            nmap.PortScanner()
        python_nmap_ok = bool(NMAP_AVAILABLE)
    except Exception:
        python_nmap_ok = False

    def render():
        net_textbox.delete("1.0", "end")
        net_textbox.insert("end", "=== NMAP TOOL CHECK ===\n")
        net_textbox.insert("end", f"nmap executable: {nmap_path or 'MISSING'}\n")
        net_textbox.insert("end", f"python-nmap API: {'OK' if python_nmap_ok else 'MISSING / FAILED'}\n")
        if nmap_path:
            try:
                version = subprocess.run([nmap_path, "--version"], capture_output=True, text=True, timeout=5)
                net_textbox.insert("end", (version.stdout or version.stderr or "").strip() + "\n")
            except Exception as exc:
                net_textbox.insert("end", f"[WARN] Could not query Nmap version: {exc}\n")
        else:
            net_textbox.insert("end", "[ACTION] Install Nmap and make sure it is on PATH, then restart SAILFISH.\n")

    try:
        _schedule_ui(render)
    except Exception:
        render()

# --- NETWORK TAB LAYOUT ---
tab_net.grid_columnconfigure(0, weight=1)
tab_net.grid_rowconfigure(0, weight=1)
net_scroll = ct.CTkScrollableFrame(tab_net, fg_color="transparent")
net_scroll.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
net_scroll.grid_columnconfigure(0, weight=3)
net_scroll.grid_columnconfigure(1, weight=2)

net_left = ct.CTkFrame(net_scroll, fg_color="transparent")
net_left.grid(
    row=0, column=0,
    padx=10, pady=10,
    sticky="nsew"
)
net_left.grid_columnconfigure(1, weight=1)
net_left.grid_columnconfigure(3, weight=1)
net_left.grid_rowconfigure(7, weight=1)

ct.CTkLabel(
    net_left,
    text="SAILFISH_OC-Rv1 // NET RECON",
    font=("Arial", 16, "bold"),
    text_color="#22c55e"
).grid(
    row=0, column=0, columnspan=3,
    padx=10, pady=(4, 4),
    sticky="w"
)

net_status_label = ct.CTkLabel(
    net_left,
    text="● READY",
    font=("Consolas", 11, "bold"),
    text_color="#3498db"
)
net_status_label.grid(
    row=0, column=3,
    padx=10, pady=(4, 4),
    sticky="e"
)

ct.CTkLabel(
    net_left,
    text="Target / CIDR:",
    font=("Arial", 12, "bold")
).grid(
    row=1, column=0,
    padx=10, pady=7,
    sticky="w"
)

ip_entry = ct.CTkEntry(net_left, width=280)
ip_entry.grid(
    row=1, column=1,
    padx=10, pady=7,
    sticky="ew"
)
ip_entry.insert(0, "127.0.0.1")

ct.CTkLabel(
    net_left,
    text="Scan Profile:",
    font=("Arial", 12, "bold")
).grid(
    row=1, column=2,
    padx=10, pady=7,
    sticky="w"
)

def refresh_network_profile_ui(profile=None):
    """Update preset values while keeping all mapper controls interactive.

    The previous build disabled Discovery, Timing and detection options for
    preset profiles. That made the controls appear broken. Presets now act as
    starting configurations; the user can always edit every option.
    """
    profile = (profile or net_scan_profile_menu.get()).strip()
    preset_ports = {
        "Fast Scan": "21-1024",
        "Common Services": "21,22,23,25,53,80,110,135,139,143,443,445,3389,5900,8080",
        "Deep Scan": "1-65535",
        "All TCP + UDP": "1-65535",
        "Comprehensive Network & Services": "1-65535",
        "Host Discovery": "",
        "Custom": None,
    }
    preset_discovery = {
        "Fast Scan": "Ping + Port Scan",
        "Common Services": "Ping + Port Scan",
        "Deep Scan": "Ping + Port Scan",
        "All TCP + UDP": "Ping + Port Scan",
        "Comprehensive Network & Services": "Ping + Port Scan",
        "Host Discovery": "Ping + Port Scan",
        "Custom": None,
    }
    try:
        # Never disable the controls. A preset is a suggestion, not a lock.
        for widget in (
            net_port_entry, net_discovery_menu, net_timing_menu,
            net_service_checkbox, net_os_checkbox,
            net_script_checkbox
        ):
            widget.configure(state="normal")

        if preset_ports.get(profile) is not None:
            net_port_entry.delete(0, "end")
            net_port_entry.insert(0, preset_ports[profile])

        if preset_discovery.get(profile) is not None:
            net_discovery_menu.set(preset_discovery[profile])

        defaults = {
            "Host Discovery": (False, False, False),
            "Fast Scan": (False, False, False),
            "Common Services": (True, False, False),
            "Deep Scan": (True, True, True),
            "All TCP + UDP": (True, False, False),
            "Comprehensive Network & Services": (True, True, True),
        }
        if profile in defaults:
            service, os_detect, scripts = defaults[profile]
            net_service_var.set(service)
            net_os_var.set(os_detect)
            net_script_var.set(scripts)
    except Exception as exc:
        try:
            net_textbox.insert("end", f"[WARN] Could not refresh scan preset: {type(exc).__name__}: {exc}\n")
        except Exception:
            pass


net_scan_profile_menu = ct.CTkOptionMenu(
    net_left,
    values=[
        "Fast Scan",
        "Common Services",
        "Deep Scan",
        "All TCP + UDP",
        "Comprehensive Network & Services",
        "Host Discovery",
        "Custom"
    ],
    width=220, command=refresh_network_profile_ui
)
net_scan_profile_menu.grid(
    row=1, column=3,
    padx=10, pady=7,
    sticky="w"
)
net_scan_profile_menu.set("Fast Scan")

ct.CTkLabel(
    net_left,
    text="Discovery:",
    font=("Arial", 12, "bold")
).grid(
    row=2, column=0,
    padx=10, pady=7,
    sticky="w"
)

net_discovery_menu = ct.CTkOptionMenu(
    net_left,
    values=[
        "Ping + Port Scan",
        "Treat Hosts as Online",
        "ARP Discovery (Local Ethernet)",
        "ICMP Echo Discovery",
        "TCP SYN Discovery"
    ],
    width=220
)
net_discovery_menu.grid(
    row=2, column=1,
    padx=10, pady=7,
    sticky="w"
)
net_discovery_menu.set("Ping + Port Scan")

ct.CTkLabel(
    net_left,
    text="Ports:",
    font=("Arial", 12, "bold")
).grid(
    row=2, column=2,
    padx=10, pady=7,
    sticky="w"
)

net_port_entry = ct.CTkEntry(
    net_left, width=220
)
net_port_entry.grid(
    row=2, column=3,
    padx=10, pady=7,
    sticky="ew"
)
net_port_entry.insert(0, "21-1024")

ct.CTkLabel(
    net_left,
    text="Timing:",
    font=("Arial", 12, "bold")
).grid(
    row=3, column=0,
    padx=10, pady=7,
    sticky="w"
)

net_timing_menu = ct.CTkOptionMenu(
    net_left,
    values=["T1", "T2", "T3", "T4", "T5"],
    width=150
)
net_timing_menu.grid(
    row=3, column=1,
    padx=10, pady=7,
    sticky="w"
)
net_timing_menu.set("T3")

net_service_var = tk.BooleanVar(value=True)
net_service_checkbox = ct.CTkCheckBox(
    net_left,
    text="Service / Version (-sV)",
    variable=net_service_var
)
net_service_checkbox.grid(
    row=3, column=2,
    padx=10, pady=7,
    sticky="w"
)

net_os_var = tk.BooleanVar(value=False)
net_os_checkbox = ct.CTkCheckBox(
    net_left,
    text="OS Detection (-O)",
    variable=net_os_var
)
net_os_checkbox.grid(
    row=3, column=3,
    padx=10, pady=7,
    sticky="w"
)

net_script_var = tk.BooleanVar(value=False)
net_script_checkbox = ct.CTkCheckBox(
    net_left,
    text="Default NSE Scripts (-sC)",
    variable=net_script_var
)
net_script_checkbox.grid(
    row=4, column=1,
    padx=10, pady=7,
    sticky="w"
)

refresh_network_profile_ui("Fast Scan")

# Dedicated Traceroute bar — independent of the Nmap scan profile.
def run_network_traceroute():
    destination = traceroute_destination_entry.get().strip().strip('"').strip("'")
    if not destination:
        traceroute_output_box.delete("1.0", "end")
        traceroute_output_box.insert("end", "[ERROR] Enter a destination IP address or hostname.\n")
        return

    traceroute_output_box.delete("1.0", "end")
    traceroute_output_box.insert("end", f"=== TRACEROUTE: {destination} ===\n[INFO] Running independent route trace...\n")

    def worker():
        commands = []
        if _IS_WINDOWS and shutil.which("tracert"):
            commands.append([shutil.which("tracert"), "-d", destination])
        else:
            if shutil.which("traceroute"):
                commands.append([shutil.which("traceroute"), "-n", "-q", "1", "-w", "2", "-m", "30", destination])
            if shutil.which("tracepath"):
                commands.append([shutil.which("tracepath"), destination])
            busybox = shutil.which("busybox")
            if busybox:
                commands.append([busybox, "traceroute", destination])
            nmap = shutil.which("nmap")
            if nmap:
                commands.append([nmap, "-sn", "--traceroute", destination])

        if not commands:
            _schedule_ui(lambda: traceroute_output_box.insert("end", "[ERROR] No traceroute tool was found. SAILFISH can use traceroute, tracepath, BusyBox traceroute, or Nmap.\n[HINT] Restart SAILFISH after the automatic system-tool bootstrap, or install one manually.\n"))
            return

        last_error = ""
        for cmd in commands:
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
                output = (result.stdout or "") + (("\n[STDERR]\n" + result.stderr) if result.stderr else "")
                if result.returncode == 0 or output.strip():
                    command_text = " ".join(shlex.quote(str(x)) for x in cmd)
                    _schedule_ui(lambda output=output, command_text=command_text, rc=result.returncode: traceroute_output_box.insert("end", f"[COMMAND] {command_text}\n{output.rstrip()}\n[EXIT CODE] {rc}\n"))
                    return
                last_error = output.strip() or f"exit code {result.returncode}"
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"

        _schedule_ui(lambda: traceroute_output_box.insert("end", f"[ERROR] Traceroute could not produce a result. Last error: {last_error}\n"))

    threading.Thread(target=worker, name="SAILFISH-Traceroute", daemon=True).start()

traceroute_bar = ct.CTkFrame(net_left, fg_color=("#f0f1f4", "#1f242d"), corner_radius=8)
traceroute_bar.grid(row=5, column=0, columnspan=4, padx=10, pady=(4,8), sticky="ew")
traceroute_bar.grid_columnconfigure(1, weight=1)
ct.CTkLabel(traceroute_bar, text="TRACEROUTE", font=("Arial",12,"bold")).grid(row=0,column=0,padx=10,pady=7,sticky="w")
traceroute_destination_entry = ct.CTkEntry(traceroute_bar, placeholder_text="Destination IP / hostname e.g. 172.17.0.2", width=330)
traceroute_destination_entry.grid(row=0,column=1,padx=8,pady=7,sticky="ew")
ct.CTkButton(traceroute_bar, text="Run Traceroute", command=run_network_traceroute, width=130, fg_color="#8e44ad", hover_color="#732d91").grid(row=0,column=2,padx=5,pady=7)
traceroute_output_box = ct.CTkTextbox(net_left, height=260, font=("Consolas",10), fg_color="#11161d", text_color="#dcdde1")
traceroute_output_box.grid(row=6,column=0,columnspan=4,padx=10,pady=(0,8),sticky="ew")
traceroute_output_box.insert("1.0", "[READY] Enter a destination and click Run Traceroute.\n")

ct.CTkButton(
    net_left,
    text="▶  Start Mapping",
    command=map_network,
    width=220,
    fg_color="#2980b9",
    hover_color="#2471a3"
).grid(
    row=7, column=0, columnspan=2,
    padx=10, pady=10,
    sticky="w"
)
ct.CTkButton(net_left,text="Nmap Tool Check",command=check_nmap_installation,width=150).grid(row=7,column=2,padx=10,pady=10,sticky="w")
ct.CTkButton(net_left,text="■ Stop Mapping",command=stop_network_mapping,width=145,fg_color="#8e2f2f",hover_color="#6e2424").grid(row=8,column=0,columnspan=2,padx=10,pady=(0,6),sticky="w")


net_textbox = ct.CTkTextbox(
    net_left,
    width=900,
    height=680,
    font=("Consolas", 11),
    fg_color="#14181f"
)
net_textbox.grid(
    row=9, column=0, columnspan=4,
    padx=10, pady=8,
    sticky="nsew"
)
net_textbox.insert(
    "1.0",
    "[READY] Choose a target and scan profile.\n"
)

net_connect_frame = ct.CTkFrame(net_left, fg_color=("#f0f1f4", "#1b2027"), corner_radius=10)
net_connect_frame.grid(row=10, column=0, columnspan=4, padx=10, pady=(0, 10), sticky="ew")
net_connect_frame.grid_columnconfigure(1, weight=1)
ct.CTkLabel(net_connect_frame, text="Protocol Console", font=("Arial", 13, "bold"), text_color="#3498db").grid(
    row=0, column=0, columnspan=3, padx=12, pady=(10, 2), sticky="w")
ct.CTkLabel(net_connect_frame,
            text="Pick an open result from your last scan, add credentials if the service needs them, "
                 "and Connect — SSH and FTP log you in for real, HTTP(S) fetches the page, everything else "
                 "opens a raw terminal like netcat.",
            font=("Consolas", 10), text_color="#9aa4ad", wraplength=820, justify="left").grid(
    row=1, column=0, columnspan=3, padx=12, pady=(0, 8), sticky="w")
ct.CTkLabel(net_connect_frame, text="Target:", font=("Arial", 12, "bold")).grid(
    row=2, column=0, padx=(12, 6), pady=6, sticky="w")
net_connect_menu = ct.CTkOptionMenu(net_connect_frame, values=["Run a scan first"], width=360, state="disabled")
net_connect_menu.grid(row=2, column=1, padx=6, pady=6, sticky="ew")
net_connect_button = ct.CTkButton(net_connect_frame, text="Connect", width=110, command=net_connect_login)
net_connect_button.grid(row=2, column=2, padx=6, pady=6)
ct.CTkLabel(net_connect_frame, text="Username:", font=("Arial", 12, "bold")).grid(
    row=3, column=0, padx=(12, 6), pady=6, sticky="w")
net_connect_user_entry = ct.CTkEntry(net_connect_frame, placeholder_text="leave blank for anonymous / no auth")
net_connect_user_entry.grid(row=3, column=1, padx=6, pady=6, sticky="ew")
net_disconnect_button = ct.CTkButton(net_connect_frame, text="Disconnect", width=110, state="disabled",
                                     fg_color="#8e2f2f", hover_color="#6e2424", command=net_disconnect)
net_disconnect_button.grid(row=3, column=2, padx=6, pady=6)
ct.CTkLabel(net_connect_frame, text="Password:", font=("Arial", 12, "bold")).grid(
    row=4, column=0, padx=(12, 6), pady=6, sticky="w")
net_connect_pass_entry = ct.CTkEntry(net_connect_frame, show="*", placeholder_text="leave blank if not needed")
net_connect_pass_entry.grid(row=4, column=1, padx=6, pady=6, sticky="ew")
net_connect_status = ct.CTkLabel(net_connect_frame, text="Run a scan with service ports to populate this list.",
                                 font=("Consolas", 10), text_color="#9aa4ad")
net_connect_status.grid(row=5, column=0, columnspan=3, padx=12, pady=(0, 10), sticky="w")

net_console_box = ct.CTkTextbox(net_connect_frame, height=260, font=("Consolas", 11), fg_color="#0f141a", text_color="#dcdde1")
net_console_box.grid(row=6, column=0, columnspan=3, padx=12, pady=(0, 8), sticky="ew")
net_console_box.insert("1.0", "Not connected. Pick a result above and press Connect.\n")
net_console_entry = ct.CTkEntry(net_connect_frame, placeholder_text="Type a command and press Enter…", state="disabled")
net_console_entry.grid(row=7, column=0, columnspan=2, padx=(12, 6), pady=(0, 12), sticky="ew")
net_console_entry.bind("<Return>", net_console_send)
net_console_send_button = ct.CTkButton(net_connect_frame, text="Send", width=110, state="disabled", command=net_console_send)
net_console_send_button.grid(row=7, column=2, padx=6, pady=(0, 12))

net_guide_frame = ct.CTkFrame(
    net_scroll,
    fg_color=("#f0f1f4", "#1f242d")
)
net_guide_frame.grid(
    row=0, column=1,
    padx=15, pady=10,
    sticky="nsew"
)

# Current local/private and internet-visible public IP addresses for Net Recon.
# Private IP detection is local; public IP detection asks api.ipify.org and can
# reflect the user's NAT gateway or VPN rather than a directly assigned host IP.
def _detect_private_ipv4():
    candidates = []
    try:
        # UDP connect selects the address used by the default route without sending payload data.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _probe_sock:
            _probe_sock.connect(("1.1.1.1", 80))
            candidates.append(_probe_sock.getsockname()[0])
    except Exception:
        pass
    try:
        for _info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET, socket.SOCK_DGRAM):
            candidates.append(_info[4][0])
    except Exception:
        pass
    seen_candidates = set()
    for _candidate in candidates:
        if not _candidate or _candidate in seen_candidates:
            continue
        seen_candidates.add(_candidate)
        try:
            _addr = ipaddress.ip_address(_candidate)
            if (isinstance(_addr, ipaddress.IPv4Address) and _addr.is_private
                    and not _addr.is_loopback and not _addr.is_link_local):
                return str(_addr)
        except ValueError:
            continue
    return "Not detected"

def _detect_public_ip():
    try:
        _request = urllib.request.Request(
            "https://api.ipify.org",
            headers={"User-Agent": "SAILFISH-NetRecon/1.0"}
        )
        with urllib.request.urlopen(_request, timeout=6) as _response:
            _value = _response.read(128).decode("ascii", errors="ignore").strip()
        _parsed = ipaddress.ip_address(_value)
        if not (_parsed.is_loopback or _parsed.is_unspecified or _parsed.is_multicast):
            return str(_parsed)
    except Exception:
        pass
    return "Unavailable (offline/API blocked)"

def _set_readonly_ip_entry(_entry, _value):
    _entry.configure(state="normal")
    _entry.delete(0, "end")
    _entry.insert(0, _value)
    _entry.configure(state="disabled")

def refresh_network_ip_info():
    """Refresh the local address and the public egress address without blocking the GUI."""
    try:
        ip_refresh_button.configure(state="disabled", text="Checking…")
    except Exception:
        pass
    def _worker():
        _private = _detect_private_ipv4()
        _public = _detect_public_ip()
        def _render(_private=_private, _public=_public):
            _set_readonly_ip_entry(private_ip_entry, _private)
            _set_readonly_ip_entry(public_ip_entry, _public)
            try:
                ip_refresh_button.configure(state="normal", text="Refresh")
            except Exception:
                pass
        _schedule_ui(_render)
    threading.Thread(target=_worker, name="SAILFISH-IP-Info", daemon=True).start()

def copy_network_ip(_entry, _kind):
    _value = _entry.get().strip()
    if not _value or _value in {"Detecting…", "Checking internet…", "Not detected", "Unavailable (offline/API blocked)"}:
        return
    try:
        gui_init.clipboard_clear()
        gui_init.clipboard_append(_value)
        gui_init.update_idletasks()
        net_status_label.configure(text=f"● {_kind.upper()} IP COPIED", text_color="#22c55e")
    except Exception as _exc:
        net_status_label.configure(text="● CLIPBOARD UNAVAILABLE", text_color="#d97706")

def use_private_ip_as_net_recon_target():
    _value = private_ip_entry.get().strip()
    try:
        _parsed = ipaddress.ip_address(_value)
        if not isinstance(_parsed, ipaddress.IPv4Address) or not _parsed.is_private:
            raise ValueError("not a private IPv4 address")
    except ValueError:
        net_status_label.configure(text="● NO PRIVATE IP", text_color="#d97706")
        return
    ip_entry.delete(0, "end")
    ip_entry.insert(0, _value)
    net_status_label.configure(text="● LOCAL IP SELECTED", text_color="#22c55e")

ip_info_frame = ct.CTkFrame(net_guide_frame, fg_color=("#f0f1f4", "#14181f"), corner_radius=8)
ip_info_frame.pack(fill="x", padx=10, pady=(0, 10))
ip_info_frame.grid_columnconfigure(1, weight=1)
ct.CTkLabel(
    ip_info_frame, text="CURRENT NETWORK ADDRESSES",
    font=("Arial", 12, "bold"), text_color="#22c55e"
).grid(row=0, column=0, columnspan=2, padx=10, pady=(9, 5), sticky="w")
ip_refresh_button = ct.CTkButton(
    ip_info_frame, text="Refresh", width=78, command=refresh_network_ip_info
)
ip_refresh_button.grid(row=0, column=2, padx=(3, 8), pady=(7, 4), sticky="e")
ct.CTkLabel(ip_info_frame, text="Private IP:", font=("Arial", 11, "bold")).grid(
    row=1, column=0, padx=(10, 5), pady=4, sticky="w"
)
private_ip_entry = ct.CTkEntry(ip_info_frame, width=170, text_color="#e9f3ee")
private_ip_entry.grid(row=1, column=1, padx=(2, 3), pady=4, sticky="ew")
private_ip_entry.insert(0, "Detecting…")
private_ip_entry.configure(state="disabled")
ct.CTkButton(
    ip_info_frame, text="Copy", width=48,
    command=lambda: copy_network_ip(private_ip_entry, "private")
).grid(row=1, column=2, padx=(2, 8), pady=4)
ct.CTkLabel(ip_info_frame, text="Public IP:", font=("Arial", 11, "bold")).grid(
    row=2, column=0, padx=(10, 5), pady=4, sticky="w"
)
public_ip_entry = ct.CTkEntry(ip_info_frame, width=170, text_color="#e9f3ee")
public_ip_entry.grid(row=2, column=1, padx=(2, 3), pady=4, sticky="ew")
public_ip_entry.insert(0, "Checking internet…")
public_ip_entry.configure(state="disabled")
ct.CTkButton(
    ip_info_frame, text="Copy", width=48,
    command=lambda: copy_network_ip(public_ip_entry, "public")
).grid(row=2, column=2, padx=(2, 8), pady=4)
ct.CTkButton(
    ip_info_frame, text="Use private IP as target", width=180,
    command=use_private_ip_as_net_recon_target
).grid(row=3, column=0, columnspan=3, padx=8, pady=(5, 4), sticky="w")
ct.CTkLabel(
    ip_info_frame,
    text="Public IP is checked online and may reflect your VPN or NAT gateway.",
    font=("Consolas", 9), text_color="#9aa4ad", wraplength=320, justify="left"
).grid(row=4, column=0, columnspan=3, padx=10, pady=(0, 8), sticky="w")

ct.CTkLabel(
    net_guide_frame,
    text="📖 Net Recon — System Guide",
    font=("Arial", 14, "bold"),
    text_color="#3498db"
).pack(
    padx=15, pady=(15, 8),
    anchor="w"
)

net_guide_text = ct.CTkTextbox(
    net_guide_frame,
    width=350,
    height=840,
    fg_color="transparent",
    text_color="#dcdde1",
    font=("Consolas", 11)
)
net_guide_text.pack(
    padx=8, pady=8,
    fill="both", expand=True
)

gui_init.after(700, refresh_network_ip_info)

net_guide_text.insert(
    "1.0",
"""SAILFISH_OC-Rv1 — NET RECON GUIDE

1. TARGET / CIDR
   Enter a single host (192.168.1.20) or an authorized range (192.168.1.0/24).
   Start with 127.0.0.1 or a lab device when validating your setup.

2. SCAN PROFILE
   Fast Scan              Small port range for a quick overview.
   Common Services        Frequently used service ports; good starting point.
   Deep Scan              Broad port coverage plus optional deeper detection.
   All TCP + UDP          Broad TCP/UDP port coverage; can take longer.
   Comprehensive Network  Broad scan with service/OS/script options enabled.
   Host Discovery         Find responding hosts without a normal port sweep.
   Custom                 Use your own ports and discovery settings.
   Presets are starting values; the visible controls remain editable.

3. PORTS / TIMING / DETECTION
   Examples: 22,80,443  |  21-1024  |  1-65535
   T1 is slower; T3 is balanced; T4/T5 are more aggressive and may be noisy.
   Service/version, OS detection and NSE scripts can require extra privileges,
   take longer, and may be blocked by firewalls or remote-host settings.

4. MAP AND STOP
   Press Start Mapping. Results appear in the output area. Stop Mapping requests
   cancellation; some Nmap operations may finish their current call before exiting.
   Traceroute is independent of the selected scan profile.

CURRENT NETWORK ADDRESSES
   Private IP is detected locally. Public IP is looked up online and may be the
   address of your NAT gateway or VPN. Public lookup needs internet access.
   Use private IP as target only when that address is a valid target on your LAN.

PROTOCOL CONSOLE
   Run a scan with service ports, choose a discovered service, then Connect.
   Authentication depends on the service. Disconnect when finished.

Only scan, connect to, and administer systems you own or are authorized to test.
""")
net_guide_text.configure(state="disabled")


# ---------------- QUICK PULSE — single-packet tester ----------------
def _pkt_ui(msg):
    def update():
        with _lb_unlocked(pkt_test_output):
            pkt_test_output.insert("end", msg)
            _trim_console(pkt_test_output)
            pkt_test_output.see("end")
    try:
        _schedule_ui(update)
    except Exception:
        pass


def _send_custom_packet_elevated(params):
    """Re-run a single packet send as a privileged subprocess. This is the only
    option for raw-socket operations (unlike nmap/tshark, Scapy sends happen
    in-process, and a process can't retroactively gain root/CAP_NET_RAW partway
    through — it has to be a fresh, elevated process from the start). Uses the
    same cached sudo/askpass session as every other privileged operation in the
    app, so this doesn't prompt again if the user already unlocked it elsewhere —
    and works the same way on any distro, since it only depends on sudo existing,
    not on distro-specific capability tools like setcap."""
    mode = _sudo_ensure_ready()
    if mode == "unavailable":
        return None, "No administrator privileges available (no sudo/pkexec, and not running as root)."
    if getattr(sys, "frozen", False):
        # A PyInstaller executable is not a normal Python interpreter: `-c` would
        # start the full GUI again. Use the early, headless dispatcher at file top.
        helper_command = [sys.executable, "--sailfish-packet-helper"]
    else:
        helper_command = [sys.executable, "-c", _PKT_SEND_HELPER]
    cmd = _privileged_command(helper_command)
    try:
        try:
            count_for_timeout = max(1, int(params.get("count", 1)))
        except (TypeError, ValueError):
            count_for_timeout = 1
        timeout_seconds = min(1800, max(30, 15 + count_for_timeout * 3))
        proc = subprocess.run(
            cmd, input=json.dumps(params), capture_output=True, text=True, timeout=timeout_seconds
        )
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])["responses"], None
    except Exception as exc:
        return None, f"Could not parse helper output ({type(exc).__name__}: {exc}): {proc.stdout!r}"


def send_custom_packet():
    """Build and send a custom packet using Scapy. Output shown in pkt_test_output."""
    if not SCAPY_AVAILABLE:
        _pkt_ui("[ERROR] Scapy is not installed.\nRun:  pip install scapy\nOn Windows also install Npcap from https://npcap.com\n")
        return
    ptype  = pkt_type_menu.get().strip()
    dst_ip = pkt_dst_ip_entry.get().strip()
    src_ip = pkt_src_ip_entry.get().strip()
    dst_port_s = pkt_dst_port_entry.get().strip()
    src_port_s = pkt_src_port_entry.get().strip()
    iface  = pkt_iface_entry.get().strip() or None
    payload_s = pkt_payload_entry.get().strip()
    count_s = pkt_count_entry.get().strip()
    dst_mac = pkt_dst_mac_entry.get().strip() if "pkt_dst_mac_entry" in globals() else ""
    try:
        count = max(1, int(count_s)) if count_s else 1
    except ValueError:
        count = 1
    try:
        dst_port = int(dst_port_s) if dst_port_s else 80
        src_port = int(src_port_s) if src_port_s else 12345
    except ValueError:
        _pkt_ui("[ERROR] Ports must be integers.\n"); return
    if dst_mac and not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", dst_mac):
        _pkt_ui("[ERROR] Dst MAC must look like aa:bb:cc:dd:ee:ff (or leave blank for broadcast).\n")
        return
    eth_dst = dst_mac or "ff:ff:ff:ff:ff:ff"

    def worker():
        try:
            _pkt_ui(f"\n[SEND] Type={ptype}  dst={dst_ip}  dst_mac={eth_dst}  count={count}\n")
            payload_bytes = payload_s.encode() if payload_s else b""
            responses = []

            # sr()/sr1() (used below for ICMP/TCP/UDP/DNS) route using Scapy's OWN routing
            # table, NOT the iface= kwarg passed to them — that's a silent no-op for L3
            # sends (exactly what the "'iface' has no effect on L3 I/O sr()" warning means).
            if iface and SCAPY_AVAILABLE:
                try:
                    scapy_core.conf.iface = iface
                except Exception:
                    pass

            for i in range(count):
                if ptype == "ARP":
                    pkt = scapy_core.Ether(dst=eth_dst) / scapy_core.ARP(pdst=dst_ip)
                    ans, _ = scapy_core.srp(pkt, timeout=2, iface=iface, verbose=False)
                    for _, r in ans:
                        responses.append(f"  ARP reply from {r[scapy_core.ARP].psrc}  MAC={r[scapy_core.Ether].src}")
                elif ptype == "ICMP (Ping)":
                    pkt = scapy_core.IP(dst=dst_ip, src=src_ip or None) / scapy_core.ICMP()
                    if payload_bytes: pkt = pkt / scapy_core.Raw(load=payload_bytes)
                    ans, _ = scapy_core.sr(pkt, timeout=2, verbose=False)
                    for _, r in ans:
                        responses.append(f"  Reply from {r[scapy_core.IP].src}  type={r[scapy_core.ICMP].type}")
                elif ptype == "TCP SYN":
                    pkt = scapy_core.IP(dst=dst_ip, src=src_ip or None) / scapy_core.TCP(sport=src_port, dport=dst_port, flags="S")
                    ans, _ = scapy_core.sr(pkt, timeout=2, verbose=False)
                    for _, r in ans:
                        flags = r[scapy_core.TCP].flags if scapy_core.TCP in r else "?"
                        responses.append(f"  Reply from {r[scapy_core.IP].src}:{r[scapy_core.TCP].sport}  flags={flags}")
                elif ptype == "UDP":
                    pkt = scapy_core.IP(dst=dst_ip, src=src_ip or None) / scapy_core.UDP(sport=src_port, dport=dst_port)
                    if payload_bytes: pkt = pkt / scapy_core.Raw(load=payload_bytes)
                    ans, _ = scapy_core.sr(pkt, timeout=2, verbose=False)
                    for _, r in ans:
                        responses.append(f"  Reply from {r[scapy_core.IP].src}")
                elif ptype == "Raw Ethernet":
                    pkt = scapy_core.Ether(dst=eth_dst) / scapy_core.Raw(load=payload_bytes or b"SAILFISH")
                    scapy_core.sendp(pkt, iface=iface, verbose=False)
                    responses.append("  Raw Ethernet frame sent (no reply expected for broadcast).")
                elif ptype == "DNS Query":
                    qname = payload_s or "example.com"
                    pkt = scapy_core.IP(dst=dst_ip or "8.8.8.8") / scapy_core.UDP(dport=53) / scapy_core.DNS(rd=1, qd=scapy_core.DNSQR(qname=qname))
                    ans, _ = scapy_core.sr(pkt, timeout=3, verbose=False)
                    for _, r in ans:
                        if scapy_core.DNS in r and r[scapy_core.DNS].an:
                            responses.append(f"  DNS answer: {r[scapy_core.DNS].an.rdata}")
                        else:
                            responses.append("  DNS: no answer section.")

                if i > 0:
                    time.sleep(0.05)

            if responses:
                _pkt_ui("[RESPONSES]\n" + "\n".join(responses) + "\n")
            else:
                _pkt_ui("[INFO] No replies received (host may be down, filtered, or no IP set).\n")
            _pkt_ui("[DONE]\n")
        except PermissionError:
            _pkt_ui("[INFO] Raw socket access needs elevated privileges — retrying with administrator rights...\n")
            elevated_responses, elevated_error = _send_custom_packet_elevated({
                "ptype": ptype, "dst_ip": dst_ip, "src_ip": src_ip,
                "dst_port": dst_port, "src_port": src_port, "iface": iface,
                "payload": payload_s, "eth_dst": eth_dst, "count": count,
            })
            if elevated_error:
                _pkt_ui(
                    f"[ERROR] Still could not send: {elevated_error}\n"
                    "[FIX] Make sure sudo is installed and this user can use it "
                    "(a member of the sudo/wheel group), or run SAILFISH as root.\n"
                )
            elif elevated_responses:
                _pkt_ui("[RESPONSES]\n" + "\n".join(elevated_responses) + "\n[DONE]\n")
            else:
                _pkt_ui("[INFO] No replies received (host may be down, filtered, or no IP set).\n[DONE]\n")
        except Exception as exc:
            _pkt_ui(f"[ERROR] {type(exc).__name__}: {exc}\n")

    threading.Thread(target=worker, name="SAILFISH-CustomPacket", daemon=True).start()


def clear_pkt_output():
    try:
        pkt_test_output.delete("1.0", "end")
    except Exception:
        pass


pulse_card = ct.CTkFrame(net_scroll, fg_color=("#f0f1f4", "#1b2027"), corner_radius=10)
pulse_card.grid(row=1, column=0, columnspan=2, sticky="ew", padx=4, pady=(8, 10))
pulse_card.grid_columnconfigure(0, weight=1)
pulse_inner = ct.CTkFrame(pulse_card, fg_color="transparent")
pulse_inner.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 12))
ct.CTkLabel(pulse_card, text="QUICK PULSE — SINGLE PACKET TESTER", font=("Arial", 15, "bold"),
            text_color="#16a085").grid(row=0, column=0, padx=14, pady=(12, 6), sticky="w")
for c in range(8):
    pulse_inner.grid_columnconfigure(c, weight=1 if c in (1, 3, 5, 7) else 0)
ct.CTkLabel(pulse_inner, text="Packet type:", font=("Arial", 12, "bold")).grid(row=0, column=0, padx=8, pady=7, sticky="w")
pkt_type_menu = ct.CTkOptionMenu(pulse_inner, values=["ARP", "ICMP (Ping)", "TCP SYN", "UDP", "Raw Ethernet", "DNS Query"], width=160)
pkt_type_menu.grid(row=0, column=1, padx=8, pady=7, sticky="w"); pkt_type_menu.set("ICMP (Ping)")
ct.CTkLabel(pulse_inner, text="Dst IP:", font=("Arial", 12, "bold")).grid(row=0, column=2, padx=8, pady=7, sticky="w")
pkt_dst_ip_entry = ct.CTkEntry(pulse_inner, width=160); pkt_dst_ip_entry.grid(row=0, column=3, padx=8, pady=7, sticky="ew"); pkt_dst_ip_entry.insert(0, "127.0.0.1")
ct.CTkLabel(pulse_inner, text="Src IP:", font=("Arial", 12, "bold")).grid(row=0, column=4, padx=8, pady=7, sticky="w")
pkt_src_ip_entry = ct.CTkEntry(pulse_inner, width=160); pkt_src_ip_entry.grid(row=0, column=5, padx=8, pady=7, sticky="ew")
ct.CTkLabel(pulse_inner, text="Count:", font=("Arial", 12, "bold")).grid(row=0, column=6, padx=8, pady=7, sticky="w")
pkt_count_entry = ct.CTkEntry(pulse_inner, width=70); pkt_count_entry.grid(row=0, column=7, padx=8, pady=7, sticky="w"); pkt_count_entry.insert(0, "1")
ct.CTkLabel(pulse_inner, text="Dst Port:", font=("Arial", 12, "bold")).grid(row=1, column=0, padx=8, pady=7, sticky="w")
pkt_dst_port_entry = ct.CTkEntry(pulse_inner, width=90); pkt_dst_port_entry.grid(row=1, column=1, padx=8, pady=7, sticky="w"); pkt_dst_port_entry.insert(0, "80")
ct.CTkLabel(pulse_inner, text="Src Port:", font=("Arial", 12, "bold")).grid(row=1, column=2, padx=8, pady=7, sticky="w")
pkt_src_port_entry = ct.CTkEntry(pulse_inner, width=90); pkt_src_port_entry.grid(row=1, column=3, padx=8, pady=7, sticky="w"); pkt_src_port_entry.insert(0, "12345")
ct.CTkLabel(pulse_inner, text="Interface:", font=("Arial", 12, "bold")).grid(row=1, column=4, padx=8, pady=7, sticky="w")
pkt_iface_entry = ct.CTkEntry(pulse_inner, width=140, placeholder_text="optional"); pkt_iface_entry.grid(row=1, column=5, padx=8, pady=7, sticky="ew")
ct.CTkLabel(pulse_inner, text="Dst MAC:", font=("Arial", 12, "bold")).grid(row=1, column=6, padx=8, pady=7, sticky="w")
pkt_dst_mac_entry = ct.CTkEntry(pulse_inner, width=150, placeholder_text="optional"); pkt_dst_mac_entry.grid(row=1, column=7, padx=8, pady=7, sticky="ew")
ct.CTkLabel(pulse_inner, text="Payload / Domain:", font=("Arial", 12, "bold")).grid(row=2, column=0, padx=8, pady=7, sticky="w")
pkt_payload_entry = ct.CTkEntry(pulse_inner, width=700, placeholder_text="optional"); pkt_payload_entry.grid(row=2, column=1, columnspan=7, padx=8, pady=7, sticky="ew")
pkt_btn_row = ct.CTkFrame(pulse_inner, fg_color="transparent"); pkt_btn_row.grid(row=3, column=0, columnspan=8, sticky="w", pady=(5, 6))
ct.CTkButton(pkt_btn_row, text="⚡ Send Packet", command=send_custom_packet, width=145, fg_color="#16a085", hover_color="#13866f").pack(side="left", padx=4)
ct.CTkButton(pkt_btn_row, text="Clear", command=clear_pkt_output, width=90, fg_color="#555", hover_color="#444").pack(side="left", padx=4)
ct.CTkLabel(pkt_btn_row, text="Uses Scapy. Run only against systems/networks you are authorized to test.", font=("Consolas", 10), text_color="#9aa4ad").pack(side="left", padx=12)
pkt_test_output = ct.CTkTextbox(pulse_inner, height=260, font=("Consolas", 11), fg_color="#14181f", text_color="#dcdde1")
pkt_test_output.grid(row=4, column=0, columnspan=8, padx=4, pady=6, sticky="ew")
pkt_test_output.insert("1.0", "[READY] Configure a test packet and click Send Packet.\n")


# ---------------- PACKET ENGINEERING SSH ACCESS ----------------
packet_ssh_client = None
packet_ssh_host_process = None
packet_ssh_host_config_dir = None
packet_ssh_host_key_path = None

# PRIMARY SSH = the multi-device SSH system. No separate SSH device pool.
packet_ssh_device_rows = []
packet_ssh_sessions = {}
packet_ssh_selected_index = 1


def _packet_ssh_ui(message, clear=False):
    def update():
        target = globals().get("packet_ssh_output_box")
        if target is None:
            return
        try:
            with _lb_unlocked(target):
                if clear:
                    target.delete("1.0", "end")
                target.insert("end", message)
                _trim_console(target)
                target.see("end")
        except Exception:
            pass
    _schedule_ui(update)


def _packet_ssh_set_status(index, text, color="#9aa4ad"):
    rows=list(globals().get("packet_ssh_device_rows", []))
    if 1 <= index <= len(rows):
        label=rows[index-1].get("status")
        if label is not None:
            _schedule_ui(lambda l=label,t=text,c=color:l.configure(text=t,text_color=c))


def _packet_ssh_profile_from_row(row):
    def getv(name, default=""):
        w=row.get(name)
        if w is None: return default
        try: return w.get().strip()
        except Exception: return default
    return {
        "host": getv("host"),
        "port": getv("port","22") or "22",
        "user": getv("user"),
        "password": getv("password"),
        "key": getv("key").strip('"').strip("'"),
        "passphrase": getv("passphrase"),
        "bind": getv("bind","0.0.0.0") or "0.0.0.0",
    }


def _primary_ssh_profile_values(index=None):
    try:
        idx=int(index if index is not None else packet_ssh_selected_index)
    except Exception:
        idx=1
    rows=list(globals().get("packet_ssh_device_rows", []))
    if idx<1 or idx>len(rows):
        return {"host":"","port":"22","user":"","password":"","key":"","passphrase":"","bind":"0.0.0.0","index":idx}
    profile=_packet_ssh_profile_from_row(rows[idx-1])
    profile["index"]=idx
    return profile


def _packet_ssh_profile_values():
    return _primary_ssh_profile_values(packet_ssh_selected_index)


def _packet_ssh_selected_index():
    try: return max(1,int(packet_ssh_selected_index))
    except Exception: return 1


def _packet_ssh_selected_session():
    return packet_ssh_sessions.get(_packet_ssh_selected_index())


def _packet_ssh_set_selected_aliases():
    global packet_ssh_client, packet_ssh_shell, packet_ssh_shell_reader, packet_ssh_shell_stop
    s=_packet_ssh_selected_session()
    packet_ssh_client=s.get("client") if s else None
    packet_ssh_shell=s.get("shell") if s else None
    packet_ssh_shell_reader=s.get("reader") if s else None
    packet_ssh_shell_stop=s.get("stop") if s else None


def _ssh_socket_preflight(host, port):
    """Perform a plain TCP reachability check before invoking Paramiko."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    try:
        sock.connect((host, int(port)))
        return True, "TCP connection established"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _packet_ssh_transport_connect(profile):
    if not PARAMIKO_AVAILABLE:
        raise RuntimeError("Paramiko is unavailable. SAILFISH attempts to install it automatically; restart after bootstrap if necessary.")
    host,user=profile.get("host",""),profile.get("user","")
    if not host or not user:
        raise ValueError("SSH host/IP and username are required.")
    port=_valid_local_port(profile.get("port","22"),22)
    client=paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs={"hostname":host,"port":port,"username":user,"timeout":10,"banner_timeout":10,"auth_timeout":10,
            "allow_agent":True,"look_for_keys":True}
    if profile.get("password"):
        kwargs["password"]=profile["password"]
    elif profile.get("key"):
        key=os.path.expanduser(profile["key"])
        if not os.path.isfile(key):
            raise ValueError(f"SSH private-key path does not exist: {key}")
        kwargs["key_filename"]=key
        if profile.get("passphrase"):
            kwargs["passphrase"]=profile["passphrase"]
    client.connect(**kwargs)
    transport=client.get_transport()
    if transport is None or not transport.is_active():
        client.close()
        raise RuntimeError("SSH transport did not become active.")
    return client


def _packet_ssh_update_status():
    def update():
        target=globals().get("packet_ssh_status_label")
        if target is None: return
        active=0
        for s in list(packet_ssh_sessions.values()):
            try:
                c=s.get("client")
                if c is not None and c.get_transport() is not None and c.get_transport().is_active():
                    active+=1
            except Exception:
                pass
        hp=globals().get("packet_ssh_host_process")
        host_ok=bool(hp is not None and hp.poll() is None)
        target.configure(
            text=f"{'●' if active else '○'} SSH devices: {active} connected  |  "
                 f"{'●' if host_ok else '○'} SSH host: {'running' if host_ok else 'stopped'}",
            text_color="#27ae60" if active or host_ok else "#9aa4ad")
    _schedule_ui(update)


def _packet_ssh_render_selected_device():
    idx=_packet_ssh_selected_index()
    profile=_primary_ssh_profile_values(idx)
    s=packet_ssh_sessions.get(idx)
    msg=(f"=== PRIMARY SSH DEVICE {idx} ===\n"
         f"[TARGET] {profile.get('user','')}@{profile.get('host','')}:{profile.get('port','22')}\n"
         f"[STATUS] {'CONNECTED — persistent SSH transport + PTY' if s else 'NOT CONNECTED'}\n\n")
    if s:
        msg+=s.get("history","")[-50000:]
    _packet_ssh_ui(msg,clear=True)


def packet_ssh_select_device(index):
    global packet_ssh_selected_index
    try: idx=int(index)
    except Exception: return
    if idx<1 or idx>len(packet_ssh_device_rows): return
    packet_ssh_selected_index=idx
    try: packet_ssh_selected_device_menu.set(str(idx))
    except Exception: pass
    _packet_ssh_set_selected_aliases()
    _packet_ssh_render_selected_device()
    _packet_ssh_update_status()


# Strips terminal control sequences (color codes, cursor moves, the "\x1b[6n" cursor-
# position request some prompts send) before text reaches the UI — CTkTextbox has no
# terminal emulator behind it, so these showed up as raw "[1;34m"-style garbage instead
# of being interpreted as colors, which is what made SSH output hard to read.
_SSH_ANSI_RE = re.compile(
    r'\x1b\[[0-?]*[ -/]*[@-~]'        # CSI sequences: colors, cursor movement, DSR, etc.
    r'|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)'  # OSC sequences (e.g. window title)
    r'|\x1b[@-Z\\-_]'                 # other short escape sequences
)


def _ssh_strip_ansi(text):
    try:
        return _SSH_ANSI_RE.sub('', text)
    except Exception:
        return text


def _packet_ssh_remember_history(index, text):
    s=packet_ssh_sessions.get(index)
    if s is None or not text: return
    text=_ssh_strip_ansi(text)
    if not text: return
    s["history"]=(s.get("history","")+text)[-50000:]
    if index==_packet_ssh_selected_index():
        _packet_ssh_ui(text)


def _packet_ssh_shell_reader_loop(index, channel, stop_event):
    try:
        while not stop_event.is_set() and not channel.closed:
            try:
                if channel.recv_ready():
                    data=channel.recv(8192)
                    if not data: break
                    _packet_ssh_remember_history(index,data.decode("utf-8",errors="replace"))
                elif channel.recv_stderr_ready():
                    data=channel.recv_stderr(8192)
                    if data: _packet_ssh_remember_history(index,data.decode("utf-8",errors="replace"))
                else:
                    time.sleep(0.03)
            except Exception as exc:
                if not stop_event.is_set():
                    _packet_ssh_remember_history(index,f"\n[SSH {index} SHELL ERROR] {type(exc).__name__}: {exc}\n")
                break
    finally:
        s=packet_ssh_sessions.get(index)
        if s is not None and s.get("shell") is channel:
            _packet_ssh_remember_history(index,f"\n[SSH {index}] Remote shell ended.\n")
            _packet_ssh_set_status(index,"○ CLOSED","#e67e22")
            _packet_ssh_update_status()


def _packet_ssh_start_shell(index, client):
    shell=client.invoke_shell(term="xterm-256color",width=140,height=42)
    shell.settimeout(0.25)
    stop=threading.Event()
    session={"client":client,"shell":shell,"stop":stop,"reader":None,"history":"","profile":_primary_ssh_profile_values(index)}
    packet_ssh_sessions[index]=session
    reader=threading.Thread(target=_packet_ssh_shell_reader_loop,args=(index,shell,stop),
                            name=f"SAILFISH-SSHDevice-{index}",daemon=True)
    session["reader"]=reader
    reader.start()
    time.sleep(0.25)
    try:
        while shell.recv_ready():
            data=shell.recv(8192)
            if data: session["history"]+=_ssh_strip_ansi(data.decode("utf-8",errors="replace"))
        session["history"]=session["history"][-50000:]
    except Exception:
        pass
    _packet_ssh_set_selected_aliases()
    return session


def packet_ssh_test_connection(index=None):
    idx = _packet_ssh_selected_index() if index is None else int(index)
    profile = _primary_ssh_profile_values(idx)

    def worker():
        client = None
        host = profile.get("host", "")
        port = _valid_local_port(profile.get("port", "22"), 22)
        try:
            _packet_ssh_ui(
                f"=== SSH TEST — DEVICE {idx} ===\n"
                f"[TARGET] {profile.get('user','')}@{host}:{port}\n"
                "[1/2] Checking TCP reachability...\n",
                clear=True
            )
            reachable, detail = _ssh_socket_preflight(host, port)
            if not reachable:
                _packet_ssh_ui(
                    f"[ERROR] TCP connection to {host}:{port} failed before SSH authentication.\n"
                    f"[DETAIL] {detail}\n"
                    "[INFO] This means Paramiko cannot reach an SSH service at that address from the SAILFISH host.\n"
                    f"[CHECK] On SAILFISH's host, run: nc -vz {host} {port}\n"
                )
                return

            _packet_ssh_ui("[2/2] Performing SSH authentication + command test...\n")
            client = _packet_ssh_transport_connect(profile)
            _, stdout, stderr = client.exec_command(
                "printf 'SAILFISH_SSH_OK\\n'; uname -s 2>/dev/null",
                timeout=10
            )
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            stderr_block = ("[STDERR]\n" + err) if err else ""
            _packet_ssh_ui(
                f"[SUCCESS] SSH authentication and command execution succeeded.\n"
                f"[TARGET] {profile['user']}@{host}:{port}\n"
                f"[TCP] {detail}\n"
                f"{out}"
                f"{stderr_block}\n"
            )
        except Exception as exc:
            _packet_ssh_ui(f"[ERROR] SSH Device {idx} test failed: {type(exc).__name__}: {exc}\n")
            hint = _ssh_connect_failure_hint(exc, host, port)
            if hint:
                _packet_ssh_ui(hint)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    threading.Thread(target=worker, name=f"SAILFISH-PacketSSHTest-{idx}", daemon=True).start()


def packet_ssh_test_all():
    for idx in range(1,len(packet_ssh_device_rows)+1):
        packet_ssh_test_connection(idx)


def packet_ssh_connect(index=None):
    global packet_ssh_selected_index
    idx=_packet_ssh_selected_index() if index is None else int(index)
    if idx<1 or idx>len(packet_ssh_device_rows): return
    packet_ssh_selected_index=idx
    profile=_primary_ssh_profile_values(idx)

    def worker():
        existing=packet_ssh_sessions.get(idx)
        try:
            if existing is not None:
                c=existing.get("client")
                if c is not None and c.get_transport() is not None and c.get_transport().is_active():
                    packet_ssh_select_device(idx)
                    _packet_ssh_ui(f"[INFO] SSH Device {idx} is already connected.\n")
                    return
            if existing is not None:
                packet_ssh_disconnect(idx,announce=False)

            _packet_ssh_set_status(idx,"◐ CONNECTING","#e67e22")
            _packet_ssh_ui(
                f"=== SSH DEVICE {idx} ===\n[INFO] Connecting to {profile.get('user','')}@{profile.get('host','')}:{profile.get('port','22')}...\n",
                clear=True)
            client=_packet_ssh_transport_connect(profile)
            _packet_ssh_start_shell(idx,client)
            packet_ssh_select_device(idx)
            _packet_ssh_set_status(idx,"● CONNECTED","#27ae60")
            _packet_ssh_ui("[SHELL] Persistent PTY session is active.\n[INFO] Other SSH devices remain connected concurrently.\n\n")
        except Exception as exc:
            packet_ssh_sessions.pop(idx,None)
            _packet_ssh_set_status(idx,"○ FAILED","#e74c3c")
            _packet_ssh_ui(f"[ERROR] SSH Device {idx} connect failed: {type(exc).__name__}: {exc}\n")
            hint = _ssh_connect_failure_hint(exc, profile.get("host"), profile.get("port", "22"))
            if hint:
                _packet_ssh_ui(hint)
        finally:
            _packet_ssh_set_selected_aliases()
            _packet_ssh_update_status()
    threading.Thread(target=worker,name=f"SAILFISH-PacketSSHConnect-{idx}",daemon=True).start()


def packet_ssh_connect_all():
    rows=list(packet_ssh_device_rows)
    if not rows:
        _packet_ssh_ui("[ERROR] No SSH devices are configured.\n",clear=True); return
    _packet_ssh_ui(f"[INFO] Connecting to {len(rows)} SSH device(s) concurrently...\n",clear=True)
    for idx in range(1,len(rows)+1):
        packet_ssh_connect(idx)


def packet_ssh_disconnect(index=None,announce=True):
    idx=_packet_ssh_selected_index() if index is None else int(index)
    s=packet_ssh_sessions.pop(idx,None)
    if s is not None:
        stop=s.get("stop"); shell=s.get("shell"); client=s.get("client")
        if stop is not None: stop.set()
        if shell is not None:
            try: shell.close()
            except Exception: pass
        if client is not None:
            try: client.close()
            except Exception: pass
        _packet_ssh_set_status(idx,"○ OFFLINE","#9aa4ad")
        if announce: _packet_ssh_ui(f"\n[INFO] SSH Device {idx} disconnected.\n")
    else:
        _packet_ssh_set_status(idx,"○ OFFLINE","#9aa4ad")
        if announce: _packet_ssh_ui(f"[INFO] SSH Device {idx} is not connected.\n")
    _packet_ssh_set_selected_aliases()
    _packet_ssh_update_status()


def packet_ssh_disconnect_all():
    indices=list(packet_ssh_sessions.keys())
    for idx in indices:
        packet_ssh_disconnect(idx,announce=False)
    _packet_ssh_ui(f"[INFO] Disconnected {len(indices)} SSH device session(s).\n")
    _packet_ssh_update_status()


def packet_ssh_send_command(event=None):
    idx=_packet_ssh_selected_index()
    s=packet_ssh_sessions.get(idx)
    shell=s.get("shell") if s else None
    entry=globals().get("packet_ssh_command_entry")
    if shell is None or shell.closed:
        _packet_ssh_ui(f"[ERROR] SSH Device {idx} is not connected. Connect it first.\n")
        return "break"
    try:
        command=entry.get() if entry is not None else ""
        shell.send(command+"\r")
        if entry is not None: entry.delete(0,"end")
    except Exception as exc:
        _packet_ssh_ui(f"[ERROR] Could not send command to SSH Device {idx}: {type(exc).__name__}: {exc}\n")
    return "break"


def packet_ssh_send_raw_text(event=None):
    return packet_ssh_send_command(event)


def packet_ssh_interrupt(event=None):
    idx=_packet_ssh_selected_index()
    s=packet_ssh_sessions.get(idx)
    shell=s.get("shell") if s else None
    if shell is None or shell.closed:
        _packet_ssh_ui(f"[INFO] SSH Device {idx} has no active PTY to interrupt.\n")
        return "break"
    try:
        shell.send("\x03")
        _packet_ssh_ui("^C\n")
    except Exception as exc:
        _packet_ssh_ui(f"[ERROR] Could not interrupt SSH Device {idx}: {type(exc).__name__}: {exc}\n")
    return "break"


def rebuild_primary_ssh_devices():
    global packet_ssh_device_rows, packet_ssh_selected_index
    frame=globals().get("packet_ssh_devices_frame")
    entry=globals().get("packet_ssh_device_count_entry")
    if frame is None or entry is None: return
    try: count=max(1,min(int(entry.get().strip() or "1"),256))
    except ValueError: count=1

    existing={}
    for row in list(packet_ssh_device_rows):
        try: existing[row["index"]]=_packet_ssh_profile_from_row(row)
        except Exception: pass

    for idx in list(packet_ssh_sessions.keys()):
        if idx>count: packet_ssh_disconnect(idx,announce=False)

    for child in frame.winfo_children(): child.destroy()
    packet_ssh_device_rows=[]

    for i in range(1,count+1):
        card=ct.CTkFrame(frame,fg_color=("#eceef2", "#1f2630"),corner_radius=8)
        card.grid(row=i-1,column=0,sticky="ew",padx=6,pady=5)
        for c in (1,3,5,7): card.grid_columnconfigure(c,weight=1)
        ct.CTkLabel(card,text=f"SSH DEVICE {i}",font=("Arial",13,"bold"),text_color="#16a085").grid(
            row=0,column=0,columnspan=8,padx=10,pady=(8,4),sticky="w")
        fields={}
        ct.CTkLabel(card,text="Host / IP:",font=("Arial",11,"bold")).grid(row=1,column=0,padx=7,pady=5,sticky="w")
        fields["host"]=ct.CTkEntry(card,placeholder_text="Remote VM/container IP"); fields["host"].grid(row=1,column=1,padx=7,pady=5,sticky="ew")
        ct.CTkLabel(card,text="Port:",font=("Arial",11,"bold")).grid(row=1,column=2,padx=7,pady=5,sticky="w")
        fields["port"]=ct.CTkEntry(card,width=75); fields["port"].grid(row=1,column=3,padx=7,pady=5,sticky="w"); fields["port"].insert(0,"22")
        ct.CTkLabel(card,text="Username:",font=("Arial",11,"bold")).grid(row=1,column=4,padx=7,pady=5,sticky="w")
        fields["user"]=ct.CTkEntry(card,placeholder_text="Linux user"); fields["user"].grid(row=1,column=5,padx=7,pady=5,sticky="ew")
        ct.CTkLabel(card,text="Password:",font=("Arial",11,"bold")).grid(row=1,column=6,padx=7,pady=5,sticky="w")
        fields["password"]=ct.CTkEntry(card,show="*",placeholder_text="optional"); fields["password"].grid(row=1,column=7,padx=7,pady=5,sticky="ew")
        ct.CTkLabel(card,text="Private key:",font=("Arial",11,"bold")).grid(row=2,column=0,padx=7,pady=5,sticky="w")
        fields["key"]=ct.CTkEntry(card,placeholder_text="optional ~/.ssh/id_ed25519"); fields["key"].grid(row=2,column=1,columnspan=3,padx=7,pady=5,sticky="ew")
        ct.CTkLabel(card,text="Key passphrase:",font=("Arial",11,"bold")).grid(row=2,column=4,padx=7,pady=5,sticky="w")
        fields["passphrase"]=ct.CTkEntry(card,show="*",placeholder_text="optional"); fields["passphrase"].grid(row=2,column=5,padx=7,pady=5,sticky="ew")
        status=ct.CTkLabel(card,text="○ OFFLINE",font=("Consolas",9,"bold"),text_color="#9aa4ad",width=100)
        status.grid(row=2,column=6,padx=4,pady=5,sticky="w")
        ct.CTkButton(card,text="Use Terminal",width=92,fg_color="#8e44ad",command=lambda n=i:packet_ssh_select_device(n)).grid(
            row=2,column=7,padx=3,pady=5,sticky="e")
        br=ct.CTkFrame(card,fg_color="transparent"); br.grid(row=3,column=0,columnspan=8,sticky="w",padx=5,pady=(1,7))
        ct.CTkButton(br,text="Test",width=70,command=lambda n=i:packet_ssh_test_connection(n)).pack(side="left",padx=3)
        ct.CTkButton(br,text="Connect",width=85,fg_color="#27ae60",command=lambda n=i:packet_ssh_connect(n)).pack(side="left",padx=3)
        ct.CTkButton(br,text="Disconnect",width=95,fg_color="#8e2f2f",command=lambda n=i:packet_ssh_disconnect(n)).pack(side="left",padx=3)

        prev=existing.get(i,{})
        for name,w in (("host",fields["host"]),("port",fields["port"]),("user",fields["user"]),
                       ("password",fields["password"]),("key",fields["key"]),("passphrase",fields["passphrase"])):
            value=prev.get(name,"")
            if name=="port" and not value: value="22"
            if value:
                w.delete(0,"end"); w.insert(0,value)
        packet_ssh_device_rows.append({"index":i,**fields,"status":status})

    packet_ssh_selected_index=min(max(1,packet_ssh_selected_index),count)
    try:
        packet_ssh_selected_device_menu.configure(values=[str(i) for i in range(1,count+1)])
        packet_ssh_selected_device_menu.set(str(packet_ssh_selected_index))
    except Exception:
        pass
    _packet_ssh_set_selected_aliases()
    _packet_ssh_update_status()


def _packet_ssh_find_executable(name):
    """Find OpenSSH tools even when a desktop launcher has a reduced PATH.

    In Debian-family desktop sessions, /usr/sbin may be omitted from PATH even
    though openssh-server is installed. The SSH Host mode creates its own
    temporary host key, so it only needs the sshd and ssh-keygen executables;
    it does not depend on the machine-wide /etc/ssh host keys.
    """
    found = shutil.which(name)
    if found:
        return found
    candidates = {
        "sshd": (
            "/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd",
            "/usr/local/sbin/sshd", "/usr/local/bin/sshd",
        ),
        "ssh-keygen": (
            "/usr/bin/ssh-keygen", "/bin/ssh-keygen",
            "/usr/local/bin/ssh-keygen", "/usr/local/openssh/bin/ssh-keygen",
        ),
    }.get(name, ())
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def packet_ssh_act_as_host():
    global packet_ssh_host_process, packet_ssh_host_config_dir, packet_ssh_host_key_path
    _packet_ssh_ui("[DIAGNOSTIC] SSH Host build: PATHFIX-R2\n")
    if packet_ssh_host_process is not None and packet_ssh_host_process.poll() is None:
        _packet_ssh_ui("[ERROR] SAILFISH is already acting as an SSH host. Stop the host first.\n"); return
    sshd = _packet_ssh_find_executable("sshd")
    ssh_keygen = _packet_ssh_find_executable("ssh-keygen")
    if not sshd or not ssh_keygen:
        _packet_ssh_ui(
            "[ERROR] SSH Host mode could not locate the OpenSSH server tools.\n"
            "[DIAGNOSTIC] sshd: " + (sshd or "not found") + " | ssh-keygen: " + (ssh_keygen or "not found") + "\n"
            "[FIX] On Debian/Ubuntu/Parrot, install openssh-server and openssh-client, then restart SAILFISH.\n"
        ); return
    try: port=_valid_local_port(packet_ssh_host_listen_port_entry.get().strip(),2222)
    except Exception as exc: _packet_ssh_ui(f"[ERROR] Invalid host listen port: {exc}\n"); return
    bind_addr = packet_ssh_bind_entry.get().strip() or "0.0.0.0"
    if bind_addr.lower() in {"localhost", "all", "*"}: bind_addr = "0.0.0.0"
    user=getpass.getuser(); ssh_home=os.path.join(os.path.expanduser("~"),".ssh"); authorized_keys=os.path.join(ssh_home,"authorized_keys")
    try:
        os.makedirs(ssh_home, mode=0o700, exist_ok=True)
        if not os.path.exists(authorized_keys):
            Path(authorized_keys).touch(mode=0o600, exist_ok=True)
    except Exception as exc:
        _packet_ssh_ui(f"[ERROR] Could not prepare ~/.ssh/authorized_keys: {type(exc).__name__}: {exc}\n"); return
    temp_dir=tempfile.mkdtemp(prefix="sailfish_packet_sshd_")
    host_key=os.path.join(temp_dir,"host_ed25519"); config_path=os.path.join(temp_dir,"sshd_config"); pid_path=os.path.join(temp_dir,"sshd.pid")
    proc=None
    try:
        kg=subprocess.run([ssh_keygen,"-q","-t","ed25519","-N","","-f",host_key],capture_output=True,text=True,timeout=20)
        if kg.returncode!=0: raise RuntimeError((kg.stderr or kg.stdout or "ssh-keygen failed").strip())
        config=(f"Port {port}\nListenAddress {bind_addr}\nHostKey {host_key}\nPidFile {pid_path}\nAuthorizedKeysFile {authorized_keys}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin prohibit-password\nAllowUsers {user}\nUsePAM no\nStrictModes no\nX11Forwarding no\nAllowTcpForwarding yes\nGatewayPorts no\nMaxSessions 256\nSubsystem sftp internal-sftp\nLogLevel VERBOSE\n")
        Path(config_path).write_text(config,encoding="utf-8")
        check=subprocess.run([sshd,"-t","-f",config_path],capture_output=True,text=True,timeout=20)
        if check.returncode!=0: raise RuntimeError((check.stderr or check.stdout or "sshd configuration validation failed").strip())
        proc=subprocess.Popen([sshd,"-D","-e","-f",config_path],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,start_new_session=True)
        time.sleep(0.8)
        if proc.poll() is not None:
            try: err=proc.stderr.read() if proc.stderr else ""
            except Exception: err=""
            raise RuntimeError(f"sshd exited immediately with code {proc.returncode}: {err.strip()}")
        packet_ssh_host_process=proc; packet_ssh_host_config_dir=temp_dir; packet_ssh_host_key_path=host_key
        _packet_ssh_ui(f"=== SAILFISH SSH HOST ===\n[LISTENING] {bind_addr}:{port}\n[LOCAL/CORE ADDRESS] {bind_addr}\n[LOCAL USER] {user}\n[AUTHORIZED KEYS] {authorized_keys}\n[AUTH] Public-key authentication only. Add a client public key to authorized_keys before connecting.\n[FORWARDING] TCP forwarding is enabled.\n[NOTE] A remote client should connect to the machine's reachable IP address on port {port}; this local bind address is where SAILFISH listens.\n")
        _packet_ssh_update_status()
        def monitor():
            global packet_ssh_host_process, packet_ssh_host_config_dir, packet_ssh_host_key_path
            try:
                while packet_ssh_host_process is proc and proc.poll() is None: time.sleep(0.5)
            finally:
                if packet_ssh_host_process is proc:
                    packet_ssh_host_process=None; packet_ssh_host_config_dir=None; packet_ssh_host_key_path=None
                shutil.rmtree(temp_dir,ignore_errors=True); _packet_ssh_update_status()
        threading.Thread(target=monitor,name="SAILFISH-PacketSSHHostMonitor",daemon=True).start()
    except Exception as exc:
        if proc is not None:
            try: proc.kill()
            except Exception: pass
        shutil.rmtree(temp_dir,ignore_errors=True)
        _packet_ssh_ui(f"[ERROR] Could not start SSH Host mode: {type(exc).__name__}: {exc}\n")


def packet_ssh_stop_host():
    global packet_ssh_host_process, packet_ssh_host_config_dir, packet_ssh_host_key_path
    proc=packet_ssh_host_process; temp_dir=packet_ssh_host_config_dir
    packet_ssh_host_process=None; packet_ssh_host_config_dir=None; packet_ssh_host_key_path=None
    if proc is None:
        _packet_ssh_ui("[INFO] No SSH Host process is running.\n"); _packet_ssh_update_status(); return
    try:
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=2)
    except Exception as exc:
        _packet_ssh_ui(f"[WARN] SSH Host stop issue: {type(exc).__name__}: {exc}\n")
    finally:
        if temp_dir: shutil.rmtree(temp_dir,ignore_errors=True)
    _packet_ssh_ui("[INFO] SSH Host stopped.\n"); _packet_ssh_update_status()


# --- PACKET ENGINEERING FILE SHARING: SFTP / SCP -----------------------------

def _share_ui(message, clear=False):
    target = globals().get("share_output_box")
    if target is None:
        return
    def update():
        try:
            with _lb_unlocked(target):
                if clear:
                    target.delete("1.0", "end")
                target.insert("end", message)
                _trim_console(target)
                target.see("end")
        except Exception:
            pass
    _schedule_ui(update)


def browse_share_local():
    path = filedialog.askopenfilename(title="Choose local file")
    if path:
        share_local_entry.delete(0, "end")
        share_local_entry.insert(0, path)


def _share_selected_primary_index():
    try: return max(1,int((share_device_index_entry.get() or "1").strip()))
    except Exception: return 1


def _file_share_profile():
    protocol=share_protocol_menu.get().strip()
    use_primary=bool(share_use_primary_ssh_var.get())
    idx=_share_selected_primary_index()
    if use_primary:
        primary=_primary_ssh_profile_values(idx)
        host=primary.get("host","").strip() or share_host_entry.get().strip()
        user=primary.get("user","").strip() or share_user_entry.get().strip()
        password=primary.get("password","") or share_password_entry.get()
        key=primary.get("key","").strip() or share_key_entry.get().strip().strip('"').strip("'")
        passphrase=primary.get("passphrase","")
        port_value=primary.get("port","22") or share_port_entry.get().strip() or "22"
        source_label=f"Primary SSH Device {idx}"
    else:
        host=share_host_entry.get().strip(); user=share_user_entry.get().strip()
        password=share_password_entry.get(); key=share_key_entry.get().strip().strip('"').strip("'")
        passphrase=""; port_value=share_port_entry.get().strip() or "22"; source_label="manual SSH profile"
    try: port=_valid_local_port(port_value,22)
    except Exception as exc:
        _share_ui(f"[ERROR] Invalid SSH/file-sharing port: {exc}\n",clear=True); return None
    if not host or not user:
        _share_ui(f"[ERROR] Host and username are required for {source_label}.\n",clear=True); return None
    return {"protocol":protocol,"host":host,"port":port,"user":user,"password":password,"key":key,
            "passphrase":passphrase,"local":share_local_entry.get().strip().strip('"').strip("'"),
            "remote":share_remote_entry.get().strip(),"source_label":source_label,
            "primary_index":idx if use_primary else 0}


def _sftp_connect(profile):
    if not PARAMIKO_AVAILABLE:
        raise RuntimeError("Paramiko is unavailable. SAILFISH attempts to install it automatically; restart after bootstrap if necessary.")
    client=paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs={"hostname":profile["host"],"port":profile["port"],"username":profile["user"],
            "timeout":10,"banner_timeout":10,"auth_timeout":10,"allow_agent":True,"look_for_keys":True}
    if profile.get("password"):
        kwargs["password"]=profile["password"]
    elif profile.get("key"):
        key=os.path.expanduser(profile["key"])
        if not os.path.isfile(key): raise ValueError(f"SSH private-key path does not exist: {key}")
        kwargs["key_filename"]=key
        if profile.get("passphrase"): kwargs["passphrase"]=profile["passphrase"]
    client.connect(**kwargs)
    transport=client.get_transport()
    if transport is None or not transport.is_active():
        client.close(); raise RuntimeError("SSH transport did not become active.")
    return client


def _share_ssh_client(profile):
    """Returns (client, borrowed). borrowed=True means this client belongs to a
    live Primary SSH Device session and must NOT be closed here — closing it would
    kill that device's interactive shell out from under the user. Only a brand-new
    connection SAILFISH made just for this transfer (the final branch) is ours to
    close. (This was previously inverted: reused shared sessions were marked
    borrowed=False, so every upload/download closed — and ended — the live SSH
    session it had just reused.)"""
    idx=int(profile.get("primary_index") or 0)
    if idx>0:
        s=packet_ssh_sessions.get(idx)
        if s is not None:
            c=s.get("client")
            try:
                if c.get_transport() is not None and c.get_transport().is_active():
                    return c,True
            except Exception: pass
    for s in list(packet_ssh_sessions.values()):
        c=s.get("client")
        try:
            tr=c.get_transport()
            peer=tr.getpeername() if tr is not None else None
            if tr is not None and tr.is_active() and peer and peer[0]==profile["host"] and int(peer[1])==int(profile["port"]):
                return c,True
        except Exception: pass
    return _sftp_connect(profile),False


def _remote_home(client):
    try:
        _, stdout, _ = client.exec_command("printf '%s' \"$HOME\"", timeout=8)
        home = stdout.read().decode("utf-8", errors="replace").strip()
        return home or "."
    except Exception:
        return "."


def _expand_remote_path(client, path):
    path = (path or "").strip()
    if path == "~":
        return _remote_home(client)
    if path.startswith("~/"):
        return posixpath.join(_remote_home(client), path[2:])
    return path


def _sftp_mkdir_p(sftp, path):
    if not path or path in {".", "/"}:
        return
    absolute = path.startswith("/")
    current = "/" if absolute else ""
    for part in [p for p in path.split("/") if p]:
        current = posixpath.join(current, part) if current else part
        try:
            sftp.stat(current)
        except IOError:
            try:
                sftp.mkdir(current)
            except IOError as exc:
                try:
                    sftp.stat(current)
                except IOError:
                    raise RuntimeError(
                        f"Remote directory '{current}' could not be created: {type(exc).__name__}: {exc}"
                    )


def _remote_file_target(client, remote_path, local_path):
    """Resolve ~, directory targets and missing parent directories."""
    remote = _expand_remote_path(client, remote_path)
    basename = os.path.basename(local_path.rstrip("/")) or "uploaded_file"
    if not remote:
        remote = basename

    sftp = client.open_sftp()
    try:
        try:
            info = sftp.stat(remote)
            if stat.S_ISDIR(info.st_mode):
                remote = posixpath.join(remote.rstrip("/"), basename)
        except IOError:
            pass
        parent = posixpath.dirname(remote)
        if parent:
            _sftp_mkdir_p(sftp, parent)
    finally:
        sftp.close()
    return remote


def _remote_parent_diagnostics(client, remote):
    parent = posixpath.dirname(_expand_remote_path(client, remote)) or "."
    try:
        _, stdout, _ = client.exec_command(
            f"printf 'HOME=%s\\n' \"$HOME\"; "
            f"printf 'USER=%s\\n' \"$(id -un 2>/dev/null || true)\"; "
            f"if test -d {shlex.quote(parent)}; then "
            f"  ls -ld {shlex.quote(parent)} 2>/dev/null || true; "
            f"  if test -w {shlex.quote(parent)}; then echo 'WRITABLE=YES'; else echo 'WRITABLE=NO'; fi; "
            f"else echo 'DIRECTORY=NO'; fi",
            timeout=8
        )
        return stdout.read().decode("utf-8", errors="replace").strip()
    except Exception:
        return "Remote path diagnostics unavailable."


def _share_transport_summary(profile):
    return f"{profile['user']}@{profile['host']}:{profile['port']} ({profile.get('source_label','profile')})"


def file_share_test():
    profile = _file_share_profile()
    if not profile:
        return
    def worker():
        client = None
        borrowed = False
        try:
            _share_ui(f"=== {profile['protocol']} TEST ===\n[SSH] {_share_transport_summary(profile)}\n", clear=True)
            client, borrowed = _share_ssh_client(profile)
            if profile["protocol"] == "SFTP":
                sftp = client.open_sftp()
                try:
                    sftp.stat(".")
                finally:
                    sftp.close()
                _share_ui("[SUCCESS] SSH authentication and SFTP subsystem are working.\n")
            else:
                _share_ui("[SUCCESS] SSH authentication is working for the selected SCP profile.\n")
        except Exception as exc:
            _share_ui(f"[ERROR] {profile['protocol']} test failed: {type(exc).__name__}: {exc}\n")
        finally:
            if client is not None and not borrowed:
                try: client.close()
                except Exception: pass
    threading.Thread(target=worker, name="SAILFISH-FileShareTest", daemon=True).start()


def _run_scp(profile, direction, local_path, remote_path):
    """Transfer one file with OpenSSH scp. local_path is always local; remote_path is always remote.

    Keeping the argument meaning independent of direction prevents the historical
    download regression where the local and remote paths were swapped.
    """
    scp = shutil.which("scp")
    if not scp:
        raise RuntimeError("OpenSSH 'scp' was not found on PATH. SAILFISH's Linux bootstrap attempts to install it automatically.")
    cmd = [scp, "-P", str(profile["port"]), "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]
    env = os.environ.copy()
    auth_mode = "agent"
    if profile.get("password"):
        auth_mode = "password"
    elif profile.get("key"):
        key = os.path.expanduser(profile["key"])
        if not os.path.isfile(key):
            raise ValueError(f"SSH private-key path does not exist: {key}")
        cmd += ["-i", key]
        auth_mode = "key-passphrase" if profile.get("passphrase") else "key"
    local_path = os.path.abspath(os.path.expanduser(local_path))
    remote_path = (remote_path or "").strip()
    if not remote_path:
        raise ValueError("Remote file path is required for SCP transfer.")
    remote_spec = f"{profile['user']}@{profile['host']}:{remote_path}"
    if direction == "upload":
        if not os.path.isfile(local_path):
            raise ValueError(f"Local upload file does not exist or is not a file: {local_path}")
        src, dst = local_path, remote_spec
    elif direction == "download":
        parent = os.path.dirname(local_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        src, dst = remote_spec, local_path
    else:
        raise ValueError("SCP direction must be 'upload' or 'download'.")
    cmd += [src, dst]
    if auth_mode in {"password", "key-passphrase"}:
        sshpass = shutil.which("sshpass")
        if not sshpass:
            if auth_mode == "key-passphrase":
                raise RuntimeError("This encrypted SSH key needs sshpass for non-interactive SCP passphrase entry, or load it into ssh-agent. Use SFTP as an alternative.")
            raise RuntimeError("Password-based SCP requires sshpass; install it or use an SSH key/agent.")
        if auth_mode == "password":
            env["SSHPASS"] = profile["password"]
            cmd = [sshpass, "-e", *cmd]
        else:
            env["SSHPASS"] = profile["passphrase"]
            cmd = [sshpass, "-P", "Enter passphrase for key", "-e", *cmd]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or f"SCP exited with {result.returncode}").strip()
        raise RuntimeError(detail)
    return result


def file_share_upload():
    profile = _file_share_profile()
    if not profile:
        return
    local = profile["local"]
    if not os.path.isfile(local):
        _share_ui("[ERROR] Choose an existing local file.\n", clear=True)
        return
    def worker():
        client = None
        borrowed = False
        try:
            client, borrowed = _share_ssh_client(profile)
            remote = _remote_file_target(client, profile["remote"], local)
            _share_ui(
                f"[UPLOAD] {local}\n"
                f"        -> {remote}\n"
                f"[SSH] {_share_transport_summary(profile)}\n", clear=True
            )
            if profile["protocol"] == "SFTP":
                sftp = client.open_sftp()
                try:
                    sftp.put(local, remote)
                finally:
                    sftp.close()
            else:
                _run_scp(profile, "upload", local, remote)
            _share_ui(f"[SUCCESS] {profile['protocol']} upload completed: {local} -> {remote}\n")
        except IOError as exc:
            diagnostics = _remote_parent_diagnostics(client, profile["remote"]) if client is not None else ""
            _share_ui(
                f"[ERROR] Upload returned an SSH/SFTP I/O failure: {type(exc).__name__}: {exc}\n"
                f"[DIAGNOSTICS]\n{diagnostics}\n"
                "[HINT] The remote destination may not exist or the SSH account may not be allowed to write there. "
                "SAILFISH now resolves directory targets and creates missing parent directories when permitted.\n",
                clear=True
            )
        except Exception as exc:
            diagnostics = _remote_parent_diagnostics(client, profile["remote"]) if client is not None else ""
            _share_ui(
                f"[ERROR] {profile['protocol']} upload failed: {type(exc).__name__}: {exc}\n"
                f"[DIAGNOSTICS]\n{diagnostics}\n",
                clear=True
            )
        finally:
            if client is not None and not borrowed:
                try: client.close()
                except Exception: pass
    threading.Thread(target=worker, name="SAILFISH-FileShareUpload", daemon=True).start()


def _share_default_download_target(remote_path):
    """When Local File is left blank, save into ~/Downloads (falling back to the
    home directory) under the remote file's own name, as an ABSOLUTE path — a bare
    relative filename used to save into whatever directory SAILFISH happened to be
    launched from, so the downloaded file looked like it had vanished."""
    name = posixpath.basename(remote_path.rstrip("/")) or "downloaded_file"
    downloads = os.path.join(os.path.expanduser("~"), "Downloads")
    base = downloads if os.path.isdir(downloads) else os.path.expanduser("~")
    return os.path.join(base, name)


def file_share_download():
    profile = _file_share_profile()
    if not profile:
        return
    if not profile["remote"]:
        _share_ui("[ERROR] Enter the remote file path to download.\n", clear=True)
        return
    local_raw = profile["local"].strip() if profile["local"] else ""
    if local_raw:
        local = os.path.abspath(os.path.expanduser(local_raw))
        # If the user pointed Local File at an existing directory (e.g. "/root" or
        # a folder they typed in), treat it as a destination FOLDER and save the
        # remote file into it under its own name, instead of trying to open the
        # directory itself as the output file (which raises IsADirectoryError).
        if os.path.isdir(local) or local_raw.endswith(("/", "\\")):
            remote_name = posixpath.basename(profile["remote"].rstrip("/")) or "downloaded_file"
            local = os.path.join(local, remote_name)
    else:
        local = _share_default_download_target(profile["remote"])
    parent = os.path.dirname(local)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.isdir(local):
        # Still a directory after resolution — fail clearly instead of letting
        # sftp/scp blow up with a raw IsADirectoryError.
        _share_ui(
            f"[ERROR] Local destination '{local}' is a directory, not a file. "
            "Pick a file path, or leave Local File blank to save into your Downloads folder.\n",
            clear=True
        )
        return
    def worker():
        client = None
        borrowed = False
        try:
            client, borrowed = _share_ssh_client(profile)
            remote = _expand_remote_path(client, profile["remote"])
            _share_ui(
                f"[DOWNLOAD] {remote}\n"
                f"          -> {local}\n"
                f"[SSH] {_share_transport_summary(profile)}\n", clear=True
            )
            if profile["protocol"] == "SFTP":
                sftp = client.open_sftp()
                try:
                    try:
                        info = sftp.stat(remote)
                    except IOError as stat_exc:
                        raise RuntimeError(
                            f"Remote path not found or not accessible: {remote} ({stat_exc})"
                        ) from stat_exc
                    if stat.S_ISDIR(info.st_mode):
                        raise RuntimeError(
                            f"'{remote}' is a directory, not a file — SFTP download here "
                            "handles single files. Enter the full path to the specific file."
                        )
                    sftp.get(remote, local)
                finally:
                    sftp.close()
                if not os.path.isfile(local):
                    raise RuntimeError("SFTP reported completion but the local download file was not created.")
            else:
                # Preflight the remote path with the already-authenticated SSH session
                # so a missing file/directory is reported before starting scp.
                sftp_check = client.open_sftp()
                try:
                    try:
                        remote_info = sftp_check.stat(remote)
                    except IOError as stat_exc:
                        raise RuntimeError(
                            f"Remote path not found or not accessible: {remote} ({stat_exc})"
                        ) from stat_exc
                    if stat.S_ISDIR(remote_info.st_mode):
                        raise RuntimeError(
                            f"'{remote}' is a directory, not a file. Enter the full path to a remote file."
                        )
                finally:
                    sftp_check.close()
                _run_scp(profile, "download", local, remote)
                if not os.path.isfile(local):
                    raise RuntimeError("SCP exited successfully but the local download file was not created.")
            size_note = ""
            try:
                size_note = f" ({os.path.getsize(local):,} bytes)"
            except OSError:
                pass
            _share_ui(f"[SUCCESS] {profile['protocol']} download completed: {remote} -> {local}{size_note}\n")
        except Exception as exc:
            _share_ui(f"[ERROR] {profile['protocol']} download failed: {type(exc).__name__}: {exc}\n", clear=True)
        finally:
            if client is not None and not borrowed:
                try: client.close()
                except Exception: pass
    threading.Thread(target=worker, name="SAILFISH-FileShareDownload", daemon=True).start()

# --- ENGINEERING WORKSPACES ---
def _workspace_scroll(tab, title, subtitle):
    tab.grid_columnconfigure(0, weight=1)
    tab.grid_rowconfigure(0, weight=1)
    scroll = ct.CTkScrollableFrame(tab, fg_color="transparent")
    scroll.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
    scroll.grid_columnconfigure(0, weight=1)
    ct.CTkLabel(
        scroll, text=title, font=("Arial", 22, "bold"), text_color="#22c55e"
    ).pack(padx=10, pady=(4, 2), anchor="w")
    ct.CTkLabel(
        scroll, text=subtitle, font=("Consolas", 11), text_color="#8fa89d",
        wraplength=1250
    ).pack(padx=10, pady=(0, 10), anchor="w")
    return scroll


ssh_scroll = _workspace_scroll(
    tab_ssh,
    "SAILFISH // REMOTE UPLINK",
    "SECURE REMOTE ACCESS — terminal, SSH host mode, and secure file transfer through SFTP/SCP."
)
crypto_scroll = _workspace_scroll(
    tab_crypto,
    "SAILFISH // CIPHER VAULT",
    "DATA PROTECTION — encrypt and decrypt files using a shared password, a key file, or an RSA keypair."
)


def _pe_card(parent, title, color="#3498db"):
    # This one wrapper draws almost every "card" in the app (quick-start boxes, guide
    # panels, device rows, etc.). It was a hardcoded dark color regardless of theme, so
    # switching to the white theme turned every one of these into a jarring dark block
    # on a white page — that mismatch, repeated everywhere, is what read as "glitching"
    # when moving between panels in light mode. One theme-aware tuple here fixes nearly
    # all of them at once.
    card = ct.CTkFrame(parent, fg_color=("#f0f1f4", "#1b2027"), corner_radius=10)
    card.pack(fill="x", padx=4, pady=7)
    card.grid_columnconfigure(0, weight=1)
    inner = ct.CTkFrame(card, fg_color="transparent")
    inner.grid(row=1, column=0, sticky="ew", padx=12, pady=(0,12))
    ct.CTkLabel(card, text=title, font=("Arial", 15, "bold"), text_color=color).grid(row=0, column=0, padx=14, pady=(12,6), sticky="w")
    return inner


# ---------------- PRIMARY MULTI-DEVICE SSH ACCESS ----------------


ssh_access_card=_pe_card(ssh_scroll,"SSH REMOTE ACCESS — PRIMARY MULTI-DEVICE + HOST","#8e44ad")
for c in range(8): ssh_access_card.grid_columnconfigure(c,weight=1 if c in (1,3,5,7) else 0)

ct.CTkLabel(
    ssh_access_card,
    text="PRIMARY SSH — one workspace, many persistent device sessions. Each device has its own SSH transport + PTY; select one device for terminal control.",
    font=("Consolas",11),text_color="#9cdcfe",wraplength=1250
).grid(row=0,column=0,columnspan=8,padx=8,pady=(7,4),sticky="w")

ct.CTkLabel(ssh_access_card,text="Devices:",font=("Arial",12,"bold")).grid(row=1,column=0,padx=8,pady=7,sticky="w")
packet_ssh_device_count_entry=ct.CTkEntry(ssh_access_card,width=70); packet_ssh_device_count_entry.grid(row=1,column=1,padx=8,pady=7,sticky="w"); packet_ssh_device_count_entry.insert(0,"1")
ct.CTkButton(ssh_access_card,text="Update Layout",command=rebuild_primary_ssh_devices,width=110).grid(row=1,column=2,padx=5,pady=7,sticky="w")
ct.CTkButton(ssh_access_card,text="Connect All",command=packet_ssh_connect_all,width=100,fg_color="#27ae60").grid(row=1,column=3,padx=5,pady=7,sticky="w")
ct.CTkButton(ssh_access_card,text="Disconnect All",command=packet_ssh_disconnect_all,width=115,fg_color="#8e2f2f").grid(row=1,column=4,padx=5,pady=7,sticky="w")
ct.CTkLabel(ssh_access_card,text="Terminal device:",font=("Arial",11,"bold")).grid(row=1,column=5,padx=8,pady=7,sticky="e")
packet_ssh_selected_device_menu=ct.CTkOptionMenu(ssh_access_card,values=["1"],width=75,command=lambda value:packet_ssh_select_device(value))
packet_ssh_selected_device_menu.grid(row=1,column=6,padx=5,pady=7,sticky="w"); packet_ssh_selected_device_menu.set("1")
ct.CTkButton(ssh_access_card,text="Test Selected",command=packet_ssh_test_connection,width=105,fg_color="#2980b9").grid(row=1,column=7,padx=5,pady=7,sticky="w")

packet_ssh_devices_frame=ct.CTkFrame(ssh_access_card,fg_color=("#f0f1f4", "#14181f"),corner_radius=8)
packet_ssh_devices_frame.grid(row=2,column=0,columnspan=8,sticky="ew",padx=4,pady=6); packet_ssh_devices_frame.grid_columnconfigure(0,weight=1)

ct.CTkLabel(ssh_access_card,text="SSH HOST MODE — one local sshd listener can accept multiple incoming SSH client connections.",font=("Arial",11,"bold"),text_color="#16a085").grid(row=3,column=0,columnspan=8,padx=8,pady=(5,3),sticky="w")
ct.CTkLabel(ssh_access_card,text="Host bind:",font=("Arial",11,"bold")).grid(row=4,column=0,padx=8,pady=6,sticky="w")
packet_ssh_bind_entry=ct.CTkEntry(ssh_access_card,width=140); packet_ssh_bind_entry.grid(row=4,column=1,padx=8,pady=6,sticky="w"); packet_ssh_bind_entry.insert(0,"0.0.0.0")
ct.CTkLabel(ssh_access_card,text="Host listen port:",font=("Arial",11,"bold")).grid(row=4,column=2,padx=8,pady=6,sticky="w")
packet_ssh_host_listen_port_entry=ct.CTkEntry(ssh_access_card,width=90); packet_ssh_host_listen_port_entry.grid(row=4,column=3,padx=8,pady=6,sticky="w"); packet_ssh_host_listen_port_entry.insert(0,"2222")
ct.CTkLabel(ssh_access_card,text="Host authentication:",font=("Arial",11,"bold")).grid(row=4,column=4,padx=8,pady=6,sticky="w")
ct.CTkLabel(ssh_access_card,text="Public key via ~/.ssh/authorized_keys",font=("Consolas",10),text_color="#9cdcfe").grid(row=4,column=5,padx=8,pady=6,sticky="w")

packet_ssh_btn_row=ct.CTkFrame(ssh_access_card,fg_color="transparent"); packet_ssh_btn_row.grid(row=5,column=0,columnspan=8,sticky="w",padx=4,pady=(4,4))
ct.CTkButton(packet_ssh_btn_row,text="Act as SSH Host",command=packet_ssh_act_as_host,width=135,fg_color="#16a085",hover_color="#13866f").pack(side="left",padx=4)
ct.CTkButton(packet_ssh_btn_row,text="Stop SSH Host",command=packet_ssh_stop_host,width=120,fg_color="#8e2f2f",hover_color="#6e2424").pack(side="left",padx=4)
packet_ssh_status_label=ct.CTkLabel(ssh_access_card,text="○ SSH devices: 0 connected  |  ○ SSH host: stopped",font=("Consolas",10,"bold"),text_color="#9aa4ad")
packet_ssh_status_label.grid(row=6,column=0,columnspan=8,padx=8,pady=(2,3),sticky="w")

packet_ssh_output_box=ct.CTkTextbox(ssh_access_card,height=320,font=("Consolas",10),fg_color="#0f141a",text_color="#dcdde1")
packet_ssh_output_box.grid(row=7,column=0,columnspan=8,padx=4,pady=(4,4),sticky="ew")
packet_ssh_output_box.insert("1.0","[READY] PRIMARY MULTI-DEVICE SSH TERMINAL\n[INFO] Configure device count, credentials, then Connect or Connect All.\n[INFO] Each device keeps a persistent SSH transport + interactive PTY.\n[INFO] The terminal view follows the selected device; other sessions remain connected.\n\n")

packet_ssh_terminal_input=ct.CTkEntry(ssh_access_card,height=34,font=("Consolas",11),placeholder_text="Command for selected SSH device — Enter executes it")
packet_ssh_terminal_input.grid(row=8,column=0,columnspan=7,padx=4,pady=(2,5),sticky="ew")
packet_ssh_command_entry=packet_ssh_terminal_input
packet_ssh_terminal_input.bind("<Return>",packet_ssh_send_command)
ct.CTkButton(ssh_access_card,text="Send",command=packet_ssh_send_command,width=85,fg_color="#27ae60").grid(row=8,column=7,padx=4,pady=(2,5),sticky="ew")
packet_ssh_terminal_input.bind("<Control-c>",packet_ssh_interrupt)
ct.CTkButton(ssh_access_card,text="Ctrl+C / Interrupt",command=packet_ssh_interrupt,width=125,fg_color="#8e2f2f",hover_color="#6e2424").grid(row=9,column=0,padx=8,pady=(0,8),sticky="w")

ssh_access_guide=ct.CTkTextbox(ssh_access_card,height=200,font=("Consolas",10),fg_color="#14181f",text_color="#dcdde1")
ssh_access_guide.grid(row=10,column=0,columnspan=8,padx=4,pady=(2,8),sticky="ew")
ssh_access_guide.insert("1.0", """SAILFISH_OC-Rv1 — REMOTE UPLINK GUIDE

CONNECT OUT TO A REMOTE HOST
1. In the device profile, enter hostname/IP, SSH port (normally 22), username,
   and either a password or a private-key path.
2. Press Connect on that device row and wait for the connected status.
3. Use the device terminal to run commands. Ctrl+C interrupts a running command;
   use Disconnect when the session is no longer needed.

HOST MODE — ACCEPT AN INBOUND SSH CONNECTION
SAILFISH can start a local SSH server when that feature is enabled. The server
uses the account's authorized_keys file; the remote client's public key must be
installed there. The server host key is separate from the account password.
Use the displayed local/private address and configured SSH port to connect.

SFTP / SCP FILE TRANSFER
Select SFTP or SCP. You may reuse a Primary SSH Device, or supply a host and
credentials directly. Browse to a local file to upload, or enter the full remote
file path to download. Ensure the remote account has the needed file permissions.

REQUIREMENTS AND TROUBLESHOOTING
• The host must be reachable and running an SSH server for outbound connections.
• Check address, port, username, authentication method, host-key policy and firewall.
• Password-based automation may require sshpass on the local control machine.
• Remote SSH access does not require Ansible; Fleet Ops is a separate workspace.

Only connect to or accept connections from systems you own or are authorized to access.
""")

# ---------------- FILE ENCRYPTION / DECRYPTION ----------------
_crypto_quickstart = _pe_card(crypto_scroll, "QUICK START", "#2ecc71")
ct.CTkLabel(
    _crypto_quickstart,
    text="1. Pick a Mode: Password (simplest — one shared password), Key File (a shared "
         "key file both sides hold), or RSA Keypair (public/private key pair, no shared secret).\n"
         "2. Browse to the file you want to protect.\n"
         "3. Fill in the password or key path the mode asks for.\n"
         "4. Press Encrypt or Decrypt. Keep the password/key safe — without it, an "
         "encrypted file cannot be recovered.",
    font=("Consolas", 11), text_color="#9aa4ad", wraplength=1200, justify="left"
).grid(row=0, column=0, columnspan=4, padx=8, pady=(2, 10), sticky="w")

crypto_card = _pe_card(crypto_scroll, "FILE ENCRYPTION / DECRYPTION", "#3498db")
for c in range(4):
    crypto_card.grid_columnconfigure(c, weight=1 if c in (1,3) else 0)
ct.CTkLabel(crypto_card,text="Mode:",font=("Arial",12,"bold")).grid(row=0,column=0,padx=10,pady=7,sticky="w")
crypto_mode_menu=ct.CTkOptionMenu(
    crypto_card,
    values=["Symmetric — Password (Shared Key)","Symmetric — Key File (Shared)","Asymmetric — RSA Keypair (Hybrid)"],
    width=250, command=crypto_mode_changed
)
crypto_mode_menu.grid(row=0,column=1,padx=8,pady=7,sticky="ew"); crypto_mode_menu.set("Symmetric — Password (Shared Key)")
crypto_key_btn_row=ct.CTkFrame(crypto_card,fg_color="transparent"); crypto_key_btn_row.grid(row=0,column=2,columnspan=2,padx=8,pady=7,sticky="e")
ct.CTkButton(crypto_key_btn_row,text="Generate Key",command=crypto_generate_key,width=125,fg_color="#27ae60").pack(side="left",padx=4)
ct.CTkButton(crypto_key_btn_row,text="Generate RSA Keypair",command=crypto_generate_rsa_keypair,width=155,fg_color="#27ae60").pack(side="left",padx=4)
ct.CTkLabel(crypto_card,text="Input File:",font=("Arial",12,"bold")).grid(row=1,column=0,padx=10,pady=7,sticky="w")
crypto_input_entry=ct.CTkEntry(crypto_card,placeholder_text="file to encrypt/decrypt"); crypto_input_entry.grid(row=1,column=1,padx=8,pady=7,sticky="ew")
ct.CTkButton(crypto_card,text="Browse",command=crypto_browse_input,width=90).grid(row=1,column=2,padx=6,pady=7,sticky="w")
ct.CTkLabel(crypto_card,text="Result File:",font=("Arial",12,"bold")).grid(row=2,column=0,padx=10,pady=7,sticky="w")
crypto_result_entry=ct.CTkEntry(
    crypto_card,
    placeholder_text="auto-filled destination for encrypted/decrypted result"
)
crypto_result_entry.grid(row=2,column=1,padx=8,pady=7,sticky="ew")
ct.CTkButton(
    crypto_card,
    text="Browse / Save As",
    command=crypto_browse_result,
    width=120
).grid(row=2,column=2,padx=6,pady=7,sticky="w")

crypto_row_password=ct.CTkFrame(crypto_card,fg_color="transparent")
ct.CTkLabel(crypto_row_password,text="Shared Password:",font=("Arial",12,"bold")).pack(side="left",padx=(4,8))
crypto_password_entry=ct.CTkEntry(crypto_row_password,width=300,show="*",placeholder_text="same password on both ends"); crypto_password_entry.pack(side="left")

crypto_row_keyfile=ct.CTkFrame(crypto_card,fg_color="transparent")
ct.CTkLabel(crypto_row_keyfile,text="Key File:",font=("Arial",12,"bold")).pack(side="left",padx=(4,8))
crypto_keyfile_entry=ct.CTkEntry(crypto_row_keyfile,width=300,placeholder_text="generated .key file"); crypto_keyfile_entry.pack(side="left",padx=(0,8))
ct.CTkButton(crypto_row_keyfile,text="Browse",command=crypto_browse_keyfile,width=90).pack(side="left")

crypto_row_rsa_pub=ct.CTkFrame(crypto_card,fg_color="transparent")
ct.CTkLabel(crypto_row_rsa_pub,text="Recipient Public Key:",font=("Arial",12,"bold")).pack(side="left",padx=(4,8))
crypto_rsa_pub_entry=ct.CTkEntry(crypto_row_rsa_pub,width=300,placeholder_text="recipient_public_key.pem"); crypto_rsa_pub_entry.pack(side="left",padx=(0,8))
ct.CTkButton(crypto_row_rsa_pub,text="Browse",command=crypto_browse_rsa_pub,width=90).pack(side="left")

crypto_row_rsa_priv=ct.CTkFrame(crypto_card,fg_color="transparent")
ct.CTkLabel(crypto_row_rsa_priv,text="Your Private Key:",font=("Arial",12,"bold")).pack(side="left",padx=(4,8))
crypto_rsa_priv_entry=ct.CTkEntry(crypto_row_rsa_priv,width=300,placeholder_text="private_key.pem"); crypto_rsa_priv_entry.pack(side="left",padx=(0,8))
ct.CTkButton(crypto_row_rsa_priv,text="Browse",command=crypto_browse_rsa_priv,width=90).pack(side="left")

crypto_btn_row=ct.CTkFrame(crypto_card,fg_color="transparent"); crypto_btn_row.grid(row=4,column=0,columnspan=4,sticky="w",padx=6,pady=(7,4))
ct.CTkButton(crypto_btn_row,text="🔒 Encrypt",command=crypto_encrypt_file,width=140,fg_color="#2980b9").pack(side="left",padx=4)
ct.CTkButton(crypto_btn_row,text="🔓 Decrypt",command=crypto_decrypt_file,width=140,fg_color="#8e44ad").pack(side="left",padx=4)
crypto_output_box=ct.CTkTextbox(crypto_card,height=280,font=("Consolas",11),fg_color="#14181f",text_color="#dcdde1")
crypto_output_box.grid(row=5,column=0,columnspan=4,sticky="ew",padx=6,pady=6); crypto_output_box.insert("1.0","[READY] File Encryption workspace.\n")
crypto_mode_changed("Symmetric — Password (Shared Key)")


cipher_vault_guide_card = _pe_card(crypto_scroll, "CIPHER VAULT — SYSTEM GUIDE", "#9aa4ad")
for c in range(4):
    cipher_vault_guide_card.grid_columnconfigure(c, weight=1)
cipher_vault_guide_text = ct.CTkTextbox(cipher_vault_guide_card, height=360, font=("Consolas", 11),
                                        fg_color="#14181f", text_color="#dcdde1")
cipher_vault_guide_text.grid(row=0, column=0, columnspan=4, padx=8, pady=(0, 10), sticky="nsew")
cipher_vault_guide_text.insert("1.0", """SAILFISH_OC-Rv1 — CIPHER VAULT GUIDE

FILE ENCRYPTION / DECRYPTION
1. Choose Password, Key File, or RSA Keypair mode.
2. Select the input file and complete the fields required by the selected mode.
3. Choose/change the Result File path if needed, then click Encrypt or Decrypt.
4. Keep passwords and private keys in a safe place. SAILFISH cannot recover a lost key.

PASSWORD MODE
Use a strong, unique passphrase and share it with the intended recipient securely.
The same passphrase is needed to decrypt the file.

KEY FILE MODE
Generate or select a key file and keep it available to the party that decrypts the file.
Treat the key file as a secret; do not attach it to the encrypted file in an untrusted channel.

RSA KEYPAIR MODE
Generate a key pair. Protect the private key; share only the public key where needed.
Use the matching key material for encryption/decryption as indicated by the UI.

IMPORTANT
Verify the output file path before running. Keep a separate backup of important inputs.
Encryption protects confidentiality only when key material and output files are handled safely.
""")
cipher_vault_guide_text.configure(state="disabled")


# ---------------- FILE SHARING ----------------
share_card = _pe_card(ssh_scroll, "SECURE FILE TRANSFER — SFTP / SCP OVER SSH", "#3498db")
for c in range(8): share_card.grid_columnconfigure(c, weight=1 if c in (1,3,5,7) else 0)
ct.CTkLabel(share_card,text="Protocol:",font=("Arial",12,"bold")).grid(row=0,column=0,padx=8,pady=7,sticky="w")
share_protocol_menu=ct.CTkOptionMenu(share_card,values=["SFTP","SCP"],width=110); share_protocol_menu.grid(row=0,column=1,padx=8,pady=7,sticky="w"); share_protocol_menu.set("SFTP")
share_use_primary_ssh_var=tk.BooleanVar(value=True)
ct.CTkCheckBox(share_card,text="Use Primary SSH Device",variable=share_use_primary_ssh_var).grid(row=0,column=2,columnspan=2,padx=8,pady=7,sticky="w")
ct.CTkLabel(share_card,text="SSH Device #:",font=("Arial",11,"bold")).grid(row=0,column=4,padx=8,pady=7,sticky="w")
share_device_index_entry=ct.CTkEntry(share_card,width=70); share_device_index_entry.grid(row=0,column=5,padx=8,pady=7,sticky="w"); share_device_index_entry.insert(0,"1")
ct.CTkLabel(share_card,text="Host:",font=("Arial",11,"bold")).grid(row=1,column=0,padx=8,pady=7,sticky="w")
share_host_entry=ct.CTkEntry(share_card,placeholder_text="manual host/IP when primary SSH mode is disabled"); share_host_entry.grid(row=1,column=1,padx=8,pady=7,sticky="ew")
ct.CTkLabel(share_card,text="Port:",font=("Arial",11,"bold")).grid(row=1,column=2,padx=8,pady=7,sticky="w")
share_port_entry=ct.CTkEntry(share_card,width=80); share_port_entry.grid(row=1,column=3,padx=8,pady=7,sticky="w"); share_port_entry.insert(0,"22")
ct.CTkLabel(share_card,text="User:",font=("Arial",11,"bold")).grid(row=1,column=4,padx=8,pady=7,sticky="w")
share_user_entry=ct.CTkEntry(share_card,placeholder_text="manual user"); share_user_entry.grid(row=1,column=5,padx=8,pady=7,sticky="ew")
ct.CTkLabel(share_card,text="Password:",font=("Arial",11,"bold")).grid(row=1,column=6,padx=8,pady=7,sticky="w")
share_password_entry=ct.CTkEntry(share_card,show="*",placeholder_text="manual password"); share_password_entry.grid(row=1,column=7,padx=8,pady=7,sticky="ew")
ct.CTkLabel(share_card,text="SSH Key:",font=("Arial",11,"bold")).grid(row=2,column=0,padx=8,pady=7,sticky="w")
share_key_entry=ct.CTkEntry(share_card,placeholder_text="manual private key when primary SSH mode is disabled"); share_key_entry.grid(row=2,column=1,columnspan=3,padx=8,pady=7,sticky="ew")
ct.CTkLabel(share_card,text="Secure SSH transport is automatic:",font=("Arial",11,"bold"),text_color="#9cdcfe").grid(row=2,column=4,padx=8,pady=7,sticky="w")
ct.CTkLabel(share_card,text="SAILFISH reuses an active SSH session for the selected device when possible; otherwise it opens a secure SSH session.",font=("Consolas",10),text_color="#8fa89d",wraplength=680).grid(row=2,column=5,columnspan=3,padx=8,pady=7,sticky="w")
ct.CTkLabel(share_card,text="Local File:",font=("Arial",11,"bold")).grid(row=3,column=0,padx=8,pady=7,sticky="w")
share_local_entry=ct.CTkEntry(share_card,placeholder_text="local file"); share_local_entry.grid(row=3,column=1,columnspan=2,padx=8,pady=7,sticky="ew")
ct.CTkButton(share_card,text="Browse",command=browse_share_local,width=85).grid(row=3,column=3,padx=6,pady=7,sticky="e")
ct.CTkLabel(share_card,text="Remote File / Path:",font=("Arial",11,"bold")).grid(row=3,column=4,padx=8,pady=7,sticky="w")
share_remote_entry=ct.CTkEntry(share_card,placeholder_text="/home/user/share/file.txt  or  /home/user/share/"); share_remote_entry.grid(row=3,column=5,columnspan=3,padx=8,pady=7,sticky="ew")
share_btn_row=ct.CTkFrame(share_card,fg_color="transparent"); share_btn_row.grid(row=4,column=0,columnspan=8,sticky="w",padx=5,pady=(5,5))
ct.CTkButton(share_btn_row,text="Test SSH/SFTP",command=file_share_test,width=120).pack(side="left",padx=4)
ct.CTkButton(share_btn_row,text="Upload",command=file_share_upload,width=95,fg_color="#16a085").pack(side="left",padx=4)
ct.CTkButton(share_btn_row,text="Download",command=file_share_download,width=105,fg_color="#16a085").pack(side="left",padx=4)
share_output_box=ct.CTkTextbox(share_card,height=300,font=("Consolas",11),fg_color="#14181f",text_color="#dcdde1"); share_output_box.grid(row=5,column=0,columnspan=8,padx=4,pady=6,sticky="ew")
share_output_box.insert("1.0", "[READY] Secure SFTP/SCP file transfer over SSH.\n[AUTO] Primary SSH Device profile mode is enabled by default. Device # matches the Primary SSH device numbering.\n[UPLOAD] A remote filename or directory may be supplied; SAILFISH_OC-Rv1 resolves directory targets and creates missing parents when permitted.\n[DOWNLOAD] Enter the full remote file path.\n")


ct.CTkLabel(ssh_scroll,text="AUTHORIZED USE — Remote access, file transfer and packet tests affect real systems. Use only where you have explicit authorization.",font=("Consolas",10),text_color="#9aa4ad",wraplength=1250).pack(padx=10,pady=(2,12),anchor="w")
_packet_ssh_update_status()


# Dynamic sections are created once so the rest of the code always has concrete widgets.
rebuild_primary_ssh_devices()

tab_ansible.grid_columnconfigure(0, weight=1)
tab_ansible.grid_rowconfigure(0, weight=1)
ans_scroll = ct.CTkScrollableFrame(tab_ansible, fg_color="transparent")
ans_scroll.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
ans_scroll.grid_columnconfigure(0, weight=3)
ans_scroll.grid_columnconfigure(1, weight=2)

ans_left = ct.CTkFrame(ans_scroll, fg_color="transparent")
ans_left.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
ans_left.grid_columnconfigure(1, weight=1)
ans_left.grid_columnconfigure(3, weight=1)
ans_left.grid_columnconfigure(5, weight=1)

ct.CTkLabel(ans_left, text="SAILFISH_OC-Rv1 // FLEET OPS", font=("Arial", 18, "bold"), text_color="#3b82f6").grid(row=0, column=0, columnspan=4, padx=10, pady=(8,12), sticky="w")

ct.CTkLabel(ans_left, text="Inventory:", font=("Arial", 12, "bold")).grid(row=1, column=0, padx=10, pady=8, sticky="w")
ansible_inventory_entry = ct.CTkEntry(ans_left, width=420)
ansible_inventory_entry.grid(row=1, column=1, padx=10, pady=8, sticky="ew")
ct.CTkButton(ans_left, text="Browse", command=browse_ansible_inventory, width=110).grid(row=1, column=2, padx=8, pady=8, sticky="w")

ct.CTkLabel(ans_left, text="Playbook:", font=("Arial", 12, "bold")).grid(row=2, column=0, padx=10, pady=8, sticky="w")
ansible_playbook_entry = ct.CTkEntry(ans_left, width=420)
ansible_playbook_entry.grid(row=2, column=1, padx=10, pady=8, sticky="ew")
ct.CTkButton(ans_left, text="Browse", command=browse_ansible_playbook, width=110).grid(row=2, column=2, padx=8, pady=8, sticky="w")

ct.CTkLabel(ans_left, text="Limit Host / Group:", font=("Arial", 12, "bold")).grid(row=3, column=0, padx=10, pady=8, sticky="w")
ansible_limit_entry = ct.CTkEntry(ans_left, width=240)
ansible_limit_entry.grid(row=3, column=1, padx=10, pady=8, sticky="w")
ct.CTkLabel(ans_left, text="Extra Vars:", font=("Arial", 12, "bold")).grid(row=3, column=2, padx=10, pady=8, sticky="w")
ansible_vars_entry = ct.CTkEntry(ans_left, width=260)
ansible_vars_entry.grid(row=3, column=3, padx=10, pady=8, sticky="ew")

# SSH credentials row — needed when target hosts use password auth (requires sshpass)
cred_frame = ct.CTkFrame(ans_left, fg_color=("#f0f1f4", "#1b2027"), corner_radius=8)
cred_frame.grid(row=4, column=0, columnspan=4, padx=10, pady=(4,8), sticky="ew")
cred_frame.grid_columnconfigure((1,3), weight=1)
ct.CTkLabel(cred_frame, text="SSH Credentials — DEFAULTS for hosts with no login in the inventory (inventory per-host values win):", font=("Arial",12,"bold"), text_color="#e67e22").grid(row=0, column=0, columnspan=4, padx=10, pady=(8,4), sticky="w")
ct.CTkLabel(cred_frame, text="SSH User:", font=("Arial",11,"bold")).grid(row=1, column=0, padx=10, pady=6, sticky="w")
ansible_ssh_user_entry = ct.CTkEntry(cred_frame, width=180, placeholder_text="e.g. ubuntu")
ansible_ssh_user_entry.grid(row=1, column=1, padx=8, pady=6, sticky="ew")
ct.CTkLabel(cred_frame, text="SSH Password:", font=("Arial",11,"bold")).grid(row=1, column=2, padx=10, pady=6, sticky="w")
ansible_ssh_pass_entry = ct.CTkEntry(cred_frame, width=180, show="*", placeholder_text="blank = use inventory / key auth")
ansible_ssh_pass_entry.grid(row=1, column=3, padx=8, pady=6, sticky="ew")
ct.CTkButton(cred_frame, text="Install sshpass", command=ansible_install_sshpass, width=130,
             fg_color="#8e6d1f", hover_color="#6e551a").grid(row=1, column=4, padx=8, pady=6)
ct.CTkLabel(cred_frame, text="Password auth requires sshpass (click to install). Leave blank to use SSH key auth.",
            font=("Consolas",10), text_color="#9aa4ad").grid(row=2, column=0, columnspan=5, padx=10, pady=(0,8), sticky="w")

ansible_check_var = tk.BooleanVar(value=True)
ct.CTkCheckBox(ans_left, text="Check / Dry Run (--check)", variable=ansible_check_var).grid(row=5, column=0, columnspan=2, padx=10, pady=10, sticky="w")

ansible_button_bar = ct.CTkFrame(ans_left, fg_color=("#f0f1f4", "#1f242d"), corner_radius=10)
ansible_button_bar.grid(row=6, column=0, columnspan=4, padx=10, pady=10, sticky="ew")
for _i in range(4):
    ansible_button_bar.grid_columnconfigure(_i, weight=1)
ct.CTkButton(ansible_button_bar, text="Check Ansible", command=check_ansible_installation, width=140).grid(row=0, column=0, padx=8, pady=10, sticky="ew")
ct.CTkButton(ansible_button_bar, text="Ping Hosts", command=ansible_ping, width=130).grid(row=0, column=1, padx=8, pady=10, sticky="ew")
ct.CTkButton(ansible_button_bar, text="Run Playbook", command=run_ansible_playbook, width=130, fg_color="#e67e22", hover_color="#d35400").grid(row=0, column=2, padx=8, pady=10, sticky="ew")
ct.CTkButton(ansible_button_bar, text="Stop", command=stop_ansible_operation, width=110, fg_color="#8e2f2f", hover_color="#6e2424").grid(row=0, column=3, padx=8, pady=10, sticky="ew")
ct.CTkButton(ans_left, text="Parse / Map Inventory", command=parse_and_map_ansible_inventory_general, width=160).grid(row=6, column=5, padx=8, pady=10, sticky="w")

ansible_output_box = ct.CTkTextbox(ans_left, width=980, height=700, font=("Consolas", 12), fg_color="#14181f", text_color="#dcdde1")
ansible_output_box.grid(row=7, column=0, columnspan=4, padx=10, pady=10, sticky="nsew")

ansible_guide_frame = ct.CTkFrame(ans_scroll, fg_color=("#f0f1f4", "#1f242d"))
ansible_guide_frame.grid(row=0, column=1, padx=12, pady=10, sticky="nsew")
ct.CTkLabel(ansible_guide_frame, text="Fleet Ops System Guide", font=("Arial", 15, "bold"), text_color="#e67e22").pack(padx=15, pady=(15,8), anchor="w")
ansible_guide_text = ct.CTkTextbox(ansible_guide_frame, width=430, height=900, fg_color="#14181f", text_color="#dcdde1", font=("Consolas", 11))
ansible_guide_text.pack(padx=8, pady=8, fill="both", expand=True)
ansible_guide_text.insert("1.0", """SAILFISH_OC-Rv1 — FLEET OPS GUIDE

CONTROL NODE
Fleet Ops runs Ansible on the computer where SAILFISH_OC-Rv1 is running. The
managed machines normally need SSH access and Python for most Ansible modules;
Ansible itself does not need to be installed on each managed host.

QUICK WORKFLOW
1. Check Ansible — confirms ansible-playbook is found locally.
2. Select an inventory file containing your hosts and groups.
3. Select a playbook YAML file describing the desired tasks.
4. Add a Limit Host / Group to restrict the run; leave blank for all inventory hosts.
5. Use Check / Dry Run (--check) while testing when the playbook supports check mode.
6. Ping Hosts to check basic Ansible/SSH reachability.
7. Run Playbook to execute the selected playbook; Stop requests termination.
8. Parse / Map Inventory summarizes groups and resolves the selected host/group.

SSH AUTHENTICATION
Key authentication is recommended. Create a key and install its public half on the
managed host using your environment's approved process (for example ssh-copy-id).
Password authentication requires sshpass on the local control node. SAILFISH's
SSH credentials are defaults for hosts without their own credentials in inventory;
per-host inventory values take precedence. Avoid storing plaintext passwords in files
that may be shared or committed to version control.

COMMON ERRORS
• UNREACHABLE: verify address, SSH port, network route and firewall rules.
• Permission denied: check username, key installation, password and server auth policy.
• Missing sshpass: use key authentication or install sshpass on the control node.
• Check mode is not a universal syntax validator; playbook syntax/runtime errors may
  still appear when the playbook is run. Review the output pane for the error details.

INVENTORY EXAMPLE
  [lab]
  192.168.1.8

  [lab:vars]
  ansible_user=ubuntu

Use Fleet Ops only for systems you own or are authorized to administer.
""")
ansible_guide_text.configure(state="disabled")


# --- TERMINAL CONSOLES ---
# The former information/output areas are now the terminal consoles themselves.
# No extra terminal bar is added below them. Specialized result panels elsewhere
# keep their own outputs.

# Enable easy copy/paste/error sharing throughout the app.
for _widget_name in (
    "net_textbox", "sniff_textbox",
    "packet_ssh_output_box", "packet_ssh_status_label", "ssh_textbox",
    "firewall_script_box", "firewall_output_box", "pkt_test_output",
    "share_output_box", "crypto_output_box", "proto_output_box",
    "ansible_output_box",
):
    _w = globals().get(_widget_name)
    if _w is not None:
        bind_copy_shortcuts(_w, allow_paste=True)

# The full widget-tree clipboard pass is deferred until after the first paint so it
# does not delay the initial desktop window on slower machines.

# Terminal semantics: Ctrl+C interrupts the remote SSH PTY. Ctrl+Shift+C copies.
try:
    packet_ssh_terminal_input.bind("<Control-c>", packet_ssh_interrupt)
    packet_ssh_terminal_input.bind("<Control-C>", packet_ssh_interrupt)
    packet_ssh_output_box.bind("<Control-c>", packet_ssh_interrupt)
    packet_ssh_output_box.bind("<Control-C>", packet_ssh_interrupt)
except Exception:
    pass

def _bind_standard_clipboard_shortcuts(widget):
    """Keep native Ctrl+C/V/A behavior consistent across CTk Entry/Textbox controls."""
    try:
        for target in _clipboard_targets(widget):
            target.bind("<Control-c>", lambda e, w=widget: (copy_widget_text(w), "break")[1])
            target.bind("<Control-C>", lambda e, w=widget: (copy_widget_text(w), "break")[1])
            target.bind("<Control-v>", lambda e, w=widget: paste_widget_text(w))
            target.bind("<Control-V>", lambda e, w=widget: paste_widget_text(w))
            target.bind("<Control-a>", lambda e, w=widget: select_all_widget_text(w))
            target.bind("<Control-A>", lambda e, w=widget: select_all_widget_text(w))
    except Exception:
        pass

def _bind_all_standard_clipboard_shortcuts(root):
    try:
        _bind_standard_clipboard_shortcuts(root)
        for child in root.winfo_children():
            _bind_all_standard_clipboard_shortcuts(child)
    except Exception:
        pass

def _apply_deferred_widget_bindings():
    bind_copy_shortcuts_recursive(gui_init)
    _bind_all_standard_clipboard_shortcuts(gui_init)

# Let CustomTkinter present the window before walking and binding the whole widget tree.
gui_init.after(250, _apply_deferred_widget_bindings)

# Result/log panes should be readable and copyable, but not something a user can
# accidentally wipe out with a stray Backspace/Delete/Ctrl+X while clicked into them.
# This only intercepts the physical keys — it does NOT touch widget `state`, and does
# NOT touch any of the app's own `.insert()`/`.delete()` calls that populate these
# panes (those are direct method calls, not simulated keystrokes, so they're
# completely unaffected). Selection and Ctrl+C/Ctrl+A copying still work exactly as
# before; only user-driven deletion is blocked.
def _lb_protect_output_console(widget):
    # The earlier version only blocked Backspace/Delete/Ctrl+X — it never blocked
    # just clicking into the box and typing, which still edits the content (typed
    # characters get inserted at the cursor same as in any editable text box). A
    # generic <Key> block closes that: it intercepts every physical keypress, but
    # Tkinter resolves more-specific bindings first, so the existing Ctrl+C/Ctrl+A
    # bindings (bound by bind_copy_shortcuts, which is called before this) still
    # fire normally — only plain typing (which has no specific override) falls
    # through to this block. Mouse-driven selection is untouched either way, and
    # the app's own .insert()/.delete() calls are direct method calls, not
    # simulated keystrokes, so they're not affected by key bindings at all.
    # The <Key> block above only stops typed edits. On Linux/X11, middle-click
    # pastes whatever's currently selected (anywhere on screen) directly at the
    # click position — that's a MOUSE event, not a keyboard one, so it sails
    # straight past every binding above untouched. That's almost certainly the
    # "click right through" gap: a click that silently inserts text into a
    # result pane. <Button-2> is middle-click; blocking it (plus the <<Paste>>
    # virtual event some window managers route middle-click through instead)
    # closes it, same additive, no-risk-to-writes approach as everything else
    # here — left-click selection and Ctrl+C copying are completely untouched.
    try:
        for target in _clipboard_targets(widget):
            for seq in ("<BackSpace>", "<Delete>", "<Control-x>", "<Control-X>"):
                target.bind(seq, lambda e: "break")
            target.bind("<Key>", lambda e: "break")
            target.bind("<Button-2>", lambda e: "break")
            target.bind("<<Paste>>", lambda e: "break")
    except Exception:
        pass

for _widget_name in (
    "net_textbox", "sniff_textbox",
    "packet_ssh_output_box", "ssh_textbox",
    "firewall_script_box", "firewall_output_box", "pkt_test_output",
    "share_output_box", "crypto_output_box", "proto_output_box",
    "ansible_output_box",
):
    _w = globals().get(_widget_name)
    if _w is not None:
        _lb_protect_output_console(_w)

def _record_native_bootstrap_marker():
    try:
        os.makedirs(os.path.dirname(_SYS_DEPS_MARKER), exist_ok=True)
        with open(_SYS_DEPS_MARKER, "w", encoding="utf-8") as _marker_file:
            _marker_file.write("checked\n")
    except Exception:
        pass

def _start_deferred_native_bootstrap():
    """Run the existing first-run OS-tool setup after the GUI is visible."""
    if not _DEFERRED_NATIVE_BOOTSTRAP:
        return
    def _worker():
        try:
            print("[SAILFISH_OC-Rv1] Native-tool bootstrap is running in the background.", flush=True)
            _auto_install_linux_sys()
        except Exception as _exc:
            print(f"[SAILFISH_OC-Rv1] Native-tool bootstrap failed: {type(_exc).__name__}: {_exc}", file=sys.stderr, flush=True)
        finally:
            _record_native_bootstrap_marker()
    threading.Thread(target=_worker, name="SAILFISH-FirstRun-Tools", daemon=True).start()

# Keep the existing automatic tool setup, but never block first paint on apt/dnf/pacman.
if _DEFERRED_NATIVE_BOOTSTRAP:
    gui_init.after(1200, _start_deferred_native_bootstrap)

gui_init.mainloop()
