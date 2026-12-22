"""
Sentinel AI Gateway Windows setup wizard (Tkinter).

Copies the bundled application into a per-user install directory and can create
a Desktop shortcut. build_installer.bat packages this wizard together with the
PyInstaller build of the application.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

APP_NAME = "Sentinel AI Gateway"
APP_DIR_NAME = "Sentinel_AI_Gateway"
APP_EXE_NAME = "Sentinel_AI_Gateway.exe"
SHORTCUT_NAME = f"{APP_NAME}.lnk"


def payload_dir() -> Path:
    """Directory holding the built application that the wizard installs."""
    if getattr(sys, "frozen", False):
        bundle_root = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        return bundle_root / APP_DIR_NAME
    return Path(__file__).resolve().parents[1] / "dist" / APP_DIR_NAME


def install_dir() -> Path:
    """Per-user install location (no administrator rights required)."""
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "Programs" / APP_NAME


PAYLOAD = payload_dir()
INSTALL_DIR = install_dir()


# ---------------------------------------------------------------------------
# Colors / theme
# ---------------------------------------------------------------------------

BG = "#0d1117"
PANEL = "#161b22"
BORDER = "#30363d"
TEXT = "#e6edf3"
MUTED = "#8b949e"
ACCENT = "#1f6feb"
ACCENT_HOVER = "#388bfd"
OK = "#3fb950"
ERR = "#f85149"
LOG_BG = "#010409"


class SentinelSetup(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Sentinel AI Gateway Setup")
        self.geometry("600x600")
        self.minsize(600, 600)
        self.configure(bg=BG)
        self.resizable(True, True)

        self._installing = False
        self._done = False

        self._build_style()
        self._build_ui()

    def _build_style(self) -> None:
        style = ttk.Style(self)
        with contextlib.suppress(Exception):
            style.theme_use("clam")
        style.configure(
            "Accent.Horizontal.TProgressbar",
            troughcolor=PANEL,
            background=ACCENT,
            bordercolor=BORDER,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
        )
        style.configure(
            "Dark.TFrame",
            background=BG,
        )

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        header.pack(fill="x", padx=0, pady=0)

        brand = tk.Frame(header, bg=PANEL)
        brand.pack(fill="x", padx=20, pady=16)

        logo = tk.Canvas(brand, width=40, height=40, bg=PANEL, highlightthickness=0)
        logo.pack(side="left")
        logo.create_oval(2, 2, 38, 38, fill=ACCENT, outline="")
        logo.create_text(20, 20, text="S", fill="white", font=("Segoe UI", 14, "bold"))

        titles = tk.Frame(brand, bg=PANEL)
        titles.pack(side="left", padx=12)
        tk.Label(
            titles,
            text="Sentinel AI Gateway Setup",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 16, "bold"),
        ).pack(anchor="w")
        tk.Label(
            titles,
            text="Defensive Security Gateway for Autonomous AI Agents — Windows Installer",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
        ).pack(anchor="w")

        # Pack footer first so Install/Finish are never clipped by the expanding body
        footer = tk.Frame(self, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        footer.pack(fill="x", side="bottom")

        self.create_shortcut_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            footer,
            text="Create a Desktop Shortcut",
            variable=self.create_shortcut_var,
            bg=PANEL,
            fg=TEXT,
            activebackground=PANEL,
            activeforeground=TEXT,
            selectcolor=PANEL,
            highlightthickness=0,
            font=("Segoe UI", 10),
            cursor="hand2",
        ).pack(anchor="w", padx=20, pady=(12, 0))

        self.install_btn = tk.Button(
            footer,
            text="Install",
            command=self._on_install,
            bg=ACCENT,
            fg="white",
            activebackground=ACCENT_HOVER,
            activeforeground="white",
            relief="flat",
            bd=0,
            padx=22,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        self.install_btn.pack(pady=10)

        self.finish_btn = tk.Button(
            footer,
            text="Finish",
            command=self.destroy,
            bg=ACCENT,
            fg="white",
            activebackground=ACCENT_HOVER,
            activeforeground="white",
            relief="flat",
            bd=0,
            padx=22,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            state="disabled",
        )
        self.finish_btn.pack(pady=10)
        self.finish_btn.pack_forget()

        self.cancel_btn = tk.Button(
            footer,
            text="Cancel",
            command=self._on_cancel,
            bg=PANEL,
            fg=TEXT,
            activebackground=BORDER,
            activeforeground=TEXT,
            relief="flat",
            bd=0,
            padx=18,
            pady=8,
            font=("Segoe UI", 10),
            cursor="hand2",
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self.cancel_btn.pack(pady=(0, 12))

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20, pady=16)

        tk.Label(
            body,
            text=f"Install location:\n{INSTALL_DIR}",
            bg=BG,
            fg=MUTED,
            justify="left",
            font=("Consolas", 9),
            anchor="w",
        ).pack(fill="x", pady=(0, 10))

        self.progress = ttk.Progressbar(
            body,
            mode="determinate",
            maximum=100,
            style="Accent.Horizontal.TProgressbar",
        )
        self.progress.pack(fill="x", pady=(0, 8))

        self.status = tk.Label(
            body,
            text="Ready to install.",
            bg=BG,
            fg=TEXT,
            anchor="w",
            font=("Segoe UI", 10),
        )
        self.status.pack(fill="x", pady=(0, 8))

        log_frame = tk.Frame(body, bg=BORDER, bd=0)
        log_frame.pack(fill="both", expand=True)

        self.log = tk.Text(
            log_frame,
            bg=LOG_BG,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=("Consolas", 9),
            wrap="word",
            height=12,
            padx=10,
            pady=8,
        )
        scroll = tk.Scrollbar(log_frame, command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        self.log.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.log.configure(state="disabled")

    # ----- logging helpers -----

    def _append_log(self, line: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", line + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def log_line(self, line: str) -> None:
        self.after(0, self._append_log, line.rstrip("\n"))

    def set_status(self, text: str) -> None:
        self.after(0, lambda: self.status.configure(text=text))

    def set_progress(self, value: float) -> None:
        self.after(0, lambda: self.progress.configure(value=value))

    # ----- install steps -----

    def _copy_payload(self) -> None:
        files = [p for p in PAYLOAD.rglob("*") if p.is_file()]
        total = len(files)
        self.log_line(f"Copying {total} files to {INSTALL_DIR}")
        for index, source in enumerate(files, start=1):
            destination = INSTALL_DIR / source.relative_to(PAYLOAD)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            if index % 25 == 0 or index == total:
                self.set_progress(10 + 70 * index / total)

    def _create_desktop_shortcut(self, target: Path) -> None:
        def ps_quote(value: Path | str) -> str:
            return "'" + str(value).replace("'", "''") + "'"

        script = (
            "$desktop = [Environment]::GetFolderPath('Desktop'); "
            f"$link = Join-Path $desktop {ps_quote(SHORTCUT_NAME)}; "
            "$shell = New-Object -ComObject WScript.Shell; "
            "$shortcut = $shell.CreateShortcut($link); "
            f"$shortcut.TargetPath = {ps_quote(target)}; "
            f"$shortcut.WorkingDirectory = {ps_quote(target.parent)}; "
            "$shortcut.Save()"
        )
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            self.log_line("Desktop shortcut created.")
        else:
            self.log_line(
                f"Warning: desktop shortcut failed: {result.stderr.strip() or result.returncode}"
            )

    def _install_pipeline(self, create_shortcut: bool) -> None:
        self.set_status("Checking installer payload…")
        self.set_progress(5)
        if not (PAYLOAD / APP_EXE_NAME).exists():
            raise RuntimeError(f"Application bundle not found: {PAYLOAD}")

        self.set_status("Copying application files…")
        self.set_progress(10)
        self._copy_payload()

        installed_exe = INSTALL_DIR / APP_EXE_NAME
        if not installed_exe.exists():
            raise RuntimeError(f"{APP_EXE_NAME} was not found after copying.")

        self.set_status("Creating Desktop shortcut…")
        self.set_progress(90)
        if create_shortcut:
            self._create_desktop_shortcut(installed_exe)
        else:
            self.log_line("Desktop shortcut skipped (unchecked).")

        self.set_status("Installation complete.")
        self.set_progress(100)
        self.log_line("")
        self.log_line(f"=== {APP_NAME} installed successfully ===")
        self.log_line(f"Launch: {installed_exe}")

    def _on_install(self) -> None:
        if self._done or self._installing:
            return
        self._installing = True
        # Capture checkbox state on the UI thread before starting the worker
        create_shortcut = bool(self.create_shortcut_var.get())
        self.install_btn.configure(state="disabled", text="Installing…")
        self.finish_btn.configure(state="disabled")
        self.cancel_btn.configure(state="disabled")

        def worker(create_shortcut: bool) -> None:
            try:
                self._install_pipeline(create_shortcut)
            except Exception as exc:
                # Python unbinds `exc` when the except block ends, so build the
                # message now instead of referencing `exc` from the deferred callback.
                error_message = f"Install failed:\n{exc}"
                self.log_line(f"ERROR: {exc}")
                self.set_status("Installation failed.")
                self.after(
                    0,
                    lambda: messagebox.showerror("Sentinel AI Gateway Setup", error_message),
                )
                self.after(
                    0,
                    lambda: self.install_btn.configure(state="normal", text="Retry"),
                )
                self.after(0, lambda: self.cancel_btn.configure(state="normal"))
                self._installing = False
                return

            self._done = True
            self._installing = False

            def finish_ui() -> None:
                self.install_btn.pack_forget()
                self.finish_btn.pack(pady=10)
                self.finish_btn.config(state=tk.NORMAL)
                self.cancel_btn.configure(state="disabled")
                messagebox.showinfo(
                    "Sentinel AI Gateway Setup",
                    "Installation complete!\n\nLaunch Sentinel AI Gateway from the Desktop "
                    "shortcut or from the install folder.",
                )

            self.after(0, finish_ui)

        threading.Thread(target=worker, args=(create_shortcut,), daemon=True).start()

    def _on_cancel(self) -> None:
        if self._installing and not messagebox.askyesno(
            "Sentinel AI Gateway Setup",
            "Installation is in progress. Exit anyway?",
        ):
            return
        self.destroy()


def main() -> None:
    app = SentinelSetup()
    app.mainloop()


if __name__ == "__main__":
    main()
