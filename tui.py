#!/usr/bin/env python3
"""
cblocker - Terminal User Interface (TUI)
Clean, minimal curses interface for managing website blocking sessions.
Runs independently of the background daemon.
"""

import curses
import time
import datetime
import sys
from typing import List, Optional
from client import CBlockerClient


def format_remaining_time(seconds: float) -> str:
    if seconds <= 0:
        return "Expired / None"
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    secs = int(seconds % 60)

    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0 or days > 0:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def format_datetime(timestamp: float) -> str:
    if timestamp <= 0:
        return "N/A"
    dt = datetime.datetime.fromtimestamp(timestamp)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def draw_progress_bar(width: int, percent: float) -> str:
    width = max(10, width)
    filled = int(width * (percent / 100.0))
    filled = min(width, max(0, filled))
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}] {percent:.1f}%"


class CBlockerTUI:
    def __init__(self, stdscr):
        self.stdscr = stdscr
        self.client = CBlockerClient()
        self.selected_idx = 0
        self.scroll_offset = 0
        self.status_message = ""
        self.status_msg_time = 0.0

        # Colors setup
        curses.start_color()
        curses.use_default_colors()
        curses.curs_set(0)  # hide cursor by default
        self.stdscr.timeout(1000)  # 1-second timeout for non-blocking loop

        # Initialize color pairs
        curses.init_pair(1, curses.COLOR_GREEN, -1)   # Active / Success
        curses.init_pair(2, curses.COLOR_RED, -1)     # Error / Inactive
        curses.init_pair(3, curses.COLOR_CYAN, -1)    # Headers / Info
        curses.init_pair(4, curses.COLOR_YELLOW, -1)  # Warnings / Prompts
        curses.init_pair(5, curses.COLOR_BLACK, curses.COLOR_CYAN)  # Selected row
        curses.init_pair(6, curses.COLOR_WHITE, -1)   # Standard text

    def set_message(self, msg: str):
        self.status_message = msg
        self.status_msg_time = time.time()

    def get_input_string(self, prompt: str) -> str:
        """Prompt user for a text input line in a clean input bar."""
        h, w = self.stdscr.getmaxyx()
        y = h - 2
        self.stdscr.move(y, 0)
        self.stdscr.clrtoeol()
        self.stdscr.attron(curses.color_pair(4) | curses.A_BOLD)
        self.stdscr.addstr(y, 2, prompt[:w - 4])
        self.stdscr.attroff(curses.color_pair(4) | curses.A_BOLD)

        prompt_len = len(prompt) + 2
        curses.curs_set(1)  # show cursor
        curses.echo()
        self.stdscr.timeout(-1)  # blocking wait for input

        try:
            inp = self.stdscr.getstr(y, prompt_len, 60).decode("utf-8", errors="ignore").strip()
        except Exception:
            inp = ""
        finally:
            curses.noecho()
            curses.curs_set(0)
            self.stdscr.timeout(1000)

        return inp

    def ask_confirm(self, prompt: str) -> bool:
        """Prompt user for y/N confirmation."""
        h, w = self.stdscr.getmaxyx()
        y = h - 2
        self.stdscr.move(y, 0)
        self.stdscr.clrtoeol()
        self.stdscr.attron(curses.color_pair(4) | curses.A_BOLD)
        self.stdscr.addstr(y, 2, prompt[:w - 4])
        self.stdscr.attroff(curses.color_pair(4) | curses.A_BOLD)
        self.stdscr.refresh()

        self.stdscr.timeout(-1)
        ch = self.stdscr.getch()
        self.stdscr.timeout(1000)
        return ch in (ord('y'), ord('Y'))

    def run(self):
        while True:
            # Handle terminal resize
            if curses.is_term_resized(*self.stdscr.getmaxyx()):
                curses.resizeterm(*self.stdscr.getmaxyx())

            h, w = self.stdscr.getmaxyx()
            self.stdscr.erase()

            # Minimum terminal size check
            if h < 16 or w < 60:
                self.stdscr.addstr(0, 0, "Terminal too small. Please enlarge window (min 60x16).")
                self.stdscr.refresh()
                ch = self.stdscr.getch()
                if ch in (ord('q'), ord('Q')):
                    break
                continue

            # Fetch state from daemon
            resp = self.client.get_status()
            daemon_ok = (resp.get("status") == "ok")
            data = resp.get("data", {}) if daemon_ok else {}

            active = data.get("active", False)
            remaining = data.get("remaining_seconds", 0.0)
            duration = data.get("duration_seconds", 20 * 86400.0)
            start_time = data.get("start_time", 0.0)
            end_time = data.get("end_time", 0.0)
            allowlist: List[str] = data.get("allowlist", [])

            # Draw Header
            self.draw_header(w)

            # Draw Status Section
            cur_y = self.draw_status(3, w, daemon_ok, active, remaining, duration, start_time, end_time)

            # Draw Allowed Websites Section
            cur_y = self.draw_allowlist(cur_y + 1, h, w, allowlist)

            # Draw Status Message (if any)
            if self.status_message and (time.time() - self.status_msg_time < 5.0):
                msg_y = h - 3
                self.stdscr.attron(curses.color_pair(3) | curses.A_BOLD)
                self.stdscr.addstr(msg_y, 2, f"ℹ {self.status_message}"[:w - 4])
                self.stdscr.attroff(curses.color_pair(3) | curses.A_BOLD)

            # Draw Shortcut Footer
            self.draw_footer(h - 2, w)

            self.stdscr.refresh()

            # Handle Input
            ch = self.stdscr.getch()
            if ch == -1:
                continue

            if ch in (ord('q'), ord('Q')):
                break

            elif ch in (curses.KEY_UP, ord('k')):
                if allowlist:
                    self.selected_idx = max(0, self.selected_idx - 1)

            elif ch in (curses.KEY_DOWN, ord('j')):
                if allowlist:
                    self.selected_idx = min(len(allowlist) - 1, self.selected_idx + 1)

            elif ch in (ord('s'), ord('S')):
                # Start session
                inp = self.get_input_string("Enter session duration in days [default: 20]: ")
                days = 20.0
                if inp:
                    try:
                        days = float(inp)
                    except ValueError:
                        self.set_message("Invalid number of days. Cancelled.")
                        continue
                res = self.client.start_session(days)
                if res.get("status") == "ok":
                    self.set_message(f"Blocking session started for {days:.1f} days!")
                else:
                    self.set_message(f"Error: {res.get('message')}")

            elif ch in (ord('x'), ord('X')):
                # Stop session
                if not active:
                    self.set_message("No active session to stop.")
                    continue
                if self.ask_confirm("Stop blocking session and restore full internet? [y/N]: "):
                    res = self.client.stop_session()
                    if res.get("status") == "ok":
                        self.set_message("Session stopped. Full internet access restored.")
                    else:
                        self.set_message(f"Error: {res.get('message')}")

            elif ch in (ord('a'), ord('A')):
                # Add domain
                inp = self.get_input_string("Enter domain to allow (e.g. github.com): ")
                if inp:
                    res = self.client.add_domain(inp)
                    if res.get("status") == "ok":
                        self.set_message(f"Added '{inp}' to allowlist.")
                        # Scroll to bottom to show newly added domain
                        self.selected_idx = len(allowlist)
                    else:
                        self.set_message(f"Error: {res.get('message')}")

            elif ch in (ord('d'), ord('D'), curses.KEY_DC):
                # Remove selected domain
                if not allowlist or self.selected_idx >= len(allowlist):
                    self.set_message("No domain selected to remove.")
                    continue
                target = allowlist[self.selected_idx]
                if self.ask_confirm(f"Remove '{target}' from allowlist? [y/N]: "):
                    res = self.client.remove_domain(target)
                    if res.get("status") == "ok":
                        self.set_message(f"Removed '{target}'.")
                        if self.selected_idx >= len(allowlist) - 1:
                            self.selected_idx = max(0, len(allowlist) - 2)
                    else:
                        self.set_message(f"Error: {res.get('message')}")

            elif ch in (ord('r'), ord('R')):
                # Emergency recovery
                if self.ask_confirm("EMERGENCY RECOVERY: Immediately restore default DNS? [y/N]: "):
                    res = self.client.restore_dns()
                    if res.get("status") == "ok":
                        self.set_message("DNS restored to system default.")
                    else:
                        self.set_message(f"Recovery failed: {res.get('message')}")

    def draw_header(self, width: int):
        title = " CBLOCKER — Placement Focus & Website Blocker "
        bar = "═" * width
        self.stdscr.attron(curses.color_pair(3) | curses.A_BOLD)
        self.stdscr.addstr(0, 0, bar[:width])
        pad = max(0, (width - len(title)) // 2)
        self.stdscr.addstr(1, 0, " " * width)
        self.stdscr.addstr(1, pad, title[:width - pad])
        self.stdscr.addstr(2, 0, bar[:width])
        self.stdscr.attroff(curses.color_pair(3) | curses.A_BOLD)

    def draw_status(self, start_y: int, width: int, daemon_ok: bool, active: bool,
                    remaining: float, duration: float, start_time: float, end_time: float) -> int:
        y = start_y

        # Daemon health
        if not daemon_ok:
            self.stdscr.attron(curses.color_pair(2) | curses.A_BOLD)
            self.stdscr.addstr(y, 2, "⚠ DAEMON OFFLINE — Run: sudo systemctl start cblocker"[:width - 4])
            self.stdscr.attroff(curses.color_pair(2) | curses.A_BOLD)
            return y + 2

        # Status badge
        self.stdscr.addstr(y, 2, "Status: ")
        if active:
            self.stdscr.attron(curses.color_pair(1) | curses.A_BOLD)
            self.stdscr.addstr(y, 10, "● ACTIVE — ALL WEBSITES BLOCKED EXCEPT ALLOWLIST")
            self.stdscr.attroff(curses.color_pair(1) | curses.A_BOLD)
        else:
            self.stdscr.attron(curses.color_pair(4) | curses.A_BOLD)
            self.stdscr.addstr(y, 10, "○ INACTIVE — Full internet access available")
            self.stdscr.attroff(curses.color_pair(4) | curses.A_BOLD)
        y += 1

        # Session Time Details
        if active:
            rem_str = format_remaining_time(remaining)
            elapsed = duration - remaining
            pct = min(100.0, max(0.0, (elapsed / duration) * 100.0)) if duration > 0 else 0.0

            self.stdscr.addstr(y, 2, f"Remaining: ")
            self.stdscr.attron(curses.color_pair(1) | curses.A_BOLD)
            self.stdscr.addstr(y, 13, rem_str)
            self.stdscr.attroff(curses.color_pair(1) | curses.A_BOLD)

            # Countdown progress bar
            bar_w = min(30, width - 40)
            if bar_w > 10:
                pbar = draw_progress_bar(bar_w, pct)
                self.stdscr.addstr(y, 13 + len(rem_str) + 3, pbar)
            y += 1

            self.stdscr.attron(curses.A_DIM)
            self.stdscr.addstr(y, 2, f"Started: {format_datetime(start_time)}   |   Ends: {format_datetime(end_time)}"[:width - 4])
            self.stdscr.attroff(curses.A_DIM)
            y += 1
        else:
            self.stdscr.attron(curses.A_DIM)
            self.stdscr.addstr(y, 2, "Press [S] to start a 20-day placement focus session.")
            self.stdscr.attroff(curses.A_DIM)
            y += 1

        return y

    def draw_allowlist(self, start_y: int, max_h: int, width: int, allowlist: List[str]) -> int:
        y = start_y
        self.stdscr.attron(curses.color_pair(3) | curses.A_BOLD)
        header_text = f"Allowed Websites ({len(allowlist)})"
        self.stdscr.addstr(y, 2, f"─── {header_text} ───"[:width - 4])
        self.stdscr.attroff(curses.color_pair(3) | curses.A_BOLD)
        y += 1

        available_lines = max_h - y - 4
        if available_lines <= 0:
            return y

        # Clamp selection index
        if allowlist:
            self.selected_idx = max(0, min(self.selected_idx, len(allowlist) - 1))
            if self.selected_idx < self.scroll_offset:
                self.scroll_offset = self.selected_idx
            elif self.selected_idx >= self.scroll_offset + available_lines:
                self.scroll_offset = self.selected_idx - available_lines + 1
        else:
            self.selected_idx = 0
            self.scroll_offset = 0

        visible_items = allowlist[self.scroll_offset : self.scroll_offset + available_lines]

        if not allowlist:
            self.stdscr.attron(curses.color_pair(4))
            self.stdscr.addstr(y, 4, "(No allowed websites! All internet blocked during session.)")
            self.stdscr.attroff(curses.color_pair(4))
            return y + 1

        for i, domain in enumerate(visible_items):
            actual_idx = self.scroll_offset + i
            is_selected = (actual_idx == self.selected_idx)
            prefix = " > " if is_selected else "   "
            line_str = f"{prefix}{actual_idx + 1:2d}. {domain}"

            if is_selected:
                self.stdscr.attron(curses.color_pair(5) | curses.A_BOLD)
                self.stdscr.addstr(y, 2, line_str[:width - 4].ljust(min(width - 4, 45)))
                self.stdscr.attroff(curses.color_pair(5) | curses.A_BOLD)
            else:
                self.stdscr.addstr(y, 2, line_str[:width - 4])
            y += 1

        return y

    def draw_footer(self, footer_y: int, width: int):
        shortcuts = [
            ("[S]", "Start"),
            ("[X]", "Stop"),
            ("[A]", "Add"),
            ("[D]", "Remove"),
            ("[R]", "Restore"),
            ("[Q]", "Exit TUI"),
        ]
        line = " "
        for key, desc in shortcuts:
            line += f"{key} {desc}   "

        self.stdscr.attron(curses.color_pair(3) | curses.A_BOLD)
        self.stdscr.addstr(footer_y, 0, "─" * width)
        self.stdscr.attroff(curses.color_pair(3) | curses.A_BOLD)

        self.stdscr.addstr(footer_y + 1, 2, line[:width - 4])


def main():
    try:
        curses.wrapper(lambda stdscr: CBlockerTUI(stdscr).run())
    except KeyboardInterrupt:
        pass
    print("Exited CBlocker TUI. Note: Background blocking continues if active!")


if __name__ == "__main__":
    main()
