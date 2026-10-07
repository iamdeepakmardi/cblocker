# CBlocker

A clean, native, zero-dependency website blocker built specifically for **Omarchy Linux** (and Arch Linux). Designed for placement preparation to eliminate digital distractions and enforce a default-deny focus session.

---

## How It Works: The Simplest Practical Way on Omarchy Linux

On modern Linux distributions running `systemd-resolved` (like Omarchy / Arch), blocking all websites except a small allowlist (default-deny) is best achieved with a **lightweight native DNS proxy daemon**:

1. **Why not `/etc/hosts`?**  
   `/etc/hosts` only supports exact hostname-to-IP mappings. It **cannot** do wildcards or "block everything except X" (default-deny). You cannot list millions of internet domains.
2. **Why not raw IP firewalling (`iptables`/`nftables`) alone?**  
   Modern websites like ChatGPT and LeetCode run behind CDNs (Cloudflare, AWS) with thousands of dynamically rotating IP addresses. Hardcoded IP blocks break dynamically routed web apps.
3. **The Native DNS Proxy Solution (`cblocker-daemon`):**  
   - Runs a zero-overhead local DNS server on `127.0.0.1:53` via a systemd background service (`cblocker.service`).
   - When a session starts, `/etc/resolv.conf` safely points to `127.0.0.1`.
   - **Allowed domains** (and subdomains) are forwarded to upstream DNS resolvers (e.g. `1.1.1.1`, `8.8.8.8`, system DNS) and resolve normally.
   - **All other domains** instantly return `NXDOMAIN` (Name Error). Browsers fail fast without timeouts.
   - **Persistence:** The session timer, status, and allowlist are persisted in `/var/lib/cblocker/state.json`. If you reboot the laptop, the systemd service starts automatically and resumes blocking. When 20 days elapse, it automatically stops and restores default DNS.
   - **Independent TUI:** The curses terminal interface talks to the background service via a UNIX socket (`/run/cblocker/cblocker.sock`). You can open, close, and restart the TUI anytime with `q` without interrupting active blocking.

---

## Pre-Configured Placement Allowlist

By default, the following domains are allowed:
- `chatgpt.com`
- `oaistatic.com` *(essential CDN for ChatGPT UI, scripts, and fonts)*
- `oaiusercontent.com` *(ChatGPT user uploads & generated media)*
- `openai.com` *(ChatGPT authentication and API endpoints)*
- `leetcode.com`
- `assets.leetcode.com` *(LeetCode static frontend assets)*
- `erp.iitkgp.ac.in`
- `iitkgp.ac.in`

*(You can add or remove any domain at any time using the TUI or CLI.)*

---

## Installation

Run the installation script with sudo:

```bash
cd /home/belikedeep/dev/cblocker
sudo ./install.sh
```

This will:
1. Install binaries to `/opt/cblocker` and symlink `/usr/local/bin/cblocker`.
2. Install and enable `cblocker.service` via `systemctl`.
3. Start the background daemon.

---

## Usage

### 1. Interactive TUI (No sudo needed)

Simply run:

```bash
cblocker
```

#### TUI Keyboard Shortcuts:
| Key | Action |
|-----|--------|
| `S` | **Start Session**: Prompts for duration in days (default: 20) |
| `X` | **Stop Session**: Restores full internet access |
| `A` | **Add Website**: Enter domain (e.g. `github.com`) |
| `D` | **Delete Website**: Remove selected domain from allowlist |
| `R` | **Emergency Recovery**: Instantly reverts DNS to system default |
| `↑` / `↓` or `k` / `j` | Navigate allowed websites list |
| `Q` | **Exit TUI**: Closes interface (**blocking stays active in background!**) |

---

### 2. Command Line Interface (CLI)

You can also control everything directly from scripts or shell shortcuts:

```bash
# Check status and remaining time
cblocker status

# Start a 20-day placement session
cblocker start 20

# Stop session and restore normal internet
cblocker stop

# Add an allowed domain
cblocker add github.com

# Remove an allowed domain
cblocker remove github.com

# Emergency DNS recovery
cblocker restore
```

---

## Emergency Recovery Options

If you ever experience network issues or need to restore standard internet access immediately:

1. **Via CLI / TUI:**
   ```bash
   cblocker restore
   ```
2. **Via Standalone Recovery Script (works even if daemon is stopped):**
   ```bash
   sudo /opt/cblocker/recovery.sh
   # or from this directory:
   sudo ./recovery.sh
   ```
3. **Manual 1-Line Fallback:**
   ```bash
   sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
   ```

---

## Uninstallation

To cleanly remove CBlocker, restore your original DNS, and remove the systemd service:

```bash
sudo ./uninstall.sh
```
