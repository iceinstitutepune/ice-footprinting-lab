"""
Terminal UI and presentation module for ICE Institute Footprinting Lab.
Provides Kali Linux styled banners, color formatting, menus, and status alerts.
"""

from __future__ import annotations

import os
import shutil
import sys
from typing import Dict, List, Optional, Tuple

# ANSI color codes
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
ITALIC = "\033[3m"
UNDERLINE = "\033[4m"

# Foreground colors
BLACK = "\033[30m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
WHITE = "\033[37m"

# Bright colors
BRIGHT_RED = "\033[91m"
BRIGHT_GREEN = "\033[92m"
BRIGHT_YELLOW = "\033[93m"
BRIGHT_BLUE = "\033[94m"
BRIGHT_MAGENTA = "\033[95m"
BRIGHT_CYAN = "\033[96m"
BRIGHT_WHITE = "\033[97m"

# Background colors
BG_BLUE = "\033[44m"
BG_DARK = "\033[40m"


def clear_screen() -> None:
    """Clear terminal screen if interactive."""
    if sys.stdout.isatty():
        os.system("clear" if os.name != "nt" else "cls")


def print_banner() -> None:
    """Display the official ICE Institute Footprinting Lab ASCII header."""
    terminal_width = shutil.get_terminal_size((80, 24)).columns
    divider = "─" * min(terminal_width, 74)

    banner_text = f"""
{BRIGHT_CYAN}  ██╗ ██████╗███████╗   ██╗███╗   ██╗███████╗████████╗██╗████████╗██╗   ██╗████████╗███████╗
  ██║██╔════╝██╔════╝   ██║████╗  ██║██╔════╝╚══██╔══╝██║╚══██╔══╝██║   ██║╚══██╔══╝██╔════╝
  ██║██║     █████╗     ██║██╔██╗ ██║███████╗   ██║   ██║   ██║   ██║   ██║   ██║   █████╗  
  ██║██║     ██╔══╝     ██║██║╚██╗██║╚════██║   ██║   ██║   ██║   ██║   ██║   ██║   ██╔══╝  
  ██║╚██████╗███████╗   ██║██║ ╚████║███████║   ██║   ██║   ██║   ╚██████╔╝   ██║   ███████╗
  ╚═╝ ╚═════╝╚══════╝   ╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝   ╚═╝    ╚═════╝    ╚═╝   ╚══════╝{RESET}
{BOLD}{BRIGHT_WHITE}              FOOTPRINTING & RECONNAISSANCE LABORATORY  •  KALI LINUX EDITION{RESET}
{DIM}{CYAN}                      ICE Institute of Cyber Excellence (Academic Platform){RESET}
{DIM}{divider}{RESET}"""
    print(banner_text)


def print_target_banner(domain: str, scope_reference: str, target_name: Optional[str] = None) -> None:
    """Display an active target indicator header."""
    name_str = f" ({target_name})" if target_name else ""
    print(f"\n{BOLD}{BG_BLUE}{BRIGHT_WHITE} [TARGET ACTIVE] {RESET} {BOLD}{BRIGHT_CYAN}{domain}{name_str}{RESET}  {DIM}| Scope: {scope_reference} | Non-Destructive Mode{RESET}\n")


def print_section(title: str) -> None:
    """Print a visually distinct section divider."""
    print(f"\n{BOLD}{BRIGHT_CYAN}──▶ {title} ◀──{RESET}")


def print_info(message: str) -> None:
    print(f"{BOLD}{BRIGHT_BLUE}[*]{RESET} {message}")


def print_success(message: str) -> None:
    print(f"{BOLD}{BRIGHT_GREEN}[+]{RESET} {message}")


def print_warning(message: str) -> None:
    print(f"{BOLD}{BRIGHT_YELLOW}[!]{RESET} {message}")


def print_error(message: str) -> None:
    print(f"{BOLD}{BRIGHT_RED}[-]{RESET} {message}")


def print_command(cmd: str) -> None:
    print(f"{DIM}{YELLOW}$ {cmd}{RESET}")


def print_observation(label: str, value: str, verified: bool = True) -> None:
    status_tag = f"{BRIGHT_GREEN}[VERIFIED]{RESET}" if verified else f"{YELLOW}[INFERRED]{RESET}"
    print(f"  {status_tag} {BOLD}{label}:{RESET} {value}")


def print_menu(title: str, options: List[Tuple[str, str]], prompt_str: str = "Select an option") -> None:
    """
    Render a clean numbered menu.
    options is a list of tuples: (option_key, description)
    """
    terminal_width = shutil.get_terminal_size((80, 24)).columns
    divider = "─" * min(terminal_width, 70)

    print(f"\n{BOLD}{WHITE}{title}{RESET}")
    print(f"{DIM}{divider}{RESET}")
    for key, desc in options:
        if key == "0":
            print(f"  {BOLD}{RED}{key:2}.{RESET} {desc}")
        elif key in ["11", "Change target"]:
            print(f"  {BOLD}{YELLOW}{key:2}.{RESET} {desc}")
        else:
            print(f"  {BOLD}{CYAN}{key:2}.{RESET} {desc}")
    print(f"{DIM}{divider}{RESET}")


def prompt_choice(prompt_str: str, valid_choices: List[str]) -> str:
    """Prompt user for choice with input sanitization."""
    while True:
        try:
            raw = input(f"{BOLD}{BRIGHT_WHITE}{prompt_str} > {RESET}").strip()
            if raw in valid_choices:
                return raw
            print(f"{RED}Invalid selection. Please choose from: {', '.join(valid_choices)}{RESET}")
        except (KeyboardInterrupt, EOFError):
            print(f"\n{YELLOW}Interrupted. Exiting to previous menu...{RESET}")
            return "0"


def pause(prompt_str: str = "Press Enter to continue...") -> None:
    """Wait for student confirmation before returning to menu."""
    try:
        input(f"\n{DIM}{prompt_str}{RESET}")
    except (KeyboardInterrupt, EOFError):
        pass


def format_table(headers: List[str], rows: List[List[str]]) -> str:
    """Format tabular data into aligned ASCII table."""
    if not headers and not rows:
        return ""
    col_widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            if idx < len(col_widths):
                col_widths[idx] = max(col_widths[idx], len(str(cell)))
            else:
                col_widths.append(len(str(cell)))

    # Header
    sep = "+" + "+".join("-" * (w + 2) for w in col_widths) + "+"
    header_line = "| " + " | ".join(f"{h:<{col_widths[i]}}" for i, h in enumerate(headers)) + " |"
    
    lines = [sep, header_line, sep]
    for row in rows:
        padded = []
        for i, w in enumerate(col_widths):
            val = str(row[i]) if i < len(row) else ""
            padded.append(f"{val:<{w}}")
        lines.append("| " + " | ".join(padded) + " |")
    lines.append(sep)
    return "\n".join(lines)
