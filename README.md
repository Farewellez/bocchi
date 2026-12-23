# bocchi
<img width="735" height="893" alt="image" src="https://github.com/user-attachments/assets/b73072e2-4b03-4978-8662-ec8ea26db0ff" />


A silly, zero-dependency Python utility library for CTF challenges — mainly built around the tools, helpers, and terminal quality-of-life stuff I frequently use in **Cryptography** challenges.

Inspired by the personal one-liner solver workflow popularized by `from wrth import *` (Wrth).

## Features

- **Zero dependencies** — pure Python standard library (`>= 3.10`).
- **Crypto helpers** — `long_to_bytes(n, blocksize=0)` (drop-in compatible with `Crypto.Util.number.long_to_bytes`) and `bytes_to_long(data)`.
- **Live speech-bubble progress bar (`progress`)** — `tqdm`-style iterable & context manager with ETA, iteration speed, optional postfix, and character expressions that change as progress climbs (`0–30%` panic, `31–80%` focus, `81–100%` hyped).
- **`pwntools`-friendly** — automatically unwraps `pwnlib.term`'s stdout wrapper so ANSI cursor redraws work cleanly alongside `from pwn import *` without needing `PWNLIB_NOTERM=1`.
- **Colored ASCII celebration banners (`solved`, `banner`, `render`)** — 24-bit truecolor terminal portraits (`bocchi`, `yoimiya`, `kurumi`) with a clean, copyable `Flag:` line.
- **Built-in CLI** — run demos or print banners directly from the terminal.

## Installation

Install directly from GitHub:

```bash
pip install git+[https://github.com/Farewellez/bocchi.git](https://github.com/Farewellez/bocchi.git)
```

Or install locally in editable mode for development:

```bash
git clone [https://github.com/Farewellez/bocchi.git](https://github.com/Farewellez/bocchi.git)
cd bocchi
pip install -e .
```

## Quick Start

### Basic CTF Solver

```python
from bocchi import *

for i in progress(range(100), desc="solving", clear=True):
    ...

flag = long_to_bytes(recovered_int)
solved(flag)
```

### Manual Progress & Optional Postfix

```python
from bocchi import progress, solved

with progress(total=1000, desc="bruteforce", character="bocchi", clear=True) as bar:
    for cand in range(1000):
        # ...
        bar.update(1, info=f"0x{cand:x}")

solved("crypto{example}", character="kurumi", message="first blood!\nez")
```

For loops with an unknown length (`while True` / generators), omit `total`:

```python
with progress(desc="searching", character="kurumi") as bar:
    while not found:
        ...
        bar.update(1)
```

### CLI Usage

```bash
# Run a live progress bar + celebration banner demo
bocchi --demo

# Print a banner with a flag
bocchi "crypto{example}"

# Pick character, width, or custom bubble message
bocchi -c yoimiya -w 48 -m "pwned!\ngg" "crypto{example}"

# List available characters
bocchi --list
```

## Available Characters

| Character | Portrait (`solved` / `banner`) | Live Progress Expressions (`progress`) |
| --- | :---: | :---: |
| `bocchi` | Yes | 3 expressions (panic / focus / hyped) |
| `yoimiya` | Yes | Default portrait + themed bar |
| `kurumi` | Yes | Default portrait + themed bar |

> **Environment notes:** Respects standard `NO_COLOR` (non-empty disables ANSI color) and automatically falls back to plain output when piped to a file.

## Roadmap

This is a growing personal toolkit for CTF crypto solves — planned additions include common number theory / modular arithmetic helpers, connection wrappers, and multi-expression progress sprites for `yoimiya` and `kurumi`.

## Credits & Disclaimer

This is a non-commercial hobby project for CTF competitions. All anime/game characters and artwork used to generate the ASCII portraits belong to their respective creators and artists.
