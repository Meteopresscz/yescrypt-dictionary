# yescrypt-dictionary - a simple yescrypt cracker

A simple program that guesses a yescrypt-hashed password (`$y$` `/etc/shadow` format).

Yescrypt is default `shadow` format in Debian since version 12.

You can expect about 1000 tries per second with a mid-range 2025-era CPU.

AI content warning: This simple project has been created using Codex.

## Installation
Install dependencies with pip:

```bash
pip install -r requirements.txt
```

## Usage

Reads wordlist from stdin (so you can pipe in compressed wordlist), outputs to `output.txt` (and stdout).

Example hash:
```bash
$ cat wordlist.txt | ./yescrypt-dictionary.py --hash '$y$j9T$EC0Heacinx6Y7B5l15A/J1$C4qb9O6LJo5qjr9XTtV.q3L/m8CClo22d.cdhO8.zLB'
FOUND: sunshine
```

If you need a wordlist, check [Probable-Wordlists](https://github.com/berzerk0/Probable-Wordlists).
