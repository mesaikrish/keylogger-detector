# ⌨️ Keylogger Detector

A **defensive** Python tool that hunts for indicators of keylogger/spyware activity on your own machine: suspicious process names, executables running from temp/download folders, persistence/startup entries, and known keylogging-related artefacts.

> BTech CSE (Cyber Security) portfolio project by [@mesaikrish](https://github.com/mesaikrish).
> ⚠️ **Detection only — this is not a keylogger.** It never records keystrokes. Run it only on systems you own or are authorised to audit. It complements, and never replaces, a reputable antivirus/EDR.

## Features
- Enumerates running processes (Windows `tasklist` / Linux `ps`, standard library only)
- Flags known keylogger/spyware names and hook-related keywords (`keylog`, `hook`, `spy`, `stealer` …)
- Flags executables running from risky locations (Temp, AppData, Downloads, `/tmp`)
- Checks common **persistence** locations: Windows Run registry keys & Startup folder; Linux `~/.config/autostart`, cron
- Severity-rated findings with recommended next steps
- `--json` report export; cross-platform (Windows/Linux)

## Tech Stack
Python 3.8+ · `subprocess`, `os`, `pathlib`, `argparse`, `json` (`winreg` on Windows)

## Usage
```bash
git clone https://github.com/mesaikrish/keylogger-detector.git
cd keylogger-detector
python keylogger_detector.py
python keylogger_detector.py --json > report.json
```

Example finding:
```text
[HIGH] Suspicious process: keylogger.exe (PID 4820) running from C:\Users\x\AppData\Local\Temp
[MEDIUM] Startup entry points to a temp folder: UpdateCheck -> C:\Users\x\AppData\Local\Temp\svc.exe
```

## How It Works
Keyloggers must persist and stay hidden, so they leave artefacts: odd process names, binaries in user-writable folders, and autostart entries. This tool scores those indicators of compromise (IOCs) — the same triage idea used in endpoint detection — and tells you what to investigate. False positives are possible (legitimate updaters use AppData), so verify before deleting anything.

## If You Find Something
1. Disconnect from the network; do not type passwords on the machine.
2. Run a full scan with updated antivirus; consider a clean OS reinstall for confirmed spyware.
3. Change passwords and revoke sessions from a **different, clean device**; enable MFA.

## Future Improvements
- Hash suspicious binaries and check reputation (see malware-hash-checker)
- Monitor for new persistence entries over time (baseline diffing)

## Author
**mesaikrish** — BTech CSE, Cyber Security. Open to internships and collaboration.

## Licence
MIT — free to use for learning and self-auditing.
