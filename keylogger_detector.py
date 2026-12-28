"""Keylogger Detector - defensive indicator hunting (never records keys).

Run only on systems you own/are authorised to audit.
Author: mesaikrish (BTech CSE, Cyber Security).
"""
import argparse, json, os, platform, subprocess
from pathlib import Path

SUSPICIOUS = ("keylog", "keystroke", "hookdll", "keyboardhook", "spyware", "stealer",
              "hawkeye", "agenttesla", "formbook", "lokibot", "remcos", "spyeye")
RISKY_DIRS = ("\\temp\\", "/tmp/", "\\appdata\\local\\temp", "\\downloads\\", "/downloads/")

def list_processes():
    procs = []
    try:
        if platform.system() == "Windows":
            out = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=20).stdout
            for line in out.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2: procs.append({"name": parts[0], "pid": parts[1], "cmd": parts[0]})
        else:
            out = subprocess.run(["ps", "-eo", "pid,comm,args"], capture_output=True, text=True, timeout=20).stdout
            for line in out.splitlines()[1:]:
                bits = line.strip().split(None, 2)
                if len(bits) >= 2: procs.append({"pid": bits[0], "name": bits[1], "cmd": bits[2] if len(bits) > 2 else bits[1]})
    except (OSError, subprocess.TimeoutExpired):
        pass
    return procs

def check_processes(procs):
    findings = []
    for proc in procs:
        text = (proc["name"] + " " + proc["cmd"]).lower()
        for keyword in SUSPICIOUS:
            if keyword in text:
                findings.append({"severity": "HIGH", "type": "suspicious_process",
                                 "detail": f"{proc['name']} (PID {proc['pid']}) matches keylogger indicator '{keyword}'"})
                break
        if any(d in text for d in RISKY_DIRS) and proc["name"].lower() not in ("python", "python3"):
            findings.append({"severity": "MEDIUM", "type": "risky_location",
                             "detail": f"{proc['name']} (PID {proc['pid']}) runs from a temp/download folder: {proc['cmd'][:120]}"})
    return findings

def check_persistence():
    findings = []
    if platform.system() == "Windows":
        try:
            import winreg
            for hive, label in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
                try:
                    key = winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run")
                except OSError: continue
                i = 0
                while True:
                    try: name, value, _ = winreg.EnumValue(key, i); i += 1
                    except OSError: break
                    low = str(value).lower()
                    if any(k in low for k in SUSPICIOUS) or any(d in low for d in RISKY_DIRS):
                        findings.append({"severity": "HIGH", "type": "persistence",
                                         "detail": f"{label} Run entry '{name}' -> {value}"})
        except ImportError: pass
        startup = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup"
        if startup.exists():
            for item in startup.iterdir():
                if item.suffix.lower() in (".exe", ".bat", ".vbs", ".ps1"):
                    findings.append({"severity": "MEDIUM", "type": "persistence", "detail": f"Executable in Startup folder: {item.name}"})
    else:
        autostart = Path.home() / ".config/autostart"
        if autostart.exists():
            for item in autostart.glob("*.desktop"):
                text = item.read_text(errors="ignore").lower()
                if any(k in text for k in SUSPICIOUS) or "/tmp/" in text:
                    findings.append({"severity": "HIGH", "type": "persistence", "detail": f"Suspicious autostart entry: {item.name}"})
    return findings

def main():
    p = argparse.ArgumentParser(description="Keylogger indicator detector (defensive only).")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    procs = list_processes()
    findings = check_processes(procs) + check_persistence()
    report = {"platform": platform.system(), "processes_checked": len(procs), "findings": findings}
    if a.json: print(json.dumps(report, indent=2)); return
    print(f"Checked {len(procs)} process(es) on {platform.system()} + persistence locations.")
    if not findings:
        print("No keylogger indicators found. Keep antivirus updated and stay alert - no tool is perfect.")
    for f in findings: print(f"[{f['severity']}] {f['detail']}")
    if findings:
        print("\nNext steps: disconnect, full antivirus scan, change passwords from a clean device, enable MFA.")

if __name__ == "__main__":
    main()
