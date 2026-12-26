import ollama, subprocess, re
from collections import Counter

BOT_NAME = "Basha"
USER_NAME = "Minhaj"
ALLOWED = ("127.0.0.1", "localhost")  # only machines you own


def run(cmd, timeout=300):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
        return r.stdout, r.stderr, r.returncode
    except Exception as e:
        return "", str(e), 1


def port_scan(host, versions=False):
    if host not in ALLOWED:
        return "Host not allowed. Only your own machines."
    cmd = ["nmap", "-F", host]
    if versions:
        cmd = ["nmap", "-sV", "-F", host]
    return run(cmd)[0]


# ---------------- logs ----------------
FAIL_KEYS = ("authentication failure", "Failed password",
             "FAILED LOGIN", "Invalid user")


def log_report():
    out, err, code = run(["journalctl", "--no-pager",
                          "--since", "7 days ago"])
    if code != 0 and not out:
        return "Could not read the system log: " + err.strip()[:200], ""
    fails = [l for l in out.splitlines()
             if any(k in l for k in FAIL_KEYS)]
    if not fails:
        return "No failed login attempts found in the last 7 days.", ""
    days = Counter(" ".join(l.split()[:2]) for l in fails)
    progs = Counter()
    for l in fails:
        t = l.split()
        name = t[4].split("[")[0].rstrip(":") if len(t) > 4 else "unknown"
        progs[name] += 1
    ips = set()
    for l in fails:
        ips.update(re.findall(r"rhost=(\d{1,3}(?:\.\d{1,3}){3})", l))
        ips.update(re.findall(r"from (\d{1,3}(?:\.\d{1,3}){3})", l))
    last = " ".join(fails[-1].split()[:3])
    facts = (f"Failed login events in the last 7 days: {len(fails)}\n"
             "By day: " + ", ".join(f"{d} = {n}" for d, n in days.items()) + "\n"
             "By program: " + ", ".join(f"{p} = {n}" for p, n in progs.items()) + "\n"
             f"Most recent: {last}\n")
    if ips:
        facts += "ATTENTION: remote addresses involved: " + ", ".join(sorted(ips))
    else:
        facts += ("No remote addresses involved (all failures "
                  "happened on this computer).")
    return facts, "\n".join(fails[-5:])


# ---------------- processes ----------------
HINTS = {
    "llama-server": "Ollama AI model (it answers Basha, so it is busy while thinking)",
    "ollama": "Ollama service (runs the AI models)",
    "Xorg": "display server (draws your screen)",
    "xfwm4": "window manager (windows and desktop)",
    "python": "a Python program (probably Basha itself)",
    "VBoxClient": "VirtualBox guest helper",
    "VBoxDRMClient": "VirtualBox guest helper",
    "wrapper-2.0": "desktop panel plugin helper",
    "kswapd0": "kernel memory manager",
    "systemd": "system and service manager",
    "zsh": "your terminal shell (where you type commands)",
    "bash": "your terminal shell (where you type commands)",
}


def processes():
    out = run(["ps", "-eo", "pid,user,%cpu,%mem,comm",
               "--sort=-%cpu"])[0]
    rows = [r for r in out.splitlines()[1:]
            if r.strip() and r.split(None, 4)[-1].strip() != "ps"][:5]
    lines = []
    for i, r in enumerate(rows, 1):
        p = r.split(None, 4)
        if len(p) < 5:
            continue
        pid, user, cpu, mem, comm = p
        hint = HINTS.get(comm, "no hint available")
        lines.append(f"{i}. {comm} (user {user}, pid {pid}): "
                     f"CPU {cpu}%, memory {mem}% - {hint}")
    return ("Top 5 processes by CPU (CPU% is the average since each "
            "process started):\n" + "\n".join(lines)), ""


# ---------------- connections ----------------
KNOWN = {
    11434: "Ollama AI server (used by Basha)",
    22: "SSH", 80: "web server (HTTP)", 443: "web server (HTTPS)",
    3306: "MySQL", 5432: "PostgreSQL", 53: "DNS",
    631: "printing (CUPS)", 68: "DHCP client",
}


def split_addr(a):
    host, port = a.rsplit(":", 1)
    return host.strip("[]").split("%")[0], port


def connections():
    out = run(["ss", "-tulnp"])[0]
    listen, local_n, open_n, exposed = [], 0, 0, []
    for line in out.splitlines():
        t = line.split()
        if len(t) < 5 or t[0] == "Netid":
            continue
        host, port = split_addr(t[4])
        label = KNOWN.get(int(port), "") if port.isdigit() else ""
        m = re.search(r'users:\(\("([^"]+)"', line)
        prog = m.group(1) if m else "unknown (needs sudo to see)"
        is_local = host.startswith("127.") or host == "::1"
        if is_local:
            local_n += 1
        else:
            open_n += 1
            exposed.append(f"{host}:{port}")
        scope = "this computer only" if is_local else "REACHABLE FROM OUTSIDE"
        listen.append(f"- {t[0]} {host}:{port} [{scope}] "
                      f"{label} program: {prog}".replace("  ", " "))
    est = run(["ss", "-tn", "state", "established"])[0]
    pairs = set()
    for line in est.splitlines():
        t = line.split()
        if len(t) >= 4 and t[0] != "Recv-Q":
            pairs.add(frozenset((t[2], t[3])))
    conns = []
    for pr in sorted(pairs, key=lambda s: sorted(s)):
        a = sorted(pr)
        ports = [int(x.rsplit(":", 1)[1]) for x in a
                 if x.rsplit(":", 1)[1].isdigit()]
        label = next((KNOWN[p] for p in ports if p in KNOWN), "")
        conns.append(f"- {a[0]} <-> {a[1]} {label}".strip())
    facts = (f"Listening ports: {len(listen)} "
             f"(this computer only: {local_n}, "
             f"reachable from outside: {open_n})\n"
             + "\n".join(listen) + "\n"
             f"Active connections: {len(conns)}\n" + "\n".join(conns) + "\n")
    if exposed:
        facts += ("WARNING: reachable from outside this computer: "
                  + ", ".join(exposed) + "\n")
    facts += ("Note: the quick nmap scan checks only the 100 most "
              "common ports, so it can miss ports like 11434.")
    return facts, ""


# ---------------- chat ----------------
SYSTEM = (f"Your name is {BOT_NAME}. You are a cybersecurity assistant. "
          f"Call the user {USER_NAME}. Reply in simple English, "
          "short and friendly. Use ONLY the data given. "
          "Never guess or invent anything.")

EXPLAIN = ("Explain the facts below in 3 or 4 short lines. Use only "
           "these facts and add nothing else. Do not call anything "
           "dangerous or suspicious unless the facts contain the word "
           "ATTENTION or WARNING.")

print(f"{BOT_NAME}: Hi {USER_NAME}! Commands: scan, versions, "
      "check logs, processes, connections. Type 'exit' to quit.")

while True:
    q = input(f"\n{USER_NAME}: ")
    low = q.strip().lower()
    if low in ("exit", "quit"):
        print(f"{BOT_NAME}: Bye {USER_NAME}!")
        break

    title = out = extra = task = None
    if "version" in low or "service" in low:
        title = "REAL nmap version scan"
        out, extra = port_scan("localhost", True), ""
        task = ("This is a real nmap service/version scan. List each "
                "open port with its service and version in short "
                "lines. If no ports are open, say so.")
    elif "log" in low:
        title = "REAL log summary"
        out, extra = log_report()
        task = EXPLAIN
    elif "process" in low:
        title = "REAL process list"
        out, extra = processes()
        task = EXPLAIN
    elif "connection" in low or "network" in low:
        title = "REAL network connections"
        out, extra = connections()
        task = EXPLAIN
    elif "scan" in low:
        title = "REAL nmap output"
        out, extra = port_scan("localhost"), ""
        task = ("This is a real nmap scan result. Explain it in 3 or "
                "4 short lines. If all ports are closed, say no "
                "ports are open.")

    if title:
        print(f"\n--- {title} ---")
        print(out)
        if extra:
            print("\nLatest raw log lines:")
            print(extra)
        prompt = task + "\n\nFacts:\n" + out
    else:
        prompt = q

    res = ollama.chat(model="llama3.2:3b", messages=[
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": prompt},
    ])
    print(f"\n{BOT_NAME}: " + res["message"]["content"])
