import ollama, subprocess

BOT_NAME = "Basha"
USER_NAME = "Minhaj"

def port_scan(host):
    if host not in ("127.0.0.1", "localhost"):
        return "Only localhost allowed."
    r = subprocess.run(["nmap", "-F", host],
                       capture_output=True, text=True)
    return r.stdout

SYSTEM = (f"Your name is {BOT_NAME}. You are a cybersecurity assistant. "
          f"Call the user {USER_NAME}. Reply in simple English, "
          "short and friendly. Use ONLY the data given. "
          "Never guess or invent ports.")

print(f"{BOT_NAME}: Hi {USER_NAME}! Type 'exit' to quit.")

while True:
    q = input(f"\n{USER_NAME}: ")
    if q.strip().lower() in ("exit", "quit"):
        print(f"{BOT_NAME}: Bye {USER_NAME}!")
        break

    if "scan" in q.lower():
        out = port_scan("localhost")
        print("\n--- REAL nmap output ---")
        print(out)
        prompt = ("Here is a real nmap scan result:\n" + out +
                  "\nExplain it in 3 or 4 short lines. "
                  "If all ports are closed, say no ports are open.")
    else:
        prompt = q

    res = ollama.chat(model="llama3.2:3b", messages=[
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": prompt},
    ])
    print(f"\n{BOT_NAME}: " + res["message"]["content"])
