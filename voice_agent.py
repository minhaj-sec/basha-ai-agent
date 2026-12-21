import json, queue, subprocess
import sounddevice as sd
import ollama
from vosk import Model, KaldiRecognizer

BOT_NAME = "Basha"
USER_NAME = "Minhaj"

def port_scan(host):
    if host not in ("127.0.0.1", "localhost"):
        return "Only localhost allowed."
    r = subprocess.run(["nmap", "-F", host],
                       capture_output=True, text=True)
    return r.stdout

SYSTEM = (f"Your name is {BOT_NAME}. You are a cybersecurity "
          f"assistant. Call the user {USER_NAME}. Reply in simple "
          "English, short and friendly. Use ONLY the data given. "
          "Never guess or invent ports.")

model = Model("model")
rate = int(sd.query_devices(None, "input")["default_samplerate"])
WORDS = '["scan", "scan ports", "scan local host ports", "local host", "ports", "hello", "[unk]"]'
rec = KaldiRecognizer(model, rate, WORDS)
audio = queue.Queue()

def cb(indata, frames, t, status):
    audio.put(bytes(indata))

print("Say: 'scan local host ports'. Ctrl+C to quit.")

with sd.RawInputStream(samplerate=rate, blocksize=8000,
                       dtype="int16", channels=1, callback=cb):
    while True:
        if not rec.AcceptWaveform(audio.get()):
            continue
        text = json.loads(rec.Result()).get("text", "")
        text = text.replace("[unk]", "").strip()
        if not text:
            continue
        print("Heard:", text)
        if "scan" not in text:
            continue
        out = port_scan("localhost")
        print("\n--- REAL nmap output ---")
        print(out)
        prompt = ("Here is a real nmap scan result:\n" + out +
                  "\nExplain it in 3 or 4 short lines. If all "
                  "ports are closed, say no ports are open.")
        res = ollama.chat(model="llama3.2:3b", messages=[
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": prompt},
        ])
        print(f"\n{BOT_NAME}: " + res["message"]["content"] + "\n")
