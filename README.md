# Basha - Offline AI Security Agent

An offline cybersecurity assistant for Kali Linux. You type or say a command, Basha runs a real Linux tool on your own machine, prints the **real output**, and a local AI model explains it in simple English.

No API key. No cloud. Nothing leaves your computer.

## Why it works this way

Small language models invent things. So in Basha the **code decides which tool to run** and always prints the real output first. The AI only explains what the tool already showed.

    you say "scan" -> Python runs nmap -> real output is printed -> local AI explains it

## Commands

| command | what it checks |
|---|---|
| `scan` | nmap quick scan of the 100 most common ports on localhost |
| `versions` | nmap service and version detection for open ports |
| `check logs` | failed logins in the last 7 days, grouped by day and program, and whether a remote address was involved |
| `processes` | top 5 processes by CPU, with a plain note for known programs |
| `connections` | listening ports and active connections, marked "this computer only" or "REACHABLE FROM OUTSIDE" |
| `exit` | quit |

Voice mode (`voice_agent.py`) understands the same commands as single spoken words: scan, versions, logs, processes, connections, stop.

## Example
## Demo

![Basha running on Kali Linux](demo.png)
    Minhaj: scan

    --- REAL nmap output ---
    Nmap scan report for localhost (127.0.0.1)
    Host is up (0.000005s latency).
    All 100 scanned ports on localhost (127.0.0.1) are in ignored states.
    Not shown: 100 closed tcp ports (reset)

    Basha: The scan shows localhost is up. All 100 scanned ports are closed. No ports are open.

## Install

Tested on Kali Linux in VirtualBox with 4 GB RAM.

```bash
sudo apt update
sudo apt install -y nmap python3-venv portaudio19-dev unzip curl git
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.2:3b

git clone https://github.com/minhaj-sec/basha-ai-agent.git
cd basha-ai-agent
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

For voice mode, also download the small Indian-English Vosk model (and enable audio input for your VM):

```bash
wget https://alphacephei.com/vosk/models/vosk-model-small-en-in-0.4.zip
unzip vosk-model-small-en-in-0.4.zip
mv vosk-model-small-en-in-0.4 model
```

## Run

```bash
python agent.py          # typed commands
python voice_agent.py    # voice commands
```

## Honest limitations

- The AI is a small 3B model. It can word things badly or get details wrong. **Trust the REAL output above its explanation.**
- The quick scan checks only the 100 most common ports, so it can miss others (use `connections` to see everything that is listening).
- Basha only scans localhost. This is a safety limit in the code (`ALLOWED`).
- Voice mode is English only and listens for a small set of words. Accuracy depends on your microphone.
- Reading logs may need permission on some systems.
- This is a learning project, not a replacement for professional security tools.

## Safety and ethics

Only scan systems you own or have written permission to test. If you add your own lab machines to the allow-list, add only machines you own.

## Roadmap

- [x] Level 1: tools (scan, versions, logs, processes, connections) and voice control
- [ ] Level 2: PDF security report
- [ ] Level 3: memory, and "what changed since last time"
- [ ] Level 4: larger local model
- [ ] Scan my own lab VMs (for example Metasploitable, DVWA) using an allow-list

## Built with

Python, Ollama (llama3.2:3b), Vosk, nmap. Built as a learning project by Minhaj, with help from an AI assistant (Claude).

## License

MIT
