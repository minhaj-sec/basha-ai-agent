# Basha - Local AI Cybersecurity Agent

A small offline AI agent that runs on Kali Linux.
It listens (or reads typed text), runs an nmap scan on localhost,
and a local LLM explains the real result in simple English.

Stack: Python, Ollama (llama3.2:3b), Vosk (voice), nmap.

Key idea: the code decides when to run the tool and always prints
the REAL nmap output, because small LLMs can invent ports.

Safety: scans are limited to localhost. Only scan systems you own
or have written permission to test.

Files:
  agent.py        typed agent
  voice_agent.py  voice agent (say "scan")
