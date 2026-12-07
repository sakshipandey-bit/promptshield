# 🛡️ PromptShield
### An Intelligent Security Firewall for LLM Applications

PromptShield is a web-based security firewall designed to protect Large Language Model (LLM) applications from prompt injection, jailbreak attacks and sensitive data leakage.

## 🚀 Features
- Prompt Injection Detection
- Jailbreak Detection
- Sensitive Data Detection
- AI Output Scanning
- Risk Scoring
- Red-Team Benchmark
- Interactive Security Dashboard

## 🛠️ Technology Stack
Python, Flask, HTML, CSS, JavaScript and Regular Expressions.

## 📂 Project Structure
```text
PromptShield/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── security/
├── templates/
├── static/
├── tests/
├── benchmark/
└── data/
```

## ⚙️ Installation

**1. Clone repository**
```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd PromptShield
```

**2. Create virtual environment**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

**4. Run application**
```bash
python app.py
```

Open: http://127.0.0.1:5000

## 🧪 Testing
```bash
python -m unittest discover -s tests -v
python -m benchmark.evaluate
```

## 📊 Evaluation
Performance is measured using accuracy, detection rate, false positive rate and precision.

## 🔐 Disclaimer
PromptShield is an educational security prototype using heuristic detection. It does not guarantee protection against all attacks and is not production-ready.

## 👩‍💻 Project Information
**Project:** PromptShield  
**Category:** AI Security / Cybersecurity  
**Objective:** Protect LLM applications against malicious prompts and sensitive information exposure.