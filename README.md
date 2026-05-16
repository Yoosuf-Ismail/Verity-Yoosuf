# Verity — Charity Fraud Detection System (Backend)

Verity is a charity fraud detection platform that analyses websites and determines whether they are legitimate or potentially fraudulent. The system combines domain analysis, security reputation checks, natural language processing, and fine-tuned machine learning models to produce a final risk score and verdict for any submitted URL.

This repository contains the full backend API built with Python and Flask, including all detection modules, the ML integration, Firebase database service, and admin tooling.

---

## Team

Yoosuf — Backend Lead and Security Engineer
Aaidah — Database Administrator and Technical Writer
Senethya — QA, Compliance and Testing
Aishwarya — Frontend Developer and Lead Researcher
Ciara — UI/UX Designer and Communications

---

## Tech Stack

Language: Python 3.12
Framework: Flask
Database: Firebase Firestore
ML Models: RoBERTa (English), XLM-RoBERTa (Sinhala)
ML Framework: PyTorch and Hugging Face Transformers
GPU Acceleration: CUDA 12.6
Chatbot: Google Gemini API
Security APIs: PhishTank, Google Safe Browsing, VirusTotal, AbuseIPDB, IPInfo

---

## Project Structure

app/
    middleware/         Rate limiting
    models/             Data models for scan results and users
    routes/             All API route blueprints
    services/           All detection modules and backend services
    utils/              Logger, error handler, helper functions, translations
    __init__.py         Application factory

config_data/            JSON configuration files for TLDs, registrars, urgency phrases
final_roberta_scam_model/       Trained English RoBERTa model (not included in repo)
final_sinhala_scam_model/       Trained Sinhala XLM-RoBERTa model (not included in repo)
backups/                Firestore backup files
config.py               Application configuration
run.py                  Application entry point
scoring_weights.json    Configurable risk scoring weights
requirements.txt        Python dependencies

---

## Setup Instructions

### 1. Clone the repository

git clone https://github.com/bug223/Verity-backend.git
cd Verity-backend

### 2. Create and activate a virtual environment

python -m venv venv

Windows:
venv\Scripts\activate

Mac/Linux:
source venv/bin/activate

### 3. Install dependencies

pip install -r requirements.txt

### 4. Install PyTorch with CUDA support

pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu124

If you do not have a CUDA-compatible GPU, install the CPU version instead:
pip install torch torchvision torchaudio

### 5. Set up environment variables

Create a .env file in the project root and fill in the following:

FIREBASE_CREDENTIALS_PATH=path/to/your/firebase-credentials.json
SECRET_KEY=your-flask-secret-key
JWT_SECRET=your-jwt-secret-key
GEMINI_API_KEY=your-gemini-api-key
GOOGLE_SAFE_BROWSING_KEY=your-google-safe-browsing-key
VIRUSTOTAL_API_KEY=your-virustotal-api-key
ABUSEIPDB_API_KEY=your-abuseipdb-api-key
IPINFO_TOKEN=your-ipinfo-token
WHOISXML_KEY=your-whoisxml-api-key

All keys are optional except FIREBASE_CREDENTIALS_PATH, SECRET_KEY, and JWT_SECRET.
Modules with missing API keys will degrade gracefully and skip those checks.

### 6. Add the ML model folders

The trained model folders are not included in this repository due to their file size.
Place the following folders in the project root before running the server:

final_roberta_scam_model/
final_sinhala_scam_model/

Contact the backend team to obtain these folders if needed.

### 7. Run the server

python run.py

The server will start at http://127.0.0.1:5000

---

## API Endpoints

Scan
POST    /api/scan                   Submit a URL for fraud analysis
GET     /api/scan/history           Get scan history for the logged-in user
GET     /api/scan/test-urls         Get sample URLs for testing

Authentication
POST    /api/user/register          Create a new user account
POST    /api/user/login             Log in and receive a JWT token
POST    /api/user/logout            Log out and clear the auth cookie
POST    /api/user/refresh           Refresh an expiring JWT token
GET     /api/user/me                Get the current user profile
PUT     /api/user/update            Update username or password
GET     /api/user/stats             Get the current user scan statistics

Community and Reports
POST    /api/reports                Submit a scam report
GET     /api/reports                Get all community reports
GET     /api/reports/mine           Get the current user reports
POST    /api/reports/upvote         Upvote a community report
GET     /api/reports/reasons        Get valid report reason options
POST    /api/feedback               Submit platform feedback

Crisis and Map
GET     /api/crisis                 Get active crisis events
GET     /api/crisis/all             Get all crisis events
GET     /api/map                    Get flagged scan points for the map
GET     /api/map/crises             Get crisis event map pins

Chatbot
POST    /api/chatbot                Send a message to Verity Assistant
GET     /api/chatbot/suggestions    Get suggested starter questions
GET     /api/chatbot/health         Check chatbot configuration status

Analytics
GET     /api/analytics/stats                Get platform-wide scan statistics
GET     /api/analytics/recent               Get recent scan results
GET     /api/analytics/crisis-stats         Get scam counts by crisis event
GET     /api/analytics/top-flags            Get the most common risk flags
GET     /api/analytics/verdict-breakdown    Get scan counts by verdict
GET     /api/analytics/flagged-scans        Get recent high risk scans

Admin (requires admin role)
POST    /api/admin/users/promote    Promote a user to admin
POST    /api/admin/users/demote     Demote an admin to normal user
POST    /api/admin/crisis           Create a new crisis event
PUT     /api/admin/crisis/<id>      Update an existing crisis event
DELETE  /api/admin/crisis/<id>      Delete a crisis event
GET     /api/admin/health           Check system health status
GET     /api/admin/backup/status    Get backup status
POST    /api/admin/backup/run       Trigger a manual backup
POST    /api/admin/backup/restore   Restore from a backup file

---

## Detection Modules

URL Validator
Checks the URL structure for suspicious patterns including suspicious TLDs,
URL shorteners, excessive subdomains, IP addresses, and hosted platform abuse.

Web Scanner
Scrapes the homepage and up to three high-value secondary pages concurrently.
Extracts readable text, contact information, and page anomaly signals.

Domain Checker
Performs RDAP and WHOIS lookups to retrieve domain registration date, age,
registrar, expiry date, and IP reputation via AbuseIPDB, IPInfo, and GreyNoise.

SSL Checker
Connects to the site on port 443 and checks certificate validity, age, issuer,
expiry date, and whether the certificate matches the scanned domain.

Blacklist Checker
Checks the URL against PhishTank, Google Safe Browsing, and VirusTotal
for known phishing, malware, and scam reports.

Organisation Info Checker
Scans page text for charity registration numbers, email addresses, phone numbers,
physical addresses, and social media presence. Cross-checks against verified
charity records in Firebase and detects email impersonation.

Urgency Analyser
Detects urgency-driven language, emotional manipulation, and false legitimacy
claims using rule-based phrase matching across predefined categories.

Cryptocurrency Checker
Scans page text for Bitcoin, Ethereum, and Tron wallet addresses using regex
pattern matching and checks them against a known scam wallet database.

Domain Similarity
Compares the scanned domain against trusted charity domains using fuzzy matching,
homoglyph detection, subdomain impersonation detection, and brand embedding checks.

Crisis Timeline Checker
Compares the domain registration date against known crisis events. Flags domains
registered after a major crisis that also contain crisis-related keywords.

ML Scam Detection
Automatically detects whether the page text is English or Sinhala and routes it
to the appropriate fine-tuned model. The English RoBERTa model and Sinhala
XLM-RoBERTa model were both trained on labelled charity text datasets. The ML
score is only applied when corroborated by at least one other detection module
to prevent false positives.

Risk Scoring Engine
Aggregates scores from all modules, applies cross-module adjustments, compound
penalty multipliers, and configurable caps defined in scoring_weights.json.
Produces a final score out of 100 and a verdict of VERY_LOW_RISK, LOW_RISK,
SUSPICIOUS, or HIGH_RISK.

---

## ML Models

English Model
Base model: roberta-base
Dataset: 27,577 samples (13,200 scam, 14,377 legit)
Training: Fine-tuned with class-weighted loss, dropout 0.3, learning rate 2e-5,
cosine scheduler, Early Stopping at step 1250
Final F1: 100% on held-out test set

Sinhala Model
Base model: xlm-roberta-base
Dataset: 27,612 samples (13,200 scam, 14,412 legit)
Training: Same configuration as English model, Early Stopping at step 2000
Final F1: 100% on held-out test set

Both models are loaded into GPU memory at server startup via roberta_service.py
and remain available for the duration of the server session.

---

## Important Notes

The .env file must never be committed to the repository.
The Firebase credentials JSON file must be kept secure at all times.
The ML model folders are excluded from version control due to their file size.
Modules with missing API keys will skip gracefully without crashing the server.
The first admin account must be created directly in Firebase Firestore by
setting the role field of a user document to admin.

---

## License

This project was developed as part of an academic software engineering project.
All rights reserved by the Verity development team.