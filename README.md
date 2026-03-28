# Medical Android App Data Leakage

> CIS 5370 — Introduction to Cybersecurity | Final Project  
> Florida International University, Spring 2026

A static analysis study of five medical Android applications to identify
privacy leakage through third-party trackers, sensitive permissions, and
hardcoded secrets. Built using MobSF and a custom Python analysis pipeline.

---

## 📋 Project Overview

Mobile health applications process highly sensitive personal data including
medical conditions, medication schedules, glucose levels, and biometric
identifiers. This project analyzes five popular Android medical apps using
automated static analysis to identify potential privacy risks.

**Applications Analyzed:**

| Application | Category | Package |
|---|---|---|
| MacroFactor 5.7.5 | Nutrition Tracking | com.sbs.diet |
| Ada Health Portal 4.0.9 | Symptom Assessment | com.ada.app |
| Dr. Pills 2.4.2 | Medication Reminder | com.devsoldiers.calendar.pills.limit |
| WebMD 11.31.0 | Health Information | com.webmd.android |
| mySugr 3.144.0 | Diabetes Management | com.mysugr.android.companion |

---

## 🔍 Key Findings

| Metric | Result |
|---|---|
| Total third-party trackers detected | 17 |
| Total hardcoded secrets found | 2,844 |
| Apps with advertising SDKs | 3 / 5 |
| Apps allowing cleartext HTTP | 0 / 5 |
| Highest risk app | WebMD (2,452 secrets, 6 trackers) |

---

## 🛠️ Tools & Technologies

- **[MobSF v4.5.0](https://github.com/mobsf/mobile-security-framework-mobsf)** — Automated mobile security analysis framework
- **[JADX v1.5.0](https://github.com/skylot/jadx)** — APK decompiler (auto-installed by MobSF)
- **Docker** — Containerized MobSF deployment with persistent storage
- **Python 3.13** — Custom analysis pipeline (`analyze.py`)
- **Matplotlib / NumPy** — Data visualization and chart generation


---

## 🚀 Reproducing the Analysis

### Prerequisites

- Docker Desktop installed and running
- Python 3.10+
- APK/XAPK files of the target applications

### Step 1 — Start MobSF

```bash
docker run -it \
  -p 8000:8000 \
  -v $(pwd)/mobsf_data:/home/mobsf/.MobSF \
  opensecurity/mobile-security-framework-mobsf:latest
```

MobSF will be available at `http://localhost:8000`  
Default credentials: `mobsf / mobsf`

### Step 2 — Upload APKs

Upload each XAPK file via the MobSF web UI at `http://localhost:8000`
or use the REST API directly.

### Step 3 — Run the Analysis Pipeline

```bash
# Install dependencies
pip install requests matplotlib numpy

# Update API key in analyze.py (get it from MobSF dashboard or docker logs)
docker logs <container_name> 2>&1 | grep "REST API Key"

# Run the pipeline
python analysis_scripts/analyze.py
```

### Step 4 — View Results

```
results/
├── leakage_findings.csv     ← Comparison table of all findings
├── leakage_findings.json    ← Full structured data
├── pdf_reports/             ← Per-app MobSF PDF reports
└── charts/                  ← 5 visualization charts
```

---

## 📊 Generated Charts

| Chart | Description |
|---|---|
| `chart_trackers.png` | Third-party trackers per app |
| `chart_permissions.png` | Sensitive permissions per app |
| `chart_secrets.png` | Hardcoded secrets per app |
| `chart_severity.png` | Issue severity breakdown |
| `chart_heatmap.png` | Overall privacy risk heatmap |

---

## 👥 Team

1. Mohammed Khubaib 
2. Talal Amjad Syed 
3. Amir Hussaid Syed 

---

## 📄 Report

Full project report available in the repository as `report.pdf`.  
Submitted as part of CIS 5370 — Introduction to Cybersecurity, Spring 2026.  
Instructor: Ruimin Sun, KFSCIC, Florida International University.

---

## 📚 References

- MobSF: https://github.com/mobsf/mobile-security-framework-mobsf
- MobSF Docker: https://hub.docker.com/r/opensecurity/mobile-security-framework-mobsf
- MobSF Docs: https://mobsf.github.io/docs
- JADX: https://github.com/skylot/jadx