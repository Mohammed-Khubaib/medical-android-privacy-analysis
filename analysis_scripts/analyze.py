#!/usr/bin/env python3
"""
Medical Android App Data Leakage Analyzer
CIS 5370 Final Project - Project 2
Pulls scan results from MobSF REST API, extracts privacy/security findings,
generates comparison CSV, JSON, and charts for the report.
"""

import requests
import json
import csv
import os
import sys
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
from datetime import datetime

# ─── CONFIG — UPDATE YOUR API KEY BELOW ──────────────────────────────────────
MOBSF_URL  = "http://localhost:8000"
API_KEY    = "ad76c3b4949ffb280ff5fd9651eeced3823ae5c8072a6a8df80b0fe3db0cd78d"
RESULTS_DIR = os.path.join(os.path.dirname(__file__), "..", "results")

HEADERS = {"Authorization": API_KEY}

# Sensitive permissions that indicate health data access
SENSITIVE_PERMISSIONS = [
    "READ_CONTACTS", "READ_CALL_LOG", "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION", "READ_SMS", "CAMERA",
    "RECORD_AUDIO", "READ_PHONE_STATE", "GET_ACCOUNTS",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "BODY_SENSORS", "ACTIVITY_RECOGNITION", "ACCESS_BACKGROUND_LOCATION",
    "USE_BIOMETRIC", "USE_FINGERPRINT", "PROCESS_OUTGOING_CALLS"
]

# ─── API HELPERS ──────────────────────────────────────────────────────────────

def get_recent_scans():
    """Fetch list of all scans stored in MobSF"""
    resp = requests.get(
        f"{MOBSF_URL}/api/v1/scans",
        params={"page": 1, "page_size": 100},
        headers=HEADERS
    )
    resp.raise_for_status()
    return resp.json().get("content", [])

def get_report(scan_hash):
    """Fetch full JSON report for a given scan hash"""
    resp = requests.post(
        f"{MOBSF_URL}/api/v1/report_json",
        data={"hash": scan_hash},
        headers=HEADERS
    )
    resp.raise_for_status()
    return resp.json()

def download_pdf_report(scan_hash, app_name):
    """Download PDF report and save to results folder"""
    resp = requests.post(
        f"{MOBSF_URL}/api/v1/download_pdf",
        data={"hash": scan_hash},
        headers=HEADERS,
        stream=True
    )
    if resp.status_code == 200:
        safe_name = app_name.replace(" ", "_").replace("/", "_")
        pdf_path  = os.path.join(RESULTS_DIR, "pdf_reports", f"{safe_name}.pdf")
        os.makedirs(os.path.dirname(pdf_path), exist_ok=True)
        with open(pdf_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                f.write(chunk)
        print(f"    ✔ PDF saved → {pdf_path}")
    else:
        print(f"    ✘ PDF download failed ({resp.status_code})")

# ─── FINDINGS EXTRACTOR ───────────────────────────────────────────────────────

def extract_findings(report):
    """Parse a MobSF JSON report into a structured findings dict"""

    app_name = (
        report.get("app_name") or
        report.get("file_name") or
        report.get("package_name") or
        "Unknown"
    )

    findings = {
        "app_name"              : app_name,
        "package_name"          : report.get("package_name", "N/A"),
        "version"               : report.get("version_name", "N/A"),
        "min_sdk"               : report.get("min_sdk", "N/A"),
        "target_sdk"            : report.get("target_sdk", "N/A"),
        "security_score"        : report.get("average_cvss", 0),
        "total_permissions"     : 0,
        "dangerous_permissions" : [],
        "trackers"              : [],
        "tracker_count"         : 0,
        "hardcoded_secrets"     : 0,
        "cleartext_http"        : False,
        "exported_activities"   : 0,
        "exported_services"     : 0,
        "exported_receivers"    : 0,
        "high_issues"           : 0,
        "warning_issues"        : 0,
        "info_issues"           : 0,
        "network_findings"      : [],
        "top_secrets"           : [],
    }

    # --- Permissions ---
    permissions = report.get("permissions", {})
    findings["total_permissions"] = len(permissions)
    for perm, details in permissions.items():
        short = perm.split(".")[-1]
        if short in SENSITIVE_PERMISSIONS:
            severity = details.get("status", "unknown") if isinstance(details, dict) else "unknown"
            findings["dangerous_permissions"].append(f"{short}")

    # --- Trackers ---
    tracker_data = report.get("trackers", {})
    if isinstance(tracker_data, dict):
        tracker_list = tracker_data.get("trackers", [])
    else:
        tracker_list = []
    for t in tracker_list:
        findings["trackers"].append(t.get("name", "Unknown"))
    findings["tracker_count"] = len(findings["trackers"])

    # --- Hardcoded Secrets ---
    secrets = report.get("secrets", [])
    findings["hardcoded_secrets"] = len(secrets)
    findings["top_secrets"] = [s[:80] for s in secrets[:5]] if secrets else []

    # --- Network Security ---
    net = report.get("network_security", {})
    if isinstance(net, dict):
        findings["cleartext_http"] = net.get("cleartextTrafficPermitted", False)
    network_list = report.get("network_findings", [])
    for nf in network_list[:5]:
        if isinstance(nf, dict):
            findings["network_findings"].append(nf.get("title", ""))

    # --- Manifest / Exported Components ---
    manifest = report.get("manifest_analysis", {})
    if isinstance(manifest, dict):
        findings["exported_activities"] = manifest.get("exported_activities", 0)
        findings["exported_services"]   = manifest.get("exported_services", 0)
        findings["exported_receivers"]  = manifest.get("exported_receivers", 0)

    # --- Issue Severity Counts ---
    code_analysis = report.get("code_analysis", {})
    if isinstance(code_analysis, dict):
        bugs = code_analysis.get("bugs", {})
        if isinstance(bugs, dict):
            findings["high_issues"]    = len(bugs.get("high", []))
            findings["warning_issues"] = len(bugs.get("warning", []))
            findings["info_issues"]    = len(bugs.get("info", []))

    return findings

# ─── OUTPUT WRITERS ───────────────────────────────────────────────────────────

def save_csv(all_findings):
    path = os.path.join(RESULTS_DIR, "leakage_findings.csv")
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "App Name", "Package", "Version", "Min SDK", "Target SDK",
            "CVSS Score", "Total Permissions", "Sensitive Permissions Count",
            "Sensitive Permissions", "Tracker Count", "Trackers",
            "Hardcoded Secrets", "Cleartext HTTP",
            "Exported Activities", "Exported Services", "Exported Receivers",
            "High Issues", "Warning Issues", "Info Issues"
        ])
        for r in all_findings:
            writer.writerow([
                r["app_name"], r["package_name"], r["version"],
                r["min_sdk"], r["target_sdk"], r["security_score"],
                r["total_permissions"], len(r["dangerous_permissions"]),
                " | ".join(r["dangerous_permissions"]),
                r["tracker_count"], " | ".join(r["trackers"]),
                r["hardcoded_secrets"], r["cleartext_http"],
                r["exported_activities"], r["exported_services"],
                r["exported_receivers"],
                r["high_issues"], r["warning_issues"], r["info_issues"]
            ])
    print(f"\n[✔] CSV saved → {path}")

def save_json(all_findings):
    path = os.path.join(RESULTS_DIR, "leakage_findings.json")
    with open(path, "w") as f:
        json.dump(all_findings, f, indent=2)
    print(f"[✔] JSON saved → {path}")

# ─── CHART GENERATORS ─────────────────────────────────────────────────────────

def short_name(name, max_len=14):
    """Shorten app name for chart labels"""
    return name if len(name) <= max_len else name[:max_len - 1] + "…"

def make_charts(all_findings):
    charts_dir = os.path.join(RESULTS_DIR, "charts")
    os.makedirs(charts_dir, exist_ok=True)

    names  = [short_name(r["app_name"]) for r in all_findings]
    colors = ["#e63946", "#457b9d", "#2a9d8f", "#e9c46a", "#f4a261"]

    # ── Chart 1: Tracker Count per App ────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(names, [r["tracker_count"] for r in all_findings], color=colors)
    ax.bar_label(bars, padding=3, fontsize=11, fontweight="bold")
    ax.set_title("Third-Party Trackers Detected per Medical App", fontsize=14, fontweight="bold")
    ax.set_ylabel("Number of Trackers")
    ax.set_ylim(0, max(r["tracker_count"] for r in all_findings) + 4)
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "chart_trackers.png"), dpi=150)
    plt.close()
    print("[✔] Chart saved: chart_trackers.png")

    # ── Chart 2: Sensitive Permissions per App ────────────────────────────────
    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(names, [len(r["dangerous_permissions"]) for r in all_findings], color=colors)
    ax.bar_label(bars, padding=3, fontsize=11, fontweight="bold")
    ax.set_title("Sensitive Permissions Requested per Medical App", fontsize=14, fontweight="bold")
    ax.set_ylabel("Number of Sensitive Permissions")
    ax.set_ylim(0, max(len(r["dangerous_permissions"]) for r in all_findings) + 3)
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "chart_permissions.png"), dpi=150)
    plt.close()
    print("[✔] Chart saved: chart_permissions.png")

    # ── Chart 3: Hardcoded Secrets per App ───────────────────────────────────
    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(names, [r["hardcoded_secrets"] for r in all_findings], color=colors)
    ax.bar_label(bars, padding=3, fontsize=11, fontweight="bold")
    ax.set_title("Hardcoded Secrets / API Keys Detected per App", fontsize=14, fontweight="bold")
    ax.set_ylabel("Number of Hardcoded Secrets")
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "chart_secrets.png"), dpi=150)
    plt.close()
    print("[✔] Chart saved: chart_secrets.png")

    # ── Chart 4: Issue Severity Stacked Bar ───────────────────────────────────
    high    = [r["high_issues"]    for r in all_findings]
    warning = [r["warning_issues"] for r in all_findings]
    info    = [r["info_issues"]    for r in all_findings]
    x = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(x, high,    color="#e63946", label="High")
    ax.bar(x, warning, color="#f4a261", label="Warning", bottom=high)
    ax.bar(x, info,    color="#a8dadc", label="Info",
           bottom=[h + w for h, w in zip(high, warning)])
    ax.set_xticks(x)
    ax.set_xticklabels(names)
    ax.set_title("Security Issue Severity Breakdown per App", fontsize=14, fontweight="bold")
    ax.set_ylabel("Number of Issues")
    ax.legend()
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "chart_severity.png"), dpi=150)
    plt.close()
    print("[✔] Chart saved: chart_severity.png")

    # ── Chart 5: Heatmap — Privacy Risk Overview ──────────────────────────────
    metrics     = ["Trackers", "Sensitive\nPerms", "Hardcoded\nSecrets",
                   "Exported\nComponents", "High\nIssues"]
    matrix = []
    for r in all_findings:
        row = [
            r["tracker_count"],
            len(r["dangerous_permissions"]),
            r["hardcoded_secrets"],
            r["exported_activities"] + r["exported_services"] + r["exported_receivers"],
            r["high_issues"],
        ]
        matrix.append(row)
    matrix = np.array(matrix, dtype=float)
    # Normalize per column for visual comparison
    col_max = matrix.max(axis=0)
    col_max[col_max == 0] = 1
    matrix_norm = matrix / col_max

    fig, ax = plt.subplots(figsize=(9, 5))
    im = ax.imshow(matrix_norm, cmap="YlOrRd", aspect="auto", vmin=0, vmax=1)
    ax.set_xticks(range(len(metrics)))
    ax.set_xticklabels(metrics, fontsize=10)
    ax.set_yticks(range(len(names)))
    ax.set_yticklabels(names, fontsize=10)
    for i in range(len(names)):
        for j in range(len(metrics)):
            ax.text(j, i, f"{int(matrix[i, j])}", ha="center", va="center",
                    fontsize=11, color="black" if matrix_norm[i, j] < 0.6 else "white")
    plt.colorbar(im, ax=ax, label="Relative Risk (normalized)")
    ax.set_title("Privacy Risk Heatmap — Medical Apps", fontsize=14, fontweight="bold")
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "chart_heatmap.png"), dpi=150)
    plt.close()
    print("[✔] Chart saved: chart_heatmap.png")

# ─── TERMINAL SUMMARY ─────────────────────────────────────────────────────────

def print_summary(all_findings):
    print("\n" + "="*68)
    print("  MEDICAL APP PRIVACY LEAKAGE — ANALYSIS SUMMARY")
    print("="*68)
    for r in all_findings:
        print(f"\n📱 {r['app_name']}")
        print(f"   Package         : {r['package_name']}")
        print(f"   Version         : {r['version']}  (minSDK {r['min_sdk']} / targetSDK {r['target_sdk']})")
        print(f"   CVSS Score      : {r['security_score']}")
        print(f"   Permissions     : {r['total_permissions']} total | "
              f"{len(r['dangerous_permissions'])} sensitive")
        if r["dangerous_permissions"]:
            print(f"   Sensitive       : {', '.join(r['dangerous_permissions'])}")
        print(f"   Trackers        : {r['tracker_count']}  →  "
              f"{', '.join(r['trackers']) if r['trackers'] else 'None detected'}")
        print(f"   Hardcoded Keys  : {r['hardcoded_secrets']}")
        print(f"   Cleartext HTTP  : {'⚠  YES' if r['cleartext_http'] else '✔  No'}")
        print(f"   Exported Comps  : {r['exported_activities']} activities | "
              f"{r['exported_services']} services | {r['exported_receivers']} receivers")
        print(f"   Issues          : {r['high_issues']} high | "
              f"{r['warning_issues']} warning | {r['info_issues']} info")
    print("\n" + "="*68)

# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)

    if API_KEY == "PASTE_YOUR_API_KEY_HERE":
        print("[ERROR] Please update API_KEY in the script first!")
        print("        Run: docker logs happy_saha 2>&1 | grep 'REST API Key'")
        sys.exit(1)

    print("="*68)
    print("  Medical Android App Data Leakage Analyzer")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*68)

    # 1. Get all scans from MobSF
    print("\n[+] Fetching recent scans from MobSF...")
    scans = get_recent_scans()
    if not scans:
        print("[!] No scans found. Make sure MobSF is running and APKs are uploaded.")
        sys.exit(1)
    print(f"    Found {len(scans)} scan(s)")

    # 2. Process each scan
    all_findings = []
    for scan in scans:
        scan_hash = scan.get("MD5") or scan.get("hash")
        app_name  = scan.get("APP_NAME") or scan.get("file_name") or scan_hash[:8]
        print(f"\n[+] Processing: {app_name}  (hash: {scan_hash[:10]}...)")

        report = get_report(scan_hash)
        if not report:
            print("    ✘ Could not fetch report, skipping.")
            continue

        findings = extract_findings(report)
        all_findings.append(findings)
        print(f"    ✔ Extracted findings for {findings['app_name']}")

        # Download PDF report
        download_pdf_report(scan_hash, findings["app_name"])

    if not all_findings:
        print("[!] No findings extracted.")
        sys.exit(1)

    # 3. Print summary
    print_summary(all_findings)

    # 4. Save CSV + JSON
    save_csv(all_findings)
    save_json(all_findings)

    # 5. Generate charts
    print("\n[+] Generating charts...")
    make_charts(all_findings)

    print(f"\n[✔] All results saved to: {os.path.abspath(RESULTS_DIR)}/")
    print("    ├── leakage_findings.csv")
    print("    ├── leakage_findings.json")
    print("    ├── pdf_reports/   (one PDF per app)")
    print("    └── charts/        (5 charts for your report)")

if __name__ == "__main__":
    main()