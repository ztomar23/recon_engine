# Recon Engine 🚀

An automated reconnaissance and vulnerability discovery engine that runs a three-stage pipeline (Enumeration ➡️ Identification ➡️ Vulnerability Assessment). It uses a database-centric orchestration model with PostgreSQL to track progress and state, ensuring the system is fully resumable. All outbound network requests are tightly monitored and controlled via a shared **Guarded Client** to enforce safety, scope, and rate limiting.

---

## 🗺️ Architecture Overview

```text
               +-------------------------------------------------+
               |                   POSTGRESQL                    |
               |                (The Brain 🧠)                   |
               |                                                 |
               |  - assets table (subdomains, IPs, endpoints)    |
               |  - findings table (candidate / confirmed)       |
               +-----------------------+-------------------------+
                                       ^
                   (Read/Write Status) | (Claim Work)
                                       v
+---------------------------------------------------------------------------------+
|                                 PYTHON PIPELINE                                 |
|                                                                                 |
|   [ Stage 1: Enumeration ] -> [ Stage 2: Identification ] -> [ Stage 3: Assessment ]
|     - subfinder, dnsx, httpx    - TLS, Headers, Soft-404      - Validation logic
|     - Crawler, Content          - Exposed files, Vhost        - Custom Verification
+--------------------------------------+------------------------------------------+
                                       |
                                       | (Any External Request)
                                       v
                    +------------------------------------+
                    |        GUARDED HTTP CLIENT         |
                    |          (The Guard 🛡️)            |
                    |                                    |
                    | - Check Scope (Allowed IP/Domain)  |
                    | - Rate Limit / Timeout             |
                    | - GET/HEAD/OPTIONS only            |
                    | - Write to Immutable Audit Log     |
                    +------------------+-----------------+
                                       |
                                       | (Safe Request Only)
                                       v
                            [ THE INTERNET (Targets) ]





                            Pipeline Flow & Stages
1. Enumeration Phase (Asset Discovery)
Discovering the target's attack surface and finding active, live assets.

Subdomain Scraping: Extracting subdomains (e.g., via Certificate Transparency logs using subfinder).

DNS Resolution: Resolving IPs and CNAMEs (e.g., using dnsx).

HTTP Probing: Filtering active web servers and detecting live hosts (e.g., using httpx).

Crawling & Spidering: Deep scanning to discover hidden endpoints.

2. Identification Phase (Technology & Configuration Analysis)
Analyzing discovered assets for specific tech-stacks and structural properties to produce Candidate Findings.

Technology Fingerprinting: Identifying tech stacks (WordPress, Laravel, React, Apache, etc.).

TLS/SSL Analysis: Checking certificate validity and TLS versions.

Security Headers: Flagging missing or misconfigured headers (CSP, HSTS, CORS, etc.).

Exposed Files & Paths: Scanning for configuration leaks (e.g., .git, .env, backups).

Soft-404 & HTTP Queries: Verifying response integrity to avoid false detections.

3. Vulnerability Assessment (Validation)
Verifying Candidate Findings by making targeted, safe requests to confirm or dismiss vulnerabilities, drastically reducing False Positives.

Confirmed Finding: Validated vulnerability (triaged for exploitation).

Dismissed Finding: False positive detected and filtered out.

🛡️ Core Guardrails & System Rules
Database-Centric Orchestration: Components communicate only via PostgreSQL status transitions (pending, in_progress, done, error). The pipeline is fully resumable; if interrupted, it restarts from where it stopped using state-tracking functions (claim_stage_work(), upsert_asset(), etc.).

Guarded HTTP Client: A central wrapper managing all outbound requests to enforce:

Scope validation (never scan out-of-scope targets).

Rate limiting & timeout controls.

Read-only requests (enforcing GET, HEAD, or OPTIONS methods only).

Immutable audit logs of all executed requests.