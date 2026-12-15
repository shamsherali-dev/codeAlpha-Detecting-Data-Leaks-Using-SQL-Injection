---

### README 2: `CodeAlpha_DetectingDataLeaksSQLInjection`

```markdown
# Detecting Data Leaks Using SQL Injection (AWS Serverless Security)

A cloud-hosted, double-layer security API built on **AWS Lambda**, **Lambda Function URLs**, and **Amazon DynamoDB** to detect SQL injection attacks, enforce capability-based access control, and protect sensitive user data at rest using **AES-256 encryption**.

---

## Overview

Web applications exposed to the internet face constant risks from **SQL Injection (SQLi)** and unauthorized API access. This project implements a lightweight, serverless security gateway that protects user credentials and sensitive records across two defensive layers:

1. **Layer 1 — Capability Code Gate & SQL Injection Detector:**
   * **Capability Code Mechanism:** Every incoming request must present a valid capability token (`CAP-ALPHA-9921`). Requests without a valid code are immediately denied (`401 Unauthorized`).
   * **SQL Injection Pattern Inspection:** Inspects incoming input fields for classic SQLi signatures (`' OR '1'='1`, `UNION SELECT`, `DROP TABLE`, `--`, `;`, boolean tautologies) and blocks malicious payloads (`403 Forbidden`) before any database call occurs.
2. **Layer 2 — AES-256 Encryption & Key-Based NoSQL Storage:**
   * **AES-256-CBC Encryption:** Sensitive user data is encrypted using a 256-bit key and a unique random 16-byte Initialization Vector (`IV`) per record (`iv:ciphertext`) prior to storage. Plaintext secrets are never written to the database.
   * **Parameterized Key Lookups:** Stores records in **Amazon DynamoDB** using structured document commands (`PutCommand` / `GetCommand`), eliminating raw SQL string concatenation.
3. **Lightweight Public Accessibility:** Exposed over HTTPS via an **AWS Lambda Function URL**, requiring zero always-on virtual machines or heavy infrastructure.

---

## AWS Architecture & Implementation

* **Compute & Security Engine:** AWS Lambda (`CodeAlpha_SQLi_Guard` — Node.js 20.x) implementing input inspection, capability verification, and Node `crypto` AES-256-CBC encryption.
* **Public Internet Endpoint:** AWS Lambda Function URL (HTTPS).
* **Encrypted Data Store:** Amazon DynamoDB (`CodeAlpha_SecureUsers`) storing `username` and `encrypted_secret_aes256`.
* **IAM Least Privilege:** Custom execution role (`CodeAlpha_SQLi_Role`) scoped exclusively to `dynamodb:PutItem` and `dynamodb:GetItem` on `CodeAlpha_SecureUsers`.

### Request Flow

```text
HTTPS Client Request
        │
        ▼
[Layer 1A: Capability Code Check] ── Invalid ──▶ 401 BLOCKED
        │
      Valid
        ▼
[Layer 1B: SQLi Payload Detector] ── Detected ─▶ 403 DATA_LEAK_PREVENTED
        │
      Clean
        ▼
[Layer 2: AES-256 Encryption + DynamoDB Put/Get] ──▶ 200 STORED_SECURELY

# codeAlpha-Detecting-Data-Leaks-Using-SQL-Injection
Detecting Data Leaks Using SQL Injection by using AWS
## Poof screenshot
## test1-validRegistration
<img width="1600" height="900" alt="postman-test1-validRegistration" src="https://github.com/user-attachments/assets/4aaa4703-63fe-40cd-b030-dcc2c455a0c1" />


## Test2_SQLInjection
<img width="1600" height="900" alt="postman-test2-SQLInjection" src="https://github.com/user-attachments/assets/0e0d61f1-ec1a-47d3-a090-e90fdb729354" />


## Test3_WrongCapabilityCode
<img width="1600" height="900" alt="postman-test3-wrongCapabilityCode" src="https://github.com/user-attachments/assets/987f130c-babb-4f68-844f-ef9e1bf6763d" />


## verify-data-store
<img width="1600" height="900" alt="verify-data-store" src="https://github.com/user-attachments/assets/378ec1fd-6570-45e6-98c8-5c885b5d3643" />



