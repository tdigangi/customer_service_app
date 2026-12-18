### 🛡️ CodeMender Consolidated Parallel Scan Summary
- **Repository:** `tdigangi/customer_service_app` (`main`)
- **Strategy:** `sharded_full` | **Shards Completed:** `2/2`
- **Scan Status:** ✅ Completed
- **Deduplicated Findings:** **104** (🔴 Critical: 12 | 🟠 High: 34 | 🟡 Medium: 45 | 🟢 Low: 13)

| Shard | Status | Duration | Findings | Target Paths |
| :--- | :--- | ---: | ---: | :--- |
| `shard-01` | ✅ Clean | 752s | 31 | `cypress.config.ts`, `data/static/codefixes`, `eslint.config.mjs` *(+44)* |
| `shard-02` | ✅ Clean | 990s | 76 | `app.ts`, `data`, `data/static/contractABIs.ts` *(+46)* |

#### Discovered Security Findings
| ID | Severity | CWE | Location | Shard |
| :--- | :--- | :--- | :--- | :--- |
| `6d16a428` | **CRITICAL** | `UNKNOWN` | `lib/insecurity.ts:21` | `shard-01` |
| `9805e08c` | **CRITICAL** | `CWE-347` | `lib/insecurity.ts:52` | `shard-01` |
| `03fa60d1` | **CRITICAL** | `CWE-347` | `lib/insecurity.ts:186` | `shard-01` |
| `24ac15c6` | **CRITICAL** | `CWE-347` | `routes/chat.ts:42` | `shard-02` |
| `562c40f7` | **CRITICAL** | `UNKNOWN` | `routes/checkKeys.ts:6` | `shard-02` |
| `6e41e4a4` | **CRITICAL** | `UNKNOWN` | `routes/fileUpload.ts:103` | `shard-02` |
| `7bd50596` | **CRITICAL** | `CWE-89` | `routes/login.ts:32` | `shard-02` |
| `5031848a` | **CRITICAL** | `UNKNOWN` | `routes/login.ts:58` | `shard-02` |
| `e92e6486` | **CRITICAL** | `CWE-287` | `routes/passkey.ts:180` | `shard-02` |
| `0846774a` | **CRITICAL** | `CWE-89` | `routes/search.ts:19` | `shard-02` |
| `3cfcf037` | **CRITICAL** | `CWE-89` | `routes/showProductReviews.ts:28` | `shard-02` |
| `3db98b5a` | **CRITICAL** | `CWE-943` | `routes/trackOrder.ts:13` | `shard-02` |
| `79880a17` | **HIGH** | `CWE-287` | `frontend/src/app/app.guard.ts:17` | `shard-02` |
| `c0369a9c` | **HIGH** | `CWE-347` | `frontend/src/app/app.guard.ts:33` | `shard-02` |
| `27ca4874` | **HIGH** | `CWE-602` | `frontend/src/app/app.guard.ts:52` | `shard-02` |
| `f414b2dc` | **HIGH** | `CWE-602` | `frontend/src/app/app.guard.ts:68` | `shard-02` |
| `04c6a384` | **HIGH** | `CWE-602` | `frontend/src/app/app.guard.ts:84` | `shard-02` |
| `0f102dec` | **HIGH** | `UNKNOWN` | `frontend/src/hacking-instructor/challenges/exposedCredentials.ts:14` | `shard-02` |
| `1804a50d` | **HIGH** | `UNKNOWN` | `frontend/src/hacking-instructor/challenges/loginBender.ts:80` | `shard-02` |
| `ecc6a766` | **HIGH** | `CWE-79` | `infrastructure/terraform/networking.tf:168` | `shard-02` |
| `5b914caa` | **HIGH** | `CWE-328` | `lib/insecurity.ts:41` | `shard-01` |
| `dde95de1` | **HIGH** | `UNKNOWN` | `lib/insecurity.ts:42` | `shard-01` |
| `e78c21f5` | **HIGH** | `CWE-79` | `lib/insecurity.ts:59` | `shard-01` |
| `564d04f2` | **HIGH** | `CWE-345` | `lib/insecurity.ts:102` | `shard-01` |
| `53396eba` | **HIGH** | `CWE-611` | `lib/xml.ts:33` | `shard-01` |
| `f514d0a0` | **HIGH** | `CWE-79` | `models/feedback.ts:41` | `shard-01` |
| `48d73a30` | **HIGH** | `CWE-79` | `models/product.ts:53` | `shard-01` |
| `9f6884e1` | **HIGH** | `CWE-79` | `models/user.ts:59` | `shard-01` |
| `71719f77` | **HIGH** | `CWE-94` | `routes/b2bOrder.ts:17` | `shard-02` |
| `25289366` | **HIGH** | `CWE-840` | `routes/chat.ts:177` | `shard-02` |
| `72f54d85` | **HIGH** | `UNKNOWN` | `routes/createProductReviews.ts:14` | `shard-02` |
| `42ac2bb5` | **HIGH** | `CWE-200` | `routes/currentUser.ts:11` | `shard-02` |
| `6c3ffca1` | **HIGH** | `CWE-158` | `routes/fileServer.ts:25` | `shard-02` |
| `53dcd422` | **HIGH** | `CWE-22` | `routes/fileUpload.ts:27` | `shard-02` |
| `ba15b5b7` | **HIGH** | `CWE-611` | `routes/fileUpload.ts:71` | `shard-02` |
| `8c498554` | **HIGH** | `UNKNOWN` | `routes/logfileServer.ts:9` | `shard-02` |
| `f6bb56ba` | **HIGH** | `CWE-200` | `routes/memory.ts:22` | `shard-02` |
| `14b523d9` | **HIGH** | `CWE-639` | `routes/passkey.ts:106` | `shard-02` |
| `9ef99a69` | **HIGH** | `UNKNOWN` | `routes/premiumReward.ts:11` | `shard-02` |
| `b0b13cd3` | **HIGH** | `CWE-639` | `routes/recycles.ts:11` | `shard-02` |

*...and 64 additional finding(s) in `findings.json`.*
