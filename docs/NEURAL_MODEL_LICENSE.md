# LockTier Neural — Open-Source Client & Signed Model Weights License

LockTier follows the transparent **Open-Core + Signed Threat Intelligence** model used across the security industry (similar to CrowdSec and ClamAV):

## 1. Open-Source Client & Inference Runtime (`GPL-3.0-or-later`)
All code running on your machine to inspect, redact, verify, and score local behavioral telemetry is **100% open source** under `GPL-3.0-or-later`:
- `tools/locktier-neurald` — Local CPU-only ONNX Runtime sidecar (strict `127.0.0.1` loopback, per-session 256-bit token, bounded memory state, zero outbound calls).
- `src/LockTier.Contracts/Neural/` — Event schemas and fail-closed ECDSA P-256 + SHA-256 bundle verifier.
- `src/LockTier.Presentation/Neural/` — Deterministic privacy redactor, local feature extractor, settings store, and signed model downloader.
- `src/LockTier.UI.Avalonia/` — `Neural Dashboard`, Simple Mode, and Mini Mode integration.

Anyone can audit every line of code that runs locally and verify that no analytics telemetry or user data leaves the device (`AutoSyncModel` performs read-only signed `GET` checks by default unless disabled or in Strict Offline Mode; `EdgeJudgeEnabled` and `CommunitySharingEnabled` are both OFF by default).

## 2. Signed Behavioral Model Weights (`guard.opendkg.org/v1/neural/*`)
Pre-trained, ECDSA P-256 signed LockTier Neural ONNX model bundles (including signed weights, tokenizer, calibration, and manifest artifacts) are distributed free of charge for **personal, educational, and non-commercial use** inside official LockTier builds.

- **Permitted (Free):** Downloading and running signed LockTier Neural model bundles locally in LockTier for personal or non-commercial endpoint protection.
- **Commercial / Enterprise Use & Redistribution:** Commercial deployment (Pro `$8/mo`, Team `$15/seat/mo`, or Enterprise Custom SLA — including 2-Way PII DLP, higher opt-in Edge Judge quotas, MDM `ForceNeuralGuardOn` policy enforcement, OCSF v1.1/CEF SIEM export, and managed model rollouts) requires a LockTier Commercial / Enterprise license. Repackaging, mirroring, reselling, or embedding LockTier Neural model weights into competing commercial products or SaaS offerings without written permission is prohibited.
- **Private Training Corpus & Signing Keys:** Training datasets, adversarial red-team benchmarks, calibration pipelines, and the ECDSA P-256 private signing key remain proprietary to LockTier (`a-51-50`) to protect model quality and prevent adversarial poisoning.
