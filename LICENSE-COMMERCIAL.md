# Commercial Enterprise License

Copyright (c) 2026 a-51-50. All rights reserved.

## 1. Scope (Dual-Licensing Boundary)

This repository contains both:

1. **Community Components:** Open-source components marked with `SPDX-License-Identifier: GPL-3.0-or-later`, governed by the GNU General Public License v3.0 (`LICENSE`).
2. **Commercial Enterprise Modules:** Proprietary modules marked with `SPDX-License-Identifier: LicenseRef-Commercial`, including:
   - `src/Ironshroud.Presentation/IronshroudLicenseVerifier.cs` (offline ECDSA P-256 license verification & revocation)
   - `src/Ironshroud.Presentation/EnterpriseDlpEngine.cs` (PII/GDPR/HIPAA DLP, custom organization regex policies, and SIEM export)
   - `src/Ironshroud.Presentation/EnterpriseManagedPolicy.cs` (MDM/GPO managed policy enforcement locks)
   - Any additional Enterprise connectors, SSO/Azure/Sentinel integrations, or modules marked `LicenseRef-Commercial`.

## 2. License Grant

Use, deployment, or activation of the Commercial Enterprise Modules in production or organizational environments requires a valid, cryptographically signed `islic1.` commercial license key issued by the copyright holder (or an authorized contracting entity under a written Master Services Agreement / Order Form).

Without a valid commercial license key, the software operates strictly in Community mode and Commercial Enterprise Modules remain inactive.

## 3. Restrictions

Unless expressly authorized in writing by the copyright holder, you may not:
- Bypass, tamper with, patch out, or reverse-engineer license signature verification or feature gates;
- Share, sublicense, resell, or redistribute issued `islic1.` license keys outside the licensed organization or seat count;
- Re-license Commercial Enterprise Modules under an open-source license.

## 4. Warranty & Liability

Commercial Enterprise Modules are governed by the warranty, support, and limitation-of-liability terms in the applicable written commercial agreement (or provided "AS IS" without warranty of any kind during evaluation).
