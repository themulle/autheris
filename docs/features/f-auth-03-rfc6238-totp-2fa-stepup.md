# F-AUTH-03: RFC 6238 TOTP Two-Factor Authentication & HitL Step-Up Engine

## 1. Overview & Business Value

The **TOTP Two-Factor Authentication Engine** implements standard RFC 6238 Time-Based One-Time Passwords (TOTP) to secure privileged administrative operations, Human-in-the-Loop (HitL) approvals, and high-impact access grants.

### Compatibility & Security Guarantees:
- **Universal Authenticator App Support:** Fully compatible with Microsoft Authenticator, Google Authenticator, 1Password, and Apple Passwords using standard `otpauth://` URI schemas.
- **HMAC-SHA1 & 30-Second Windows:** Computes 6-digit codes with $\pm 1$ time-step window skew tolerance (allowing for up to 30 seconds of client-server clock drift).
- **Single-Use Replay Protection:** Used TOTP tokens are cached in memory for the duration of their valid time step, strictly preventing replay attacks.
- **Cryptographic Confirmation Tokens:** Validating a TOTP code during a Step-Up challenge produces a short-lived (5-minute TTL), cryptographically signed `confirmationToken` required to execute two-phase access modifications.

## 2. API Endpoints

Enrollment is a self-service of the authenticated caller in two steps. The first enrollment of a user requires a fresh interactive sign-in (outside Development).

```http
POST /api/v1/me/2fa/enroll
Authorization: Bearer <jwt-or-api-key>
```

The gateway generates the secret server-side and keeps it as a pending, user-bound seed. The response is sent with `Cache-Control: no-store`:

```json
{
  "secretBase32": "JBSWY3DPEHPK3PXP",
  "qrCodeUri": "otpauth://totp/Autheris:admin%40company.com?secret=JBSWY3DPEHPK3PXP&issuer=Autheris&period=30&digits=6",
  "formattedKey": "JBSW Y3DP EHPK 3PXP",
  "recoveryCodes": ["..."]
}
```

```http
POST /api/v1/me/2fa/verify-enrollment
Authorization: Bearer <jwt-or-api-key>
Content-Type: application/json

{
  "totpCode": "482910"
}
```

The code is verified against the pending seed and activates it (`{ "isValid": true }`). Replacing an already active second factor also needs `currentTotpCode` from the current secret. Errors: `TOTP_CODE_REQUIRED`, `TOTP_NO_PENDING_ENROLLMENT`, `TOTP_CURRENT_CODE_REQUIRED`, `TOTP_CODE_INVALID` (all `400`), and `503` when the enrollment store is unavailable.

## 3. Implementation Details

- **Service:** `TotpVerificationService` in `src/Autheris.Application/Security/Totp/Services/TotpVerificationService.cs`.
- **Endpoints:** Mapped in `src/Autheris.Api/Endpoints/TotpFirstEnrollmentGuard.cs`.
