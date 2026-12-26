# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 3.4.x   | :white_check_mark: |
| < 3.4   | :x:                |

## Reporting a Vulnerability

The Autheris team takes the security of our software seriously. If you believe you have found a security vulnerability, please report it to us responsibly.

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please use one of the following channels:
1. **GitHub Private Vulnerability Reporting**: Open an advisory privately via the "Security" -> "Report a vulnerability" tab on GitHub.
2. **Email**: Contact the security team directly at `security@autheris.io`.

### What to Include in Your Report
- A description of the vulnerability and its potential impact.
- Detailed step-by-step instructions or proof-of-concept code to reproduce the issue.
- Any relevant logs, stack traces, or configuration details.

### Response Timeline
- We will acknowledge receipt of your vulnerability report within 48 hours.
- We will provide regular updates on our progress in validating and fixing the issue.
- Coordinated public disclosure will take place once a fix or mitigation is available.

## Verifying the Container Images

The images `ghcr.io/themulle/autheris` and `ghcr.io/themulle/autheris-full` are signed by digest with Cosign (keyless, through the publish workflow of this repository). Verify an image with Cosign 3 or later and run it by the digest the command prints:

```bash
cosign verify ghcr.io/themulle/autheris:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/themulle/autheris/\.github/workflows/docker-publish\.yml@refs/(heads/main|tags/v.+)$'
```

- **Kubernetes:** [`deploy/policy/kubernetes/kyverno-verify-images.yaml`](deploy/policy/kubernetes/kyverno-verify-images.yaml) is a Kyverno policy for images whose name starts with `ghcr.io/themulle/autheris`: a pod with such an image is admitted only with this signature. An image under another name, such as a mirror in your registry, is admitted without a check; add its name to `imageReferences` (the signature has to be mirrored too). Images built from `main` carry the same identity as releases; to admit releases only, end the pattern with `@refs/tags/v.+$`.
- **Podman:** the signature policy of Podman (`policy.json`) can only name an e-mail address as the signer of a keyless signature, not a workflow. Run the command above before you pull, and pull by digest.
