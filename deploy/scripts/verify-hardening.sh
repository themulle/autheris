#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Autheris Container Hardening & Posture Verification Script
# Ref: SC-08, SC-09, SC-11
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "==> [Hardening Check] Verifying Compose files and Dockerfiles..."
FAILURES=0

# 1. Check Root Dockerfile
echo "--> Checking Dockerfile (Root)..."
if ! grep -q "USER 10001:10001" "${REPO_ROOT}/Dockerfile"; then
    echo "ERROR: Dockerfile does not specify 'USER 10001:10001'" >&2
    FAILURES=$((FAILURES + 1))
fi

if ! grep -q "HEALTHCHECK" "${REPO_ROOT}/Dockerfile"; then
    echo "ERROR: Dockerfile does not define a HEALTHCHECK" >&2
    FAILURES=$((FAILURES + 1))
fi

# 2. Check docker-compose.yml
echo "--> Checking docker-compose.yml..."
for setting in "read_only: true" "no-new-privileges:true" "cap_drop:" "ALL"; do
    if ! grep -q "${setting}" "${REPO_ROOT}/docker-compose.yml"; then
        echo "ERROR: docker-compose.yml is missing required security option: ${setting}" >&2
        FAILURES=$((FAILURES + 1))
    fi
done

# 3. Check Benchmark Dockerfiles
echo "--> Checking Benchmark Dockerfiles..."
if ! grep -q "USER 10001:10001" "${REPO_ROOT}/benchmarks/load/docker/Dockerfile.gql"; then
    echo "ERROR: Dockerfile.gql does not specify 'USER 10001:10001'" >&2
    FAILURES=$((FAILURES + 1))
fi

if grep -q "ASPNETCORE_ENVIRONMENT=Development" "${REPO_ROOT}/benchmarks/load/docker/Dockerfile.gql"; then
    echo "ERROR: Dockerfile.gql must not run in Development environment" >&2
    FAILURES=$((FAILURES + 1))
fi

# 4. Check sqlserver entrypoint for cleartext password on command line
echo "--> Checking SQL Server entrypoint..."
if grep -q "sqlcmd .* -P" "${REPO_ROOT}/deploy/containers/sqlserver/entrypoint.sh"; then
    echo "ERROR: SQL Server entrypoint exposes cleartext password on CLI arguments via -P" >&2
    FAILURES=$((FAILURES + 1))
fi

# 5. Check Reverse Proxy /metrics access
echo "--> Checking reverse proxy /metrics..."
if ! grep -A 2 "location /metrics" "${REPO_ROOT}/deploy/containers/reverse-proxy/nginx.conf" | grep -q "deny all"; then
    echo "ERROR: nginx.conf does not deny /metrics access" >&2
    FAILURES=$((FAILURES + 1))
fi

# 6. Reverse proxy must run non-root and the compose stack must drop capabilities (SR-D-08)
echo "--> Checking benchmark reverse proxy hardening..."
if ! grep -q "^USER nginx" "${REPO_ROOT}/deploy/containers/reverse-proxy/Containerfile"; then
    echo "ERROR: reverse-proxy Containerfile does not run as non-root (USER nginx)" >&2
    FAILURES=$((FAILURES + 1))
fi
if ! sed -n '/^  reverse-proxy:/,/^  load-generator:/p' "${REPO_ROOT}/deploy/podman-compose.yaml" | grep -q "cap_drop:"; then
    echo "ERROR: podman-compose.yaml reverse-proxy does not drop capabilities" >&2
    FAILURES=$((FAILURES + 1))
fi
if grep -Eq '\$\{[A-Z_]+:-\$\{GATEWAY_HMAC_SECRET' "${REPO_ROOT}/deploy/podman-compose.yaml"; then
    echo "ERROR: podman-compose.yaml falls back to the shared GATEWAY_HMAC_SECRET for other consumers" >&2
    FAILURES=$((FAILURES + 1))
fi

# 7. Helm: production render must fail without authenticated metrics scraping (SR-D-06) and without the required
#    authentication / trusted-proxy / tenant-column settings (SEC2-09).
if command -v helm >/dev/null 2>&1; then
    echo "--> Checking Helm production render guards..."
    CHART="${REPO_ROOT}/deploy/helm/autheris"
    BASE_CORE=(-f "${CHART}/values.production.yaml" --set image.digest=sha256:0)
    # Required production settings (#1576): signing keys and the audit anchor signer are referenced by Secret name only.
    BULK_KEY=(--set gateway.security.bulkStreamSigningKey.existingSecret=bulk-secret)
    GRANT_KEY=(--set gateway.security.grantRecordsSigningKey.existingSecret=grant-secret)
    ANCHOR_SIGNER=(--set gateway.audit.anchor.signerKey.existingSecret=anchor-secret)
    KERB_TAB=(--set gateway.authentication.kerberos.keytab.existingSecret=krb-keytab)
    BASE=("${BASE_CORE[@]}" "${BULK_KEY[@]}" "${GRANT_KEY[@]}" "${ANCHOR_SIGNER[@]}")
    # O-1: no implicit realm exists; every enabled provider needs an explicit realm of the matching kind, bound by fixedTenantId.
    REALM_ENTRA=(--set gateway.authentication.realms.workforce.kind=EntraWorkforce --set gateway.authentication.realms.workforce.fixedTenantId=corp)
    REALM_ADFS=(--set gateway.authentication.realms.adfsrealm.kind=Adfs --set gateway.authentication.realms.adfsrealm.fixedTenantId=corp)
    REALM_FWD=(--set gateway.authentication.realms.proxy.kind=ForwardAuth --set gateway.authentication.realms.proxy.fixedTenantId=corp)
    REALM_KRB=(--set gateway.authentication.realms.domain.kind=Kerberos --set gateway.authentication.realms.domain.fixedTenantId=corp)
    ENTRA=(--set gateway.authentication.entraId.enabled=true
           --set gateway.authentication.entraId.tenantId=tenant
           --set gateway.authentication.entraId.clientId=client
           --set gateway.authentication.entraId.audience=api://autheris
           "${REALM_ENTRA[@]}")

    render() { helm template t "${CHART}" "$@" 2>&1; }
    # A negative render must fail for the expected reason (error message pattern), not for an unrelated template error.
    expect_failure() {
        local label="$1" pattern="$2"; shift 2
        local out
        if out="$(helm template t "${CHART}" "$@" 2>&1)"; then
            echo "ERROR: production Helm render must fail: ${label}" >&2
            FAILURES=$((FAILURES + 1))
        elif ! grep -qE "${pattern}" <<<"${out}"; then
            echo "ERROR: production Helm render failed for the wrong reason (${label}): ${out}" >&2
            FAILURES=$((FAILURES + 1))
        fi
    }
    expect_success() {
        local label="$1"; shift
        local out
        if ! out="$(helm template t "${CHART}" "$@" 2>&1)"; then
            echo "ERROR: production Helm render must succeed (${label}): ${out}" >&2
            FAILURES=$((FAILURES + 1))
        fi
    }
    FWD=(--set gateway.authentication.forwardAuth.enabled=true
         --set 'gateway.authentication.forwardAuth.trustedProxies={10.1.2.3}'
         --set 'gateway.authentication.forwardAuth.trustedNetworks={10.1.2.0/24}'
         --set gateway.authentication.forwardAuth.sharedSecret.existingSecret=fwd-secret
         "${REALM_FWD[@]}")

    # Positive render: a fully configured production release renders and carries the authenticated ServiceMonitor.
    if ! POSITIVE="$(render "${BASE[@]}" "${ENTRA[@]}")"; then
        echo "ERROR: fully configured production Helm render failed: ${POSITIVE}" >&2
        FAILURES=$((FAILURES + 1))
    else
        grep -q "authorization:" <<<"${POSITIVE}" || { echo "ERROR: production Helm render has no authenticated ServiceMonitor" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'Gateway__DataSources__RequireTenantColumn: "true"' <<<"${POSITIVE}" || { echo "ERROR: production Helm render does not enable RequireTenantColumn" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'Gateway__Authentication__EntraId__Audience: "api://autheris"' <<<"${POSITIVE}" || { echo "ERROR: production Helm render does not carry the EntraId audience" >&2; FAILURES=$((FAILURES + 1)); }
    fi

    expect_failure "unauthenticated ServiceMonitor" "must be bearer or mtls" "${BASE[@]}" "${ENTRA[@]}" --set monitoring.serviceMonitor.auth.type=none
    expect_failure "no authentication provider" "exactly one of" "${BASE[@]}"
    expect_failure "two authentication providers" "exactly one of" "${BASE[@]}" "${ENTRA[@]}" \
        --set gateway.authentication.adfs.enabled=true --set gateway.authentication.adfs.authority=https://adfs.example/adfs \
        --set gateway.authentication.adfs.audience=api://autheris "${REALM_ADFS[@]}"
    for field in tenantId clientId audience; do
        expect_failure "EntraId ${field} missing" "entraId.${field} is required" "${BASE[@]}" "${ENTRA[@]}" --set "gateway.authentication.entraId.${field}="
    done
    expect_failure "ADFS authority missing" "adfs.authority is required" "${BASE[@]}" "${REALM_ADFS[@]}" --set gateway.authentication.adfs.enabled=true \
        --set gateway.authentication.adfs.audience=api://autheris
    expect_failure "ADFS audience missing" "adfs.audience is required" "${BASE[@]}" "${REALM_ADFS[@]}" --set gateway.authentication.adfs.enabled=true \
        --set gateway.authentication.adfs.authority=https://adfs.example/adfs
    expect_failure "forwardAuth without trustedProxies" "trustedProxies must list" "${BASE[@]}" "${REALM_FWD[@]}" --set gateway.authentication.forwardAuth.enabled=true
    expect_failure "forwardAuth with empty trustedNetworks" "trustedNetworks must be set explicitly" "${BASE[@]}" "${FWD[@]}" \
        --set 'gateway.authentication.forwardAuth.trustedNetworks=null'
    expect_failure "forwardAuth without shared secret" "sharedSecret.existingSecret" "${BASE[@]}" "${FWD[@]}" \
        --set gateway.authentication.forwardAuth.sharedSecret.existingSecret=
    expect_failure "RequireTenantColumn disabled without exemption" "requireTenantColumn must be true" "${BASE[@]}" "${ENTRA[@]}" \
        --set gateway.dataSources.requireTenantColumn=false

    # O-1: an enabled provider without a realm of its kind fails the render with the explicit message (no implicit realm).
    expect_failure "EntraId without a realm" "gateway.authentication.realms needs a realm of kind EntraWorkforce when gateway.authentication.entraId is enabled \(no implicit realm exists\)" \
        "${BASE[@]}" --set gateway.authentication.entraId.enabled=true --set gateway.authentication.entraId.tenantId=tenant \
        --set gateway.authentication.entraId.clientId=client --set gateway.authentication.entraId.audience=api://autheris
    expect_failure "Kerberos without a realm" "gateway.authentication.realms needs a realm of kind Kerberos when gateway.authentication.kerberos is enabled \(no implicit realm exists\)" \
        "${BASE[@]}" "${KERB_TAB[@]}" --set gateway.authentication.kerberos.enabled=true
    # DT-A-13: the removed revocation switch must fail the render instead of being ignored.
    expect_failure "failClosedOnRevocationLookupError set" "gateway.redis.failClosedOnRevocationLookupError was removed" "${BASE[@]}" "${ENTRA[@]}" \
        --set gateway.redis.failClosedOnRevocationLookupError=true

    expect_success "explicit RequireTenantColumn exemption" "${BASE[@]}" "${ENTRA[@]}" --set gateway.dataSources.requireTenantColumn=false \
        --set gateway.dataSources.requireTenantColumnExemption=true
    expect_success "kerberos only" "${BASE[@]}" "${REALM_KRB[@]}" "${KERB_TAB[@]}" --set gateway.authentication.kerberos.enabled=true
    expect_success "adfs only" "${BASE[@]}" "${REALM_ADFS[@]}" --set gateway.authentication.adfs.enabled=true \
        --set gateway.authentication.adfs.authority=https://adfs.example/adfs --set gateway.authentication.adfs.audience=api://autheris
    if ! FWDOUT="$(render "${BASE[@]}" "${FWD[@]}")"; then
        echo "ERROR: forwardAuth with trusted proxies, networks and shared secret must render: ${FWDOUT}" >&2
        FAILURES=$((FAILURES + 1))
    elif ! grep -q 'ForwardAuth__TrustedProxies__0: "10.1.2.3"' <<<"${FWDOUT}" \
        || ! grep -q 'ForwardAuth__TrustedNetworks__0: "10.1.2.0/24"' <<<"${FWDOUT}" \
        || ! grep -q 'Gateway__Authentication__ForwardAuth__SharedSecret' <<<"${FWDOUT}"; then
        echo "ERROR: forwardAuth render does not carry trusted proxies, networks and the shared secret reference" >&2
        FAILURES=$((FAILURES + 1))
    fi

    # Required production settings and container wiring (issue #1576): every secret reaches the pod by secretKeyRef, and the render
    # fails closed while a required setting is missing, empty or whitespace-only.
    expect_failure "missing hmac" "gateway.security.hmacSecretExistingSecret" "${BASE[@]}" "${ENTRA[@]}" --set gateway.security.hmacSecretExistingSecret=null
    expect_failure "empty-string hmac" "gateway.security.hmacSecretExistingSecret" "${BASE[@]}" "${ENTRA[@]}" --set-string 'gateway.security.hmacSecretExistingSecret=   '
    expect_failure "missing bulkstream key" "gateway.security.bulkStreamSigningKey.existingSecret" "${BASE_CORE[@]}" "${GRANT_KEY[@]}" "${ANCHOR_SIGNER[@]}" "${ENTRA[@]}"
    expect_failure "missing grantrecords key" "gateway.security.grantRecordsSigningKey.existingSecret" "${BASE_CORE[@]}" "${BULK_KEY[@]}" "${ANCHOR_SIGNER[@]}" "${ENTRA[@]}"
    expect_failure "missing audit anchor" "gateway.audit.anchor" "${BASE_CORE[@]}" "${BULK_KEY[@]}" "${GRANT_KEY[@]}" "${ENTRA[@]}"
    expect_failure "missing keytab (kerberos)" "gateway.authentication.kerberos.keytab" "${BASE[@]}" "${REALM_KRB[@]}" --set gateway.authentication.kerberos.enabled=true
    expect_failure "extraEnv ASPNETCORE_ENVIRONMENT denied" "reserved environment variable name" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=ASPNETCORE_ENVIRONMENT' --set 'extraEnv[0].value=Development'
    expect_failure "extraEnv AUTHERIS_ALLOW_DEV_IN_CONTAINER denied" "reserved environment variable name" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=AUTHERIS_ALLOW_DEV_IN_CONTAINER' --set-string 'extraEnv[0].value=true'
    expect_failure "extraEnv Gateway__DataMasking__ prefix denied" "reserved environment variable prefix" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=Gateway__DataMasking__PreventInDbHmacKeyExposure' --set 'extraEnv[0].value=false'
    expect_failure "extraEnv duplicate of a chart variable denied" "duplicates an environment variable the chart renders" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=Gateway__State__StateDirectory' --set 'extraEnv[0].value=/tmp/state'
    expect_failure "anchor path on emptyDir denied" "must not be inside /app/data or /tmp" "${BASE[@]}" "${ENTRA[@]}" \
        --set gateway.audit.anchor.persistentVolumeClaim.existingClaim=audit-pvc --set gateway.audit.anchor.persistentVolumeClaim.mountPath=/app/data
    expect_failure "anchor path traversal into /tmp denied" "must not be inside /app/data or /tmp" "${BASE[@]}" "${ENTRA[@]}" \
        --set gateway.audit.anchor.persistentVolumeClaim.existingClaim=audit-pvc --set gateway.audit.anchor.persistentVolumeClaim.mountPath=/var/../tmp/audit
    expect_success "extraEnv benign name accepted" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=HTTP_PROXY' --set 'extraEnv[0].value=http://proxy.example:3128'
    expect_success "anchor persistent volume claim only" "${BASE_CORE[@]}" "${BULK_KEY[@]}" "${GRANT_KEY[@]}" "${ENTRA[@]}" \
        --set gateway.audit.anchor.persistentVolumeClaim.existingClaim=audit-pvc
    expect_failure "extraEnv Authentication__ prefix denied" "reserved environment variable prefix" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=Authentication__Realms__Realms__x__Kind' --set 'extraEnv[0].value=ForwardAuth'
    expect_failure "extraEnv Gateway__Audit__ChainAnchorPath denied" "reserved environment variable prefix" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=Gateway__Audit__ChainAnchorPath' --set 'extraEnv[0].value=/tmp/anchor'
    expect_failure "extraEnv ConfigMap key lower-cased denied" "reserved environment variable prefix" "${BASE[@]}" "${ENTRA[@]}" \
        --set 'extraEnv[0].name=gateway__datasources__requiretenantcolumn' --set-string 'extraEnv[0].value=false'
    # With enforcement off, no denylist applies.
    expect_success "extraEnv ASPNETCORE_ENVIRONMENT accepted without enforcement" \
        --set 'extraEnv[0].name=ASPNETCORE_ENVIRONMENT' --set 'extraEnv[0].value=Development'
    if ! WIRED="$(render "${BASE[@]}" "${REALM_KRB[@]}" "${KERB_TAB[@]}" --set gateway.authentication.kerberos.enabled=true \
            --set gateway.audit.anchor.persistentVolumeClaim.existingClaim=audit-pvc \
            --set 'extraVolumes[0].name=db-ca' --set 'extraVolumes[0].configMap.name=db-ca' \
            --set 'extraVolumeMounts[0].name=db-ca' --set 'extraVolumeMounts[0].mountPath=/etc/db-ca' --set 'extraVolumeMounts[0].readOnly=true')"; then
        echo "ERROR: fully wired production Helm render failed: ${WIRED}" >&2
        FAILURES=$((FAILURES + 1))
    else
        for secret_env in AUTHERIS_HMAC_SECRET Gateway__RestApi__BulkStream__SigningKey Gateway__Governance__GrantRecords__SigningKey AUTHERIS_AUDIT_ANCHOR_SIGNER_KEY; do
            grep -A3 "name: ${secret_env}\$" <<<"${WIRED}" | grep -q 'secretKeyRef:' || { echo "ERROR: ${secret_env} is not injected through secretKeyRef" >&2; FAILURES=$((FAILURES + 1)); }
            if grep -A1 "name: ${secret_env}\$" <<<"${WIRED}" | grep -q 'value:'; then
                echo "ERROR: ${secret_env} carries a literal value" >&2
                FAILURES=$((FAILURES + 1))
            fi
        done
        grep -q 'value: "AUTHERIS_HMAC_SECRET"' <<<"${WIRED}" || { echo "ERROR: HMAC key vault reference does not name AUTHERIS_HMAC_SECRET" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'Gateway__Audit__ChainAnchorPath' <<<"${WIRED}" || { echo "ERROR: audit anchor path is not rendered for the persistent volume claim" >&2; FAILURES=$((FAILURES + 1)); }
        grep -A2 'name: krb5-keytab$' <<<"${WIRED}" | grep -q 'mountPath: /etc/autheris/krb5' || { echo "ERROR: keytab mount is missing" >&2; FAILURES=$((FAILURES + 1)); }
        grep -A3 'mountPath: /etc/autheris/krb5$' <<<"${WIRED}" | grep -q 'readOnly: true' || { echo "ERROR: keytab mount is not read-only" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'defaultMode: 0400' <<<"${WIRED}" || { echo "ERROR: keytab volume does not use mode 0400" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'value: "FILE:/etc/autheris/krb5/krb5.keytab"' <<<"${WIRED}" || { echo "ERROR: KRB5_KTNAME does not point at the keytab mount" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'mountPath: /app/data$' <<<"${WIRED}" || { echo "ERROR: /app/data emptyDir is not mounted" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'mountPath: /etc/db-ca$' <<<"${WIRED}" || { echo "ERROR: extraVolumeMounts are not rendered" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'readOnlyRootFilesystem: true' <<<"${WIRED}" || { echo "ERROR: readOnlyRootFilesystem was weakened" >&2; FAILURES=$((FAILURES + 1)); }
    fi

    # Migration job startup (#1576): the job runs the full host startup, so it needs the audit anchor settings, but never the
    # persistent volume claim (the job never relies on a persisted anchor).
    job_block() { awk '/^kind: Job$/{flag=1} /^---$/{flag=0} flag' <<<"$1"; }
    if ! JOBSIG="$(render "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true)"; then
        echo "ERROR: production Helm render with migration job and signer failed: ${JOBSIG}" >&2
        FAILURES=$((FAILURES + 1))
    else
        JOB_BLOCK="$(job_block "${JOBSIG}")"
        grep -A3 'name: AUTHERIS_AUDIT_ANCHOR_SIGNER_KEY$' <<<"${JOB_BLOCK}" | grep -q 'secretKeyRef:' || { echo "ERROR: migration job lacks the anchor signer secretKeyRef" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'name: Gateway__Audit__ChainAnchorSignerKeyVaultRef$' <<<"${JOB_BLOCK}" || { echo "ERROR: migration job lacks the anchor signer reference" >&2; FAILURES=$((FAILURES + 1)); }
        if grep -q 'ChainAnchorPath' <<<"${JOB_BLOCK}"; then echo "ERROR: migration job must not set ChainAnchorPath when a signer is configured" >&2; FAILURES=$((FAILURES + 1)); fi
    fi
    if ! JOBPVC="$(render "${BASE_CORE[@]}" "${BULK_KEY[@]}" "${GRANT_KEY[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true \
            --set gateway.audit.anchor.persistentVolumeClaim.existingClaim=audit-pvc)"; then
        echo "ERROR: production Helm render with migration job and PVC anchor failed: ${JOBPVC}" >&2
        FAILURES=$((FAILURES + 1))
    else
        JOB_BLOCK="$(job_block "${JOBPVC}")"
        grep -q 'value: "/app/data/audit-chain.anchor"' <<<"${JOB_BLOCK}" || { echo "ERROR: migration job lacks the job-local ChainAnchorPath" >&2; FAILURES=$((FAILURES + 1)); }
        if grep -q 'persistentVolumeClaim' <<<"${JOB_BLOCK}" || grep -q 'AUTHERIS_AUDIT_ANCHOR_SIGNER_KEY' <<<"${JOB_BLOCK}"; then
            echo "ERROR: migration job must not mount the anchor volume claim" >&2
            FAILURES=$((FAILURES + 1))
        fi
    fi
    if ! JOBKRB="$(render "${BASE[@]}" "${REALM_KRB[@]}" "${KERB_TAB[@]}" --set gateway.authentication.kerberos.enabled=true --set governanceMigrationJob.enabled=true)"; then
        echo "ERROR: production Helm render with migration job and kerberos failed: ${JOBKRB}" >&2
        FAILURES=$((FAILURES + 1))
    else
        JOB_BLOCK="$(job_block "${JOBKRB}")"
        grep -A3 'mountPath: /etc/autheris/krb5$' <<<"${JOB_BLOCK}" | grep -q 'readOnly: true' || { echo "ERROR: migration job keytab mount missing or not read-only" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'defaultMode: 0400' <<<"${JOB_BLOCK}" || { echo "ERROR: migration job keytab volume does not use mode 0400" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'value: "FILE:/etc/autheris/krb5/krb5.keytab"' <<<"${JOB_BLOCK}" || { echo "ERROR: migration job KRB5_KTNAME missing" >&2; FAILURES=$((FAILURES + 1)); }
    fi

    # Admin API exposure (issue #281, SEC-281-6): the default ingress must deny /api/admin; exposeAdmin=true must remove the rule.
    if ! DEFOUT="$(render)"; then
        echo "ERROR: default Helm render failed: ${DEFOUT}" >&2
        FAILURES=$((FAILURES + 1))
    elif ! grep -q 'path: /api/admin' <<<"${DEFOUT}" || ! grep -q -- '-admin-blocked' <<<"${DEFOUT}"; then
        echo "ERROR: default Helm ingress exposes /api/admin (no deny rule rendered)" >&2
        FAILURES=$((FAILURES + 1))
    elif grep -qi 'snippet' <<<"${DEFOUT}"; then
        echo "ERROR: default Helm render contains a snippet annotation" >&2
        FAILURES=$((FAILURES + 1))
    fi
    if ! OPTOUT="$(render --set ingress.exposeAdmin=true)"; then
        echo "ERROR: Helm render with ingress.exposeAdmin=true failed: ${OPTOUT}" >&2
        FAILURES=$((FAILURES + 1))
    elif grep -q 'path: /api/admin' <<<"${OPTOUT}"; then
        echo "ERROR: ingress.exposeAdmin=true still renders the /api/admin rule" >&2
        FAILURES=$((FAILURES + 1))
    fi
    # A non-boolean exposeAdmin must keep the deny rule (fail closed).
    if ! STROUT="$(render --set-string ingress.exposeAdmin=true)" || ! grep -q 'path: /api/admin' <<<"${STROUT}"; then
        echo "ERROR: string ingress.exposeAdmin=true must keep the /api/admin deny rule" >&2
        FAILURES=$((FAILURES + 1))
    fi
    # nginx: use-regex makes the deny case-insensitive; no snippet annotation may ever be rendered.
    if ! NGXOUT="$(render --set ingress.className=nginx)"; then
        echo "ERROR: nginx Helm render failed: ${NGXOUT}" >&2
        FAILURES=$((FAILURES + 1))
    elif ! grep -q 'nginx.ingress.kubernetes.io/use-regex: "true"' <<<"${NGXOUT}" || ! grep -q 'path: /api/admin' <<<"${NGXOUT}"; then
        echo "ERROR: nginx Helm render lacks use-regex or the /api/admin deny rule" >&2
        FAILURES=$((FAILURES + 1))
    elif grep -qi 'snippet' <<<"${NGXOUT}"; then
        echo "ERROR: nginx Helm render contains a snippet annotation" >&2
        FAILURES=$((FAILURES + 1))
    fi
    if ! NGXOPT="$(render --set ingress.className=nginx --set ingress.nginxCaseInsensitiveAdminDeny=false)" \
        || ! grep -q 'path: /api/admin' <<<"${NGXOPT}" || grep -q 'use-regex' <<<"${NGXOPT}"; then
        echo "ERROR: nginx opt-out render must keep the deny rule and omit use-regex" >&2
        FAILURES=$((FAILURES + 1))
    fi
    if ! NGXUSR="$(render --set ingress.className=nginx --set-string 'ingress.annotations.nginx\.ingress\.kubernetes\.io/use-regex=false')" \
        || ! grep -q 'use-regex: "true"' <<<"${NGXUSR}" || grep -q 'use-regex: "false"' <<<"${NGXUSR}"; then
        echo "ERROR: a user annotation must not switch off use-regex while the deny rule relies on it" >&2
        FAILURES=$((FAILURES + 1))
    fi
    if ! EXPNGX="$(render --set ingress.className=nginx --set ingress.exposeAdmin=true)" || grep -qi 'snippet' <<<"${EXPNGX}"; then
        echo "ERROR: nginx render with exposeAdmin=true failed or contains a snippet annotation" >&2
        FAILURES=$((FAILURES + 1))
    fi

    # NF-HA-01 wiring (WAVE3-STARTUP-SC-03/04): the four Gateway__HighAvailability__* env vars come from values, and the render fails
    # when an inequality is violated or a value is unset, non-numeric or not positive.
    for ha_out in "${DEFOUT}" "${POSITIVE}"; do
        for ha_key in DrainDelaySeconds ShutdownTimeoutSeconds QueryTimeoutSeconds TerminationGracePeriodSeconds; do
            grep -q "name: Gateway__HighAvailability__${ha_key}\$" <<<"${ha_out}" || { echo "ERROR: Helm render is missing Gateway__HighAvailability__${ha_key}" >&2; FAILURES=$((FAILURES + 1)); }
        done
    done
    expect_failure "grace period too short" "NF-HA-01b" "${BASE[@]}" "${ENTRA[@]}" --set terminationGracePeriodSeconds=30
    expect_failure "shutdown below query + 10" "NF-HA-01a" "${BASE[@]}" "${ENTRA[@]}" --set gateway.queryTimeoutSeconds=40
    expect_failure "non-positive drain" "gateway.drainDelaySeconds must be a positive" "${BASE[@]}" "${ENTRA[@]}" --set gateway.drainDelaySeconds=0
    expect_failure "drain above application range" "gateway.drainDelaySeconds must be between 1 and 30" "${BASE[@]}" "${ENTRA[@]}" --set gateway.drainDelaySeconds=31
    expect_failure "query timeout above application range" "gateway.queryTimeoutSeconds must be between 5 and 120" "${BASE[@]}" "${ENTRA[@]}" --set gateway.queryTimeoutSeconds=121
    expect_failure "shutdown above application range" "gateway.shutdownTimeoutSeconds must be between 10 and 180" "${BASE[@]}" "${ENTRA[@]}" --set gateway.shutdownTimeoutSeconds=181
    expect_failure "grace above application range" "terminationGracePeriodSeconds must be between 20 and 300" "${BASE[@]}" "${ENTRA[@]}" --set terminationGracePeriodSeconds=301
    expect_failure "non-numeric shutdown" "gateway.shutdownTimeoutSeconds must be a positive" "${BASE[@]}" "${ENTRA[@]}" --set-string gateway.shutdownTimeoutSeconds=abc
    expect_failure "unset query timeout" "gateway.queryTimeoutSeconds must be a positive" "${BASE[@]}" "${ENTRA[@]}" --set gateway.queryTimeoutSeconds=null

    # Governance migration job credential separation: requires distinct DDL migration credentials when enabled,
    # and never injects Gateway__GovernanceDb__MigrationConnectionString into the runtime Deployment.
    expect_failure "migration job empty secret key" "governanceMigrationJob.migrationConnectionStringSecretKey must reference DDL migration credentials separate" \
        "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true --set governanceMigrationJob.migrationConnectionStringSecretKey=
    expect_failure "migration job whitespace secret key" "governanceMigrationJob.migrationConnectionStringSecretKey must reference DDL migration credentials separate" \
        "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true --set 'governanceMigrationJob.migrationConnectionStringSecretKey=   '
    expect_failure "migration job same secret and key as runtime" "governanceMigrationJob.migrationConnectionStringSecretKey must reference DDL migration credentials separate" \
        "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true --set governanceMigrationJob.migrationConnectionStringSecretKey=connectionString
    expect_failure "migration job padded same secret and key as runtime" "governanceMigrationJob.migrationConnectionStringSecretKey must reference DDL migration credentials separate" \
        "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true --set 'governanceMigrationJob.existingSecret= autheris-db-secrets ' --set 'governanceMigrationJob.migrationConnectionStringSecretKey= connectionString '
    expect_failure "migration job empty runtime secret key" "gateway.governanceDb.connectionStringSecretKey is required" \
        "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true --set gateway.governanceDb.connectionStringSecretKey=
    expect_success "migration job with distinct secret and key" \
        "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true --set governanceMigrationJob.existingSecret=autheris-mig-secrets --set governanceMigrationJob.migrationConnectionStringSecretKey=connectionString
    if ! MIGOUT="$(render "${BASE[@]}" "${ENTRA[@]}" --set governanceMigrationJob.enabled=true)"; then
        echo "ERROR: production Helm render with governanceMigrationJob.enabled=true failed: ${MIGOUT}" >&2
        FAILURES=$((FAILURES + 1))
    else
        grep -q 'name: Gateway__GovernanceDb__MigrationConnectionString$' <<<"${MIGOUT}" || { echo "ERROR: migration job render missing Gateway__GovernanceDb__MigrationConnectionString" >&2; FAILURES=$((FAILURES + 1)); }
        grep -q 'key: migrationConnectionString$' <<<"${MIGOUT}" || { echo "ERROR: migration job render missing migrationConnectionString secret key" >&2; FAILURES=$((FAILURES + 1)); }
        DEP_BLOCK="$(awk '/^kind: Deployment$/{flag=1} /^---$/{flag=0} flag' <<<"${MIGOUT}")"
        if [ -z "${DEP_BLOCK}" ]; then
            echo "ERROR: migration job render did not contain a Deployment manifest" >&2
            FAILURES=$((FAILURES + 1))
        else
            grep -q 'value: "Verify"' <<<"${DEP_BLOCK}" || { echo "ERROR: Deployment render must set runtime Migrations__Mode=Verify" >&2; FAILURES=$((FAILURES + 1)); }
            if grep -q 'Gateway__GovernanceDb__MigrationConnectionString' <<<"${DEP_BLOCK}"; then
                echo "ERROR: Deployment pod must never receive Gateway__GovernanceDb__MigrationConnectionString" >&2
                FAILURES=$((FAILURES + 1))
            fi
        fi
    fi
else
    echo "--> helm not installed; skipping Helm render checks (CI job helm-render runs them)."
fi

# 7b. No benchmark connection string may trust the SQL Server certificate blindly (SR-D-08)
echo "--> Checking TrustServerCertificate..."
if grep -rniE "TrustServerCertificate=True" "${REPO_ROOT}/deploy" --exclude="verify-hardening.sh" --exclude-dir=certs >/dev/null; then
    echo "ERROR: deploy/ contains TrustServerCertificate=True" >&2
    FAILURES=$((FAILURES + 1))
fi
if ! sed -n '/^  reverse-proxy:/,/^  load-generator:/p' "${REPO_ROOT}/deploy/podman-compose.yaml" | grep -q "read_only: true"; then
    echo "ERROR: podman-compose.yaml reverse-proxy does not use a read-only root filesystem" >&2
    FAILURES=$((FAILURES + 1))
fi

# 8. Every container base image is pinned to a full patch tag plus digest (SEC2-08).
# A FROM that names an earlier build stage of the same file (directly, or as <stage-prefix>${ARG} for a
# build-arg selected stage) is not an external image and is exempt; an unknown bare name is still an error.
echo "--> Checking base image pins..."
PIN_RE='^FROM[[:space:]]+(--platform=[^[:space:]]+[[:space:]]+)?[^[:space:]@]+:[0-9]+\.[0-9]+\.[0-9]+[^@[:space:]]*@sha256:[0-9a-f]{64}'
while IFS= read -r dockerfile; do
    stages=()
    while IFS= read -r from; do
        ref="$(sed -E 's/^FROM[[:space:]]+(--platform=[^[:space:]]+[[:space:]]+)?([^[:space:]]+).*/\2/' <<<"${from}")"
        alias="$(sed -nE 's/.*[[:space:]][Aa][Ss][[:space:]]+([^[:space:]]+)[[:space:]]*$/\1/p' <<<"${from}")"
        ok=0
        if grep -Eq "${PIN_RE}" <<<"${from}"; then
            ok=1
        elif [[ "${ref}" != *:* && "${ref}" != *@* ]]; then
            for st in "${stages[@]}"; do
                if [ "${ref}" = "${st}" ]; then ok=1; break; fi
            done
            if [ "${ok}" -eq 0 ] && [[ "${ref}" =~ ^([A-Za-z0-9._-]+)\$\{[A-Za-z_][A-Za-z0-9_]*\}$ ]]; then
                prefix="${BASH_REMATCH[1]}"
                for st in "${stages[@]}"; do
                    if [[ "${st}" == "${prefix}"* ]]; then ok=1; break; fi
                done
            fi
        fi
        if [ "${ok}" -eq 0 ]; then
            echo "ERROR: ${dockerfile#"${REPO_ROOT}"/}: base image is not pinned to <major>.<minor>.<patch>@sha256: (${from})" >&2
            FAILURES=$((FAILURES + 1))
        fi
        if [ -n "${alias}" ]; then stages+=("${alias}"); fi
    done < <(grep -E '^FROM[[:space:]]' "${dockerfile}")
done < <(find "${REPO_ROOT}" \( -name .git -o -name bin -o -name obj -o -name node_modules \) -prune -o -type f \( -name 'Dockerfile*' -o -name 'Containerfile*' \) -print)

if [ "$FAILURES" -gt 0 ]; then
    echo "❌ Container hardening verification FAILED with ${FAILURES} error(s)." >&2
    exit 1
fi

echo "✅ All container hardening security checks PASSED."
