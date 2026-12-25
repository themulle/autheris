{{/*
Expand the name of the chart.
*/}}
{{- define "autheris.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "autheris.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "autheris.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "autheris.labels" -}}
helm.sh/chart: {{ include "autheris.chart" . }}
{{ include "autheris.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Labels of the governance migration job (ConfigMap, Job, pod). Deliberately NOT derived from the application selector labels:
the name differs, so the Service, ServiceMonitor, PodDisruptionBudget and the application NetworkPolicy never select the job pod.
*/}}
{{- define "autheris.migrationLabels" -}}
helm.sh/chart: {{ include "autheris.chart" . }}
app.kubernetes.io/name: {{ printf "%s-migrate" (include "autheris.name" .) | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/component: governance-migration
{{- end }}

{{/*
Selector labels
*/}}
{{- define "autheris.selectorLabels" -}}
app.kubernetes.io/name: {{ include "autheris.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "autheris.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "autheris.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Container image reference. Renders repo@digest when image.digest is set (immutable),
otherwise repo:tag where tag defaults to the chart appVersion (never a floating "latest").
Fails when image.requireDigest is true and no digest is configured.
*/}}
{{- define "autheris.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- if .Values.image.requireDigest -}}
{{- fail "image.digest is required (image.requireDigest=true): set --set image.digest=sha256:<digest> to pin the image immutably" -}}
{{- end -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end }}

{{/*
Gateway configuration shared by the application ConfigMap and the governance migration hook ConfigMap.
Rendered as the entries of a ConfigMap "data" block.
*/}}
{{- define "autheris.configData" -}}
{{- include "autheris.requiredSettingsGuards" . -}}
{{- include "autheris.configDataEntries" . -}}
{{- end }}

{{/*
Fails the render when a map of the values holds a key the chart does not pass on. Input: path, map, known (list of keys).
Without this check a misspelled or missing key would disappear and the gateway would start with a wider configuration than intended.
*/}}
{{- define "autheris.onlyKnownKeys" -}}
{{- $known := .known }}
{{- $path := .path }}
{{- if not (kindIs "map" .map) }}
{{- fail (printf "%s must be a map" $path) }}
{{- end }}
{{- range $key, $_ := .map }}
{{- if not (has $key $known) }}
{{- fail (printf "%s.%s is not a known setting (known: %s)" $path $key (join ", " $known)) }}
{{- end }}
{{- end }}
{{- end }}

{{/*
One line "<prefix>__<Key>: <value>" per scalar key of a map. A key that is set to false or 0 is passed on as well.
Input: prefix, map, keys.
*/}}
{{- define "autheris.scalarEntries" -}}
{{- $map := .map }}
{{- $prefix := .prefix }}
{{- range $key := .keys }}
{{- if hasKey $map $key }}
{{- $value := index $map $key }}
{{- if kindIs "float64" $value }}{{ $value = int64 $value }}{{ end }}
{{- if not (or (kindIs "invalid" $value) (eq (toString $value) "")) }}
{{ $prefix }}__{{ $key | title }}: {{ $value | toString | quote }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Authentication:Realms (DT-A-11 / DT-SC-14). Input: realms (id -> realm), settings (gateway.authentication.realmSettings).
Every option of a realm is passed on or refused, never dropped. The SCIM bearer secrets come from a Secret (autheris.realmSecretEnv).
*/}}
{{- define "autheris.realmConfigEntries" -}}
{{- $settings := .settings }}
{{- include "autheris.onlyKnownKeys" (dict "path" "gateway.authentication.realmSettings" "map" $settings "known" (list "defaultRealm" "allowMixedAudiences" "scim")) }}
{{- include "autheris.scalarEntries" (dict "prefix" "Authentication__Realms" "map" $settings "keys" (list "defaultRealm" "allowMixedAudiences")) }}
{{- with $settings.scim }}
{{- include "autheris.onlyKnownKeys" (dict "path" "gateway.authentication.realmSettings.scim" "map" . "known" (list "allowedIpRanges" "requestsPerMinute" "massChangeProtection")) }}
{{- include "autheris.scalarEntries" (dict "prefix" "Authentication__Realms__Scim" "map" . "keys" (list "requestsPerMinute")) }}
{{- range $i, $v := .allowedIpRanges }}
Authentication__Realms__Scim__AllowedIpRanges__{{ $i }}: {{ $v | quote }}
{{- end }}
{{- with .massChangeProtection }}
{{- $keys := list "enabled" "maxDestructiveOperations" "windowMinutes" }}
{{- include "autheris.onlyKnownKeys" (dict "path" "gateway.authentication.realmSettings.scim.massChangeProtection" "map" . "known" $keys) }}
{{- include "autheris.scalarEntries" (dict "prefix" "Authentication__Realms__Scim__MassChangeProtection" "map" . "keys" $keys) }}
{{- end }}
{{- end }}
{{- $scalars := list "userKeyClaim" "upnClaim" "groupSource" "metadataAddress" "delegable" "allowPrivilegedSubjectRoles" }}
{{- $lists := list "issuers" "audiences" "resolverChain" "allowedClientIds" "readOnlyScopes" "allowedGatewayRoles" }}
{{- $known := concat (list "kind" "provisioning" "admission" "subjectRoles" "jwks" "scim") $scalars $lists }}
{{- range $id, $r := .realms }}
{{- $path := printf "gateway.authentication.realms.%s" $id }}
{{- $prefix := printf "Authentication__Realms__Realms__%s" $id }}
{{- include "autheris.onlyKnownKeys" (dict "path" $path "map" $r "known" $known) }}
{{ $prefix }}__Kind: {{ required (printf "%s.kind is required" $path) $r.kind | quote }}
{{ $prefix }}__Provisioning: {{ $r.provisioning | default "None" | quote }}
{{- include "autheris.scalarEntries" (dict "prefix" $prefix "map" $r "keys" $scalars) }}
{{- range $list := $lists }}
{{- $values := index $r $list }}
{{- if and (hasKey $r $list) (not (kindIs "slice" $values)) }}
{{- fail (printf "%s.%s must be a list" $path $list) }}
{{- end }}
{{- if and (hasKey $r $list) (has $list (list "allowedClientIds" "readOnlyScopes")) (not $values) }}
{{- fail (printf "%s.%s is empty: an empty list cannot be passed on. Remove the key to apply the default of the gateway, or list the values" $path $list) }}
{{- end }}
{{- range $i, $v := $values }}
{{ $prefix }}__{{ $list | title }}__{{ $i }}: {{ $v | toString | quote }}
{{- end }}
{{- end }}
{{- if hasKey $r "admission" }}
{{- $admission := $r.admission | default dict }}
{{- include "autheris.onlyKnownKeys" (dict "path" (printf "%s.admission" $path) "map" $admission "known" (list "claimName" "allowedValues")) }}
{{- if not (and $admission.claimName $admission.allowedValues) }}
{{- fail (printf "%s.admission needs claimName and allowedValues; remove the key to admit every principal of the realm" $path) }}
{{- end }}
{{ $prefix }}__Admission__ClaimName: {{ $admission.claimName | quote }}
{{- range $i, $v := $admission.allowedValues }}
{{ $prefix }}__Admission__AllowedValues__{{ $i }}: {{ $v | toString | quote }}
{{- end }}
{{- end }}
{{- range $i, $entry := $r.subjectRoles }}
{{- include "autheris.onlyKnownKeys" (dict "path" (printf "%s.subjectRoles[%d]" $path $i) "map" $entry "known" (list "subject" "roles")) }}
{{ $prefix }}__SubjectRoles__{{ $i }}__Subject: {{ required (printf "%s.subjectRoles[%d].subject is required" $path $i) $entry.subject | quote }}
{{- range $k, $role := $entry.roles }}
{{ $prefix }}__SubjectRoles__{{ $i }}__Roles__{{ $k }}: {{ $role | quote }}
{{- end }}
{{- end }}
{{- with $r.jwks }}
{{- $keys := list "file" "reloadIntervalMinutes" }}
{{- include "autheris.onlyKnownKeys" (dict "path" (printf "%s.jwks" $path) "map" . "known" $keys) }}
{{- include "autheris.scalarEntries" (dict "prefix" (printf "%s__Jwks" $prefix) "map" . "keys" $keys) }}
{{- end }}
{{- with $r.scim }}
{{- $keys := list "allowUpnCorrelation" "requireCorrelation" "maxSyncAgeMinutes" "staleSyncBehavior" "requestsPerMinute" }}
{{- include "autheris.onlyKnownKeys" (dict "path" (printf "%s.scim" $path) "map" . "known" (concat $keys (list "existingSecret" "primarySecretKey" "secondarySecretKey"))) }}
{{- include "autheris.scalarEntries" (dict "prefix" (printf "%s__Scim" $prefix) "map" . "keys" $keys) }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The SCIM bearer secrets of the realms as container environment entries.
*/}}
{{- define "autheris.realmSecretEnv" -}}
{{- range $id, $r := .Values.gateway.authentication.realms }}
{{- with $r.scim }}
{{- if .existingSecret }}
- name: Authentication__Realms__Realms__{{ $id }}__Scim__PrimarySecret
  valueFrom:
    secretKeyRef:
      name: {{ .existingSecret }}
      key: {{ .primarySecretKey | default "primarySecret" }}
{{- if .secondarySecretKey }}
- name: Authentication__Realms__Realms__{{ $id }}__Scim__SecondarySecret
  valueFrom:
    secretKeyRef:
      name: {{ $r.scim.existingSecret }}
      key: {{ .secondarySecretKey }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The entries of the gateway ConfigMap without the render guards (the guards read these keys to protect them from extraEnv).
*/}}
{{- define "autheris.configDataEntries" -}}
Gateway__GovernanceDb__Provider: {{ .Values.gateway.governanceDb.provider | quote }}
Gateway__Authentication__ForwardAuth__RequireTrustedProxy: "true"
{{- $allowedHosts := .Values.gateway.allowedHosts }}
{{- if not $allowedHosts }}
{{- $allowedHosts = list }}
{{- range .Values.ingress.hosts }}
{{- $allowedHosts = append $allowedHosts .host }}
{{- end }}
{{- end }}
{{- if not $allowedHosts }}
{{- fail "gateway.allowedHosts (or ingress.hosts) must list the host names clients use; the gateway refuses to start without Gateway:Hosting:AllowedHosts." }}
{{- end }}
{{- range $i, $h := $allowedHosts }}
Gateway__Hosting__AllowedHosts__{{ $i }}: {{ $h | quote }}
{{- end }}
{{- range $i, $n := (.Values.gateway.reverseProxy | default dict).knownNetworks }}
Gateway__ReverseProxy__KnownNetworks__{{ $i }}: {{ $n | toString | quote }}
{{- end }}
{{- /* SEC2-09: authentication and trusted proxy settings. */}}
{{- $enforce := .Values.gateway.production.enforceRequiredSettings }}
{{- $auth := .Values.gateway.authentication }}
{{- $enabled := list }}
{{- range $name := list "entraId" "adfs" "forwardAuth" "kerberos" }}
{{- if (index $auth $name).enabled }}
{{- $enabled = append $enabled $name }}
{{- end }}
{{- end }}
{{- if and $enforce (ne (len $enabled) 1) }}
{{- fail (printf "gateway.authentication: exactly one of entraId, adfs, forwardAuth, kerberos must be enabled when gateway.production.enforceRequiredSettings is true (enabled: %d)" (len $enabled)) }}
{{- end }}
{{- if $auth.entraId.enabled }}
Gateway__Authentication__EntraId__Enabled: "true"
Gateway__Authentication__EntraId__TenantId: {{ required "gateway.authentication.entraId.tenantId is required when entraId is enabled" $auth.entraId.tenantId | quote }}
Gateway__Authentication__EntraId__ClientId: {{ required "gateway.authentication.entraId.clientId is required when entraId is enabled" $auth.entraId.clientId | quote }}
Gateway__Authentication__EntraId__Audience: {{ required "gateway.authentication.entraId.audience is required when entraId is enabled" $auth.entraId.audience | quote }}
{{- $entraClients := $auth.entraId.allowedClientIds | default list }}
{{- range $i, $c := $entraClients }}
Gateway__Authentication__EntraId__AllowedClientIds__{{ $i }}: {{ $c | toString | quote }}
{{- end }}
{{- end }}
{{- if $auth.adfs.enabled }}
Gateway__Authentication__Adfs__Enabled: "true"
Gateway__Authentication__Adfs__Authority: {{ required "gateway.authentication.adfs.authority is required when adfs is enabled" $auth.adfs.authority | quote }}
Gateway__Authentication__Adfs__Audience: {{ required "gateway.authentication.adfs.audience is required when adfs is enabled" $auth.adfs.audience | quote }}
{{- $adfsClients := $auth.adfs.allowedClientIds | default list }}
{{- range $i, $c := $adfsClients }}
Gateway__Authentication__Adfs__AllowedClientIds__{{ $i }}: {{ $c | toString | quote }}
{{- end }}
{{- end }}
{{- if $auth.kerberos.enabled }}
Gateway__Authentication__EnableKerberos: "true"
{{- end }}
{{- if $auth.forwardAuth.enabled }}
Gateway__Authentication__Mode: "Upstream"
Gateway__Authentication__ForwardAuth__Enabled: "true"
{{- if not $auth.forwardAuth.trustedProxies }}
{{- fail "gateway.authentication.forwardAuth.trustedProxies must list the proxy addresses when forwardAuth is enabled" }}
{{- end }}
{{- range $i, $p := $auth.forwardAuth.trustedProxies }}
Gateway__Authentication__ForwardAuth__TrustedProxies__{{ $i }}: {{ $p | quote }}
{{- end }}
{{- $fa := $auth.forwardAuth }}
{{- $networks := $fa.trustedNetworks }}
{{- if not $networks }}
{{- if $enforce }}
{{- fail "gateway.authentication.forwardAuth.trustedNetworks must be set explicitly when forwardAuth is enabled and gateway.production.enforceRequiredSettings is true (the defaults in gateway.security.trustedNetworks are not accepted)" }}
{{- end }}
{{- $networks = .Values.gateway.security.trustedNetworks }}
{{- end }}
{{- range $i, $n := $networks }}
Gateway__Authentication__ForwardAuth__TrustedNetworks__{{ $i }}: {{ $n | quote }}
{{- end }}
{{- if and $enforce (not $fa.sharedSecret.existingSecret) (not $fa.sharedSecret.keyVaultRef) }}
{{- fail "gateway.authentication.forwardAuth.sharedSecret.existingSecret (or sharedSecret.keyVaultRef) is required when forwardAuth is enabled and gateway.production.enforceRequiredSettings is true" }}
{{- end }}
{{- with $fa.sharedSecret.keyVaultRef }}
Gateway__Authentication__ForwardAuth__SharedSecretKeyVaultRef: {{ . | quote }}
{{- end }}
{{- end }}
{{- /* DT-A-11 / DT-SC-14: identity realms are explicit; an enabled scheme needs a realm of the matching kind. */}}
{{- $realms := $auth.realms | default dict }}
{{- $kindOf := dict "entraId" "EntraWorkforce" "adfs" "Adfs" "forwardAuth" "ForwardAuth" "kerberos" "Kerberos" }}
{{- range $name := $enabled }}
{{- $kind := index $kindOf $name }}
{{- $found := false }}
{{- range $id, $r := $realms }}
{{- if eq $r.kind $kind }}
{{- $found = true }}
{{- end }}
{{- end }}
{{- if not $found }}
{{- fail (printf "gateway.authentication.realms needs a realm of kind %s when gateway.authentication.%s is enabled (no implicit realm exists)" $kind $name) }}
{{- end }}
{{- end }}
{{- include "autheris.realmConfigEntries" (dict "realms" $realms "settings" ($auth.realmSettings | default dict)) }}
{{- end }}

{{/*
Gateway environment variables shared by the application container and the governance migration job container.
Rendered as the entries of a container "env" list.
*/}}
{{- define "autheris.gatewayEnv" -}}
- name: ASPNETCORE_ENVIRONMENT
  value: {{ .Values.gateway.aspnetcoreEnvironment | quote }}
- name: ASPNETCORE_URLS
  value: "http://+:{{ .Values.service.targetPort }}"
# State and SQL endpoint definitions live on the writable /app/data emptyDir (dataVolume).
- name: Gateway__State__StateDirectory
  value: "/app/data/state"
- name: Gateway__SqlEndpoints__Directory
  value: "/app/data/queries"
{{- $security := .Values.gateway.security }}
{{- $hmacKeyVaultRef := $security.hmacSecretKeyVaultRef | default "" | toString | trim }}
{{- $hmacSecret := $security.hmacSecretExistingSecret | default "" | toString | trim }}
{{- if $hmacKeyVaultRef }}
- name: Gateway__DataMasking__HmacSecretKeyVaultRef
  value: {{ $hmacKeyVaultRef | quote }}
{{- else if $hmacSecret }}
- name: AUTHERIS_HMAC_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ $hmacSecret }}
      key: {{ $security.hmacSecretKey | default "hmacKey" }}
# The secret provider resolves a reference that equals an environment variable name to that variable's value.
- name: Gateway__DataMasking__HmacSecretKeyVaultRef
  value: "AUTHERIS_HMAC_SECRET"
{{- end }}
{{- $bulk := $security.bulkStreamSigningKey | default dict }}
{{- $bulkSecret := $bulk.existingSecret | default "" | toString | trim }}
{{- if $bulkSecret }}
- name: Gateway__RestApi__BulkStream__SigningKey
  valueFrom:
    secretKeyRef:
      name: {{ $bulkSecret }}
      key: {{ $bulk.key | default "bulkStreamSigningKey" }}
{{- end }}
{{- $grant := $security.grantRecordsSigningKey | default dict }}
{{- $grantSecret := $grant.existingSecret | default "" | toString | trim }}
{{- if $grantSecret }}
- name: Gateway__Governance__GrantRecords__SigningKey
  valueFrom:
    secretKeyRef:
      name: {{ $grantSecret }}
      key: {{ $grant.key | default "grantRecordsSigningKey" }}
{{- end }}
{{- if and .Values.gateway.authentication.forwardAuth.enabled .Values.gateway.authentication.forwardAuth.sharedSecret.existingSecret }}
- name: Gateway__Authentication__ForwardAuth__SharedSecret
  valueFrom:
    secretKeyRef:
      name: {{ .Values.gateway.authentication.forwardAuth.sharedSecret.existingSecret }}
      key: {{ .Values.gateway.authentication.forwardAuth.sharedSecret.key | default "sharedSecret" }}
{{- end }}
{{- include "autheris.realmSecretEnv" . }}
- name: Gateway__GovernanceDb__ConnectionString
  valueFrom:
    secretKeyRef:
      name: {{ required "gateway.governanceDb.existingSecret is required (secret holding the governance connection string)" .Values.gateway.governanceDb.existingSecret }}
      key: {{ .Values.gateway.governanceDb.connectionStringSecretKey }}
{{- if .Values.gateway.redis.enabled }}
{{- /* The application ships with Caching.Redis.Enabled=false; without this switch the Redis settings below are never used. */}}
- name: Gateway__Caching__Redis__Enabled
  value: "true"
- name: Gateway__Caching__Redis__Configuration
  valueFrom:
    secretKeyRef:
      name: {{ required "gateway.redis.existingSecret is required when gateway.redis.enabled is true (Secret holding the Redis configuration string)" .Values.gateway.redis.existingSecret }}
      key: {{ required "gateway.redis.configurationSecretKey is required when gateway.redis.enabled is true" .Values.gateway.redis.configurationSecretKey }}
- name: Gateway__Caching__Redis__InstanceName
  value: {{ .Values.gateway.redis.instanceName | quote }}
{{- if hasKey .Values.gateway.redis "failClosedOnRevocationLookupError" }}
{{- fail "gateway.redis.failClosedOnRevocationLookupError was removed: the token revocation lookup always fails closed (DT-A-13); delete the key." }}
{{- end }}
- name: Gateway__Caching__Redis__RevocationLookupGraceSeconds
  {{- /* `default` would turn the documented value 0 (grace disabled) into 60; only an unset value takes the default. */}}
  value: {{ ternary 60 .Values.gateway.redis.revocationLookupGraceSeconds (kindIs "invalid" .Values.gateway.redis.revocationLookupGraceSeconds) | int | quote }}
{{- end }}
{{- end }}
{{/*
Admin API exposure (SEC-281-6): "true" only when ingress.exposeAdmin is the boolean true; any other value (string, null, number) keeps the deny rule.
*/}}
{{- define "autheris.exposeAdmin" -}}
{{- if and (kindIs "bool" .Values.ingress.exposeAdmin) .Values.ingress.exposeAdmin -}}true{{- end -}}
{{- end }}

{{/*
WAVE3-STARTUP-SC-03: one HA timing value. Only a positive whole number is accepted (a number from values or --set); unset, a string or
out of the application range (HighAvailabilityOptions [Range]) fails the render, so a rendered config never fails app startup and there is no silent
default that could pass the NF-HA-01 checks. Usage: include "autheris.haSeconds" (dict "key" "gateway.x" "value" .Values.gateway.x "min" 1 "max" 30)
*/}}
{{- define "autheris.haSeconds" -}}
{{- if not (or (kindIs "float64" .value) (kindIs "int64" .value) (kindIs "int" .value)) -}}
{{- fail (printf "%s must be a positive whole number of seconds (NF-HA-01)" .key) -}}
{{- end -}}
{{- $f := float64 .value -}}
{{- if or (le $f 0.0) (ne (floor $f) $f) -}}
{{- fail (printf "%s must be a positive whole number of seconds (NF-HA-01)" .key) -}}
{{- end -}}
{{- if or (lt $f (float64 .min)) (gt $f (float64 .max)) -}}
{{- fail (printf "%s must be between %d and %d seconds (NF-HA-01)" .key (int64 .min) (int64 .max)) -}}
{{- end -}}
{{- int64 .value -}}
{{- end }}

{{/*
NF-HA-01 wiring (ARCH-MNT-06-FU-04): renders the four Gateway__HighAvailability__* env vars from values only and fails the render when
(a) shutdown < query + 10 (01a) or (b) grace < 2 * drain + shutdown + 10. The grace budget is stricter than the application check
(drain + shutdown + 10) because the kubelet grace period also covers the preStop sleep, which uses the same drain value.
*/}}
{{- define "autheris.highAvailabilityEnv" -}}
{{- $drain := int64 (include "autheris.haSeconds" (dict "key" "gateway.drainDelaySeconds" "value" .Values.gateway.drainDelaySeconds "min" 1 "max" 30)) -}}
{{- $shutdown := int64 (include "autheris.haSeconds" (dict "key" "gateway.shutdownTimeoutSeconds" "value" .Values.gateway.shutdownTimeoutSeconds "min" 10 "max" 180)) -}}
{{- $query := int64 (include "autheris.haSeconds" (dict "key" "gateway.queryTimeoutSeconds" "value" .Values.gateway.queryTimeoutSeconds "min" 5 "max" 120)) -}}
{{- $grace := int64 (include "autheris.haSeconds" (dict "key" "terminationGracePeriodSeconds" "value" .Values.terminationGracePeriodSeconds "min" 20 "max" 300)) -}}
{{- if lt $shutdown (add $query 10) -}}
{{- fail (printf "NF-HA-01a: gateway.shutdownTimeoutSeconds (%d) must be at least gateway.queryTimeoutSeconds (%d) + 10" $shutdown $query) -}}
{{- end -}}
{{- if lt $grace (add (mul 2 $drain) $shutdown 10) -}}
{{- fail (printf "NF-HA-01b: terminationGracePeriodSeconds (%d) must be at least 2 * gateway.drainDelaySeconds (%d) + gateway.shutdownTimeoutSeconds (%d) + 10" $grace $drain $shutdown) -}}
{{- end -}}
- name: Gateway__HighAvailability__DrainDelaySeconds
  value: {{ $drain | quote }}
- name: Gateway__HighAvailability__ShutdownTimeoutSeconds
  value: {{ $shutdown | quote }}
- name: Gateway__HighAvailability__QueryTimeoutSeconds
  value: {{ $query | quote }}
- name: Gateway__HighAvailability__TerminationGracePeriodSeconds
  value: {{ $grace | quote }}
{{- end }}

{{/*
Name of the audit anchor PersistentVolumeClaim, empty when none: gateway.audit.anchor.persistentVolumeClaim.existingClaim, otherwise, when an
anchor signer is configured, the claim the chart creates for the anchor file (a signer only signs anchors and never replaces the store).
*/}}
{{- define "autheris.auditAnchorClaim" -}}
{{- $anchor := .Values.gateway.audit.anchor | default dict -}}
{{- $pvc := $anchor.persistentVolumeClaim | default dict -}}
{{- $existing := $pvc.existingClaim | default "" | toString | trim -}}
{{- if $existing -}}
{{- $existing -}}
{{- else if include "autheris.auditAnchorSignerConfigured" . -}}
{{- printf "%s-audit-anchor" (include "autheris.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
"true" when an audit anchor signer (Key Vault reference or existing Secret) is configured, empty otherwise.
*/}}
{{- define "autheris.auditAnchorSignerConfigured" -}}
{{- $signer := (.Values.gateway.audit.anchor | default dict).signerKey | default dict -}}
{{- if or ($signer.keyVaultRef | default "" | toString | trim) ($signer.existingSecret | default "" | toString | trim) -}}true{{- end -}}
{{- end }}

{{/*
Audit chain anchor signer environment (secretKeyRef or Key Vault reference). Used by the application container and the migration job.
*/}}
{{- define "autheris.auditSignerEnv" -}}
{{- $signer := .Values.gateway.audit.anchor.signerKey | default dict }}
{{- $signerKeyVaultRef := $signer.keyVaultRef | default "" | toString | trim }}
{{- $signerSecret := $signer.existingSecret | default "" | toString | trim }}
{{- if $signerKeyVaultRef }}
- name: Gateway__Audit__ChainAnchorSignerKeyVaultRef
  value: {{ $signerKeyVaultRef | quote }}
{{- else if $signerSecret }}
- name: AUTHERIS_AUDIT_ANCHOR_SIGNER_KEY
  valueFrom:
    secretKeyRef:
      name: {{ $signerSecret }}
      key: {{ $signer.key | default "signerKey" }}
- name: Gateway__Audit__ChainAnchorSignerKeyVaultRef
  value: "AUTHERIS_AUDIT_ANCHOR_SIGNER_KEY"
{{- end }}
{{- end }}

{{/*
KRB5_KTNAME for the mounted keytab (only when kerberos is enabled and a keytab Secret is set). Used by the application container and the migration job.
*/}}
{{- define "autheris.kerberosKeytabEnv" -}}
{{- $keytab := .Values.gateway.authentication.kerberos.keytab | default dict }}
{{- if and .Values.gateway.authentication.kerberos.enabled ($keytab.existingSecret | default "" | toString | trim) }}
- name: KRB5_KTNAME
  value: {{ printf "FILE:%s/%s" (clean ($keytab.mountPath | default "/etc/autheris/krb5" | toString | trim)) ($keytab.key | default "krb5.keytab") | quote }}
{{- end }}
{{- end }}

{{/*
Environment variables that only the application container needs: audit chain anchor (signer and/or persistent volume claim file)
and the Kerberos keytab location. Rendered as the entries of a container "env" list (appended after the shared gatewayEnv).
*/}}
{{- define "autheris.appEnv" -}}
{{- include "autheris.auditSignerEnv" . }}
{{- $dpClaim := include "autheris.dataProtectionClaim" . }}
{{- if $dpClaim }}
# Shared Data Protection key ring: every replica seals and opens cursors, webhook URLs, TOTP secrets and cookies with the same keys.
- name: Gateway__DataProtection__KeyDirectory
  value: {{ include "autheris.dataProtectionKeyDirectory" . | quote }}
{{- if include "autheris.dataProtectionCertificateSecret" . }}
# The key ring is encrypted at rest with the mounted certificate; previous certificates only decrypt keys written before a rotation.
- name: Gateway__DataProtection__Certificate__Path
  value: "/etc/autheris/dataprotection/current/tls.crt"
- name: Gateway__DataProtection__Certificate__KeyPath
  value: "/etc/autheris/dataprotection/current/tls.key"
{{- end }}
{{- range $index, $previous := (.Values.gateway.dataProtection | default dict).previousCertificates | default list }}
- name: Gateway__DataProtection__DecryptionCertificates__{{ $index }}__Path
  value: {{ printf "/etc/autheris/dataprotection/previous-%d/tls.crt" $index | quote }}
- name: Gateway__DataProtection__DecryptionCertificates__{{ $index }}__KeyPath
  value: {{ printf "/etc/autheris/dataprotection/previous-%d/tls.key" $index | quote }}
{{- end }}
{{- end }}
{{- $autoscalingValues := .Values.autoscaling | default dict }}
{{- if eq (toString (default false $autoscalingValues.enabled)) "true" }}
- name: Gateway__HighAvailability__Replicas
  value: {{ max 2 (int (default 2 $autoscalingValues.minReplicas)) | quote }}
{{- else if gt (int .Values.replicaCount) 1 }}
- name: Gateway__HighAvailability__Replicas
  value: {{ int .Values.replicaCount | quote }}
{{- end }}
{{- $scratchClaim := include "autheris.sharedScratchClaim" . }}
{{- if $scratchClaim }}
# Shared scratch volume: only a claim can turn the shared flag on, so a node-local directory never claims to be shared.
- name: Gateway__AsyncJobs__ScratchDirectory
  value: {{ include "autheris.sharedScratchMountPath" . | quote }}
- name: Gateway__AsyncJobs__SharedScratchDirectory
  value: "true"
{{- else }}
# The root filesystem is read-only; async job results go to the writable /tmp emptyDir.
- name: Gateway__AsyncJobs__ScratchDirectory
  value: "/tmp/autheris-jobs"
{{- end }}
{{- $pvc := .Values.gateway.audit.anchor.persistentVolumeClaim | default dict }}
{{- if include "autheris.auditAnchorClaim" . }}
- name: Gateway__Audit__ChainAnchorPath
  value: {{ printf "%s/%s" (clean ($pvc.mountPath | default "" | toString | trim)) ($pvc.fileName | default "" | toString | trim) | quote }}
{{- end }}
{{- include "autheris.kerberosKeytabEnv" . }}
{{- end }}

{{/*
Environment variables of the governance migration job beyond the shared gatewayEnv. The job starts the full host configuration, so the
audit anchor startup check applies and needs a store (a signer never replaces it): with a signer the job gets the signer and a job-local
WORM anchor directory, otherwise a job-local anchor file, both on the /app/data emptyDir. The job never relies on a persisted anchor and
never mounts the anchor volume claim. The keytab location matches the application.
*/}}
{{- define "autheris.jobEnv" -}}
# The job never mounts the shared scratch claim and runs no async queries; it keeps the node-local directory.
- name: Gateway__AsyncJobs__ScratchDirectory
  value: "/tmp/autheris-jobs"
{{- include "autheris.auditSignerEnv" . }}
{{- if include "autheris.auditAnchorSignerConfigured" . }}
- name: Gateway__Audit__ChainAnchorWormDirectory
  value: "/app/data/audit-anchor-worm"
{{- else }}
- name: Gateway__Audit__ChainAnchorPath
  value: "/app/data/audit-chain.anchor"
{{- end }}
{{- include "autheris.kerberosKeytabEnv" . }}
{{- end }}

{{/*
Trimmed name of the shared scratch PersistentVolumeClaim, empty when none is configured. Tolerates a missing highAvailability map.
*/}}
{{- define "autheris.sharedScratchClaim" -}}
{{- $ha := .Values.highAvailability | default dict -}}
{{- $scratch := $ha.sharedScratch | default dict -}}
{{- $scratch.existingClaim | default "" | toString | trim -}}
{{- end }}

{{/*
Cleaned mount path of the shared scratch claim (only meaningful, and validated, when a claim is set).
*/}}
{{- define "autheris.sharedScratchMountPath" -}}
{{- $ha := .Values.highAvailability | default dict -}}
{{- $scratch := $ha.sharedScratch | default dict -}}
{{- clean ($scratch.mountPath | default "" | toString | trim) -}}
{{- end }}

{{/*
Trimmed name of the Data Protection key ring PersistentVolumeClaim, empty when none is configured.
*/}}
{{- define "autheris.dataProtectionClaim" -}}
{{- $dp := .Values.gateway.dataProtection | default dict -}}
{{- $dp.existingClaim | default "" | toString | trim -}}
{{- end }}

{{/*
Trimmed name of the kubernetes.io/tls Secret that encrypts the Data Protection key ring at rest, empty when none is configured.
*/}}
{{- define "autheris.dataProtectionCertificateSecret" -}}
{{- $dp := .Values.gateway.dataProtection | default dict -}}
{{- $cert := $dp.certificate | default dict -}}
{{- if kindIs "string" $cert.existingSecret -}}
{{- trim $cert.existingSecret -}}
{{- end -}}
{{- end }}

{{/*
Cleaned mount path of the Data Protection key ring claim (Gateway:DataProtection:KeyDirectory).
*/}}
{{- define "autheris.dataProtectionKeyDirectory" -}}
{{- $dp := .Values.gateway.dataProtection | default dict -}}
{{- clean ($dp.keyDirectory | default "" | toString | trim) -}}
{{- end }}

{{/*
Renders "true" only when highAvailability.sessionAffinity.enabled is exactly the boolean true or the string "true"; anything else (missing map,
the string "false", null) renders nothing, so the guards fail closed.
*/}}
{{- define "autheris.sessionAffinityEnabled" -}}
{{- $ha := .Values.highAvailability | default dict -}}
{{- $aff := $ha.sessionAffinity | default dict -}}
{{- if eq (toString (default false $aff.enabled)) "true" -}}true{{- end -}}
{{- end }}

{{/*
Fixed, chart-controlled sticky cookie name. It carries no release, pod or node information.
*/}}
{{- define "autheris.affinityCookieName" -}}
autheris_affinity
{{- end }}

{{/*
High availability render guards. ALWAYS evaluated (independent of gateway.production.enforceRequiredSettings) and fail closed.
Each failure names the values path to set and never prints a value. Renders nothing.
*/}}
{{- define "autheris.highAvailabilityGuards" -}}
{{- $ha := .Values.highAvailability | default dict -}}
{{- $aff := $ha.sessionAffinity | default dict -}}
{{- $scratch := $ha.sharedScratch | default dict -}}
{{- $claim := include "autheris.sharedScratchClaim" . -}}
{{- $affinity := include "autheris.sessionAffinityEnabled" . -}}
{{- if $claim -}}
{{- $raw := $scratch.mountPath | default "" | toString | trim -}}
{{- $mount := clean $raw -}}
{{- if or (not (hasPrefix "/" $raw)) (contains ".." $raw) (eq $mount "/") -}}
{{- fail "highAvailability.sharedScratch.mountPath must be an absolute directory without '..' (and not /) when highAvailability.sharedScratch.existingClaim is set" -}}
{{- end -}}
{{- range $forbidden := list "/app" "/app/data" "/tmp" -}}
{{- if or (eq $mount $forbidden) (hasPrefix (printf "%s/" $mount) $forbidden) (hasPrefix (printf "%s/" $forbidden) $mount) -}}
{{- fail "highAvailability.sharedScratch.mountPath must not equal, contain or lie inside /app, /app/data or /tmp" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $affinity -}}
{{- $cookie := $aff.cookie | default dict -}}
{{- if or (ne (toString (default false $cookie.secure)) "true") (ne (toString (default false $cookie.httpOnly)) "true") -}}
{{- fail "highAvailability.sessionAffinity.cookie.secure and .httpOnly must stay true while highAvailability.sessionAffinity.enabled is true" -}}
{{- end -}}
{{- if not (has (toString ($cookie.sameSite | default "") | lower) (list "lax" "strict")) -}}
{{- fail "highAvailability.sessionAffinity.cookie.sameSite must be lax or strict" -}}
{{- end -}}
{{- $unused := include "autheris.haSeconds" (dict "key" "highAvailability.sessionAffinity.clientIPTimeoutSeconds" "value" $aff.clientIPTimeoutSeconds "min" 1 "max" 86400) -}}
{{- end -}}
{{- $autoscaling := .Values.autoscaling | default dict -}}
{{- $multi := or (gt (int .Values.replicaCount) 1) (eq (toString (default false $autoscaling.enabled)) "true") -}}
{{- if $multi -}}
{{- $redis := .Values.gateway.redis | default dict -}}
{{- $secret := "" -}}
{{- if kindIs "string" $redis.existingSecret -}}
{{- $secret = trim $redis.existingSecret -}}
{{- end -}}
{{- $key := "" -}}
{{- if kindIs "string" $redis.configurationSecretKey -}}
{{- $key = trim $redis.configurationSecretKey -}}
{{- end -}}
{{- if or (ne (toString (default false $redis.enabled)) "true") (not $secret) (not $key) -}}
{{- fail "gateway.redis.enabled must be true with gateway.redis.existingSecret and gateway.redis.configurationSecretKey set when replicaCount is above 1 or autoscaling.enabled is true (shared state, revocation and rate limits need Redis)" -}}
{{- end -}}
{{- $dpClaim := include "autheris.dataProtectionClaim" . -}}
{{- if not $dpClaim -}}
{{- fail "gateway.dataProtection.existingClaim (ReadWriteMany) is required when replicaCount is above 1 or autoscaling.enabled is true (every replica must share one Data Protection key ring)" -}}
{{- end -}}
{{- if and (not $claim) (not $affinity) -}}
{{- fail "highAvailability.sharedScratch.existingClaim (ReadWriteMany) or highAvailability.sessionAffinity.enabled=true is required when replicaCount is above 1 or autoscaling.enabled is true (async job results must be reachable from every replica)" -}}
{{- end -}}
{{- end -}}
{{- $dpClaimSet := include "autheris.dataProtectionClaim" . -}}
{{- if $dpClaimSet -}}
{{- $dpDir := include "autheris.dataProtectionKeyDirectory" . -}}
{{- $dpRaw := (.Values.gateway.dataProtection | default dict).keyDirectory | default "" | toString | trim -}}
{{- if or (not (hasPrefix "/" $dpRaw)) (eq $dpDir "/") (contains ".." $dpRaw) -}}
{{- fail "gateway.dataProtection.keyDirectory must be an absolute directory without '..' (and not /) when gateway.dataProtection.existingClaim is set" -}}
{{- end -}}
{{- range $reserved := list "/app" "/app/data" "/tmp" -}}
{{- if or (eq $dpDir $reserved) (hasPrefix (printf "%s/" $reserved) $dpDir) (hasPrefix (printf "%s/" $dpDir) $reserved) -}}
{{- fail "gateway.dataProtection.keyDirectory must not equal, contain or lie inside /app, /app/data or /tmp (the key ring must survive restarts)" -}}
{{- end -}}
{{- end -}}
{{- if not (include "autheris.dataProtectionCertificateSecret" .) -}}
{{- fail "gateway.dataProtection.certificate.existingSecret (kubernetes.io/tls Secret with an RSA key) is required when gateway.dataProtection.existingClaim is set (the shared key ring must be encrypted at rest)" -}}
{{- end -}}
{{- $previousCertificates := (.Values.gateway.dataProtection | default dict).previousCertificates | default list -}}
{{- if not (kindIs "slice" $previousCertificates) -}}
{{- fail "gateway.dataProtection.previousCertificates must be a list of kubernetes.io/tls Secret names" -}}
{{- end -}}
{{- range $previous := $previousCertificates -}}
{{- if or (not (kindIs "string" $previous)) (not (trim (toString $previous))) -}}
{{- fail "gateway.dataProtection.previousCertificates entries must be non-empty kubernetes.io/tls Secret names" -}}
{{- end -}}
{{- end -}}
{{- $otherMounts := list "/etc/autheris/dataprotection" -}}
{{- if $claim -}}
{{- $otherMounts = append $otherMounts (include "autheris.sharedScratchMountPath" .) -}}
{{- end -}}
{{- $anchorPvc := .Values.gateway.audit.anchor.persistentVolumeClaim | default dict -}}
{{- if include "autheris.auditAnchorClaim" . -}}
{{- $otherMounts = append $otherMounts (clean ($anchorPvc.mountPath | default "" | toString | trim)) -}}
{{- end -}}
{{- $keytabValues := .Values.gateway.authentication.kerberos.keytab | default dict -}}
{{- if and .Values.gateway.authentication.kerberos.enabled ($keytabValues.existingSecret | default "" | toString | trim) -}}
{{- $otherMounts = append $otherMounts (clean ($keytabValues.mountPath | default "" | toString | trim)) -}}
{{- end -}}
{{- range $other := $otherMounts -}}
{{- if and $other (or (eq $dpDir $other) (hasPrefix (printf "%s/" $other) $dpDir) (hasPrefix (printf "%s/" $dpDir) $other)) -}}
{{- fail "gateway.dataProtection.keyDirectory must not equal, contain or lie inside the shared scratch, audit anchor, Kerberos keytab or Data Protection certificate mount path" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Render guards for gateway.production.enforceRequiredSettings=true. Each failure names the values path to set and never prints a value.
An empty or whitespace-only string counts as missing. Renders nothing.
*/}}
{{- define "autheris.requiredSettingsGuards" -}}
{{- if .Values.gateway.production.enforceRequiredSettings -}}
{{- $security := .Values.gateway.security -}}
{{- $hmacKeyVaultRef := $security.hmacSecretKeyVaultRef | default "" | toString | trim -}}
{{- $hmacSecret := $security.hmacSecretExistingSecret | default "" | toString | trim -}}
{{- if and (not $hmacKeyVaultRef) (not $hmacSecret) -}}
{{- fail "gateway.security.hmacSecretExistingSecret (or gateway.security.hmacSecretKeyVaultRef) is required when gateway.production.enforceRequiredSettings is true" -}}
{{- end -}}
{{- $bulk := $security.bulkStreamSigningKey | default dict -}}
{{- if or (not ($bulk.existingSecret | default "" | toString | trim)) (not ($bulk.key | default "" | toString | trim)) -}}
{{- fail "gateway.security.bulkStreamSigningKey.existingSecret and .key are required when gateway.production.enforceRequiredSettings is true" -}}
{{- end -}}
{{- $grant := $security.grantRecordsSigningKey | default dict -}}
{{- if or (not ($grant.existingSecret | default "" | toString | trim)) (not ($grant.key | default "" | toString | trim)) -}}
{{- fail "gateway.security.grantRecordsSigningKey.existingSecret and .key are required when gateway.production.enforceRequiredSettings is true" -}}
{{- end -}}
{{- $anchor := .Values.gateway.audit.anchor -}}
{{- $pvc := $anchor.persistentVolumeClaim | default dict -}}
{{- $hasClaim := include "autheris.auditAnchorClaim" . -}}
{{- if not $hasClaim -}}
{{- fail "gateway.audit.anchor.persistentVolumeClaim.existingClaim (or gateway.audit.anchor.signerKey, for which the chart creates the anchor claim) is required when gateway.production.enforceRequiredSettings is true: the anchor needs a persistent store" -}}
{{- end -}}
{{- if $hasClaim -}}
{{- $mount := clean ($pvc.mountPath | default "" | toString | trim) -}}
{{- $file := $pvc.fileName | default "" | toString | trim -}}
{{- if or (not (hasPrefix "/" $mount)) (eq $mount "/") (not $file) (contains "/" $file) (eq $file "..") -}}
{{- fail "gateway.audit.anchor.persistentVolumeClaim.mountPath must be an absolute directory (not /) and fileName a plain file name" -}}
{{- end -}}
{{- if or (eq $mount "/app/data") (hasPrefix "/app/data/" $mount) (eq $mount "/tmp") (hasPrefix "/tmp/" $mount) -}}
{{- fail "gateway.audit.anchor.persistentVolumeClaim.mountPath must not be inside /app/data or /tmp (ephemeral emptyDir volumes lose the audit anchor)" -}}
{{- end -}}
{{- end -}}
{{- $kerberos := .Values.gateway.authentication.kerberos -}}
{{- if $kerberos.enabled -}}
{{- $keytab := $kerberos.keytab | default dict -}}
{{- if or (not ($keytab.existingSecret | default "" | toString | trim)) (not ($keytab.key | default "" | toString | trim)) (not ($keytab.mountPath | default "" | toString | trim)) -}}
{{- fail "gateway.authentication.kerberos.keytab.existingSecret, .key and .mountPath are required when kerberos is enabled and gateway.production.enforceRequiredSettings is true" -}}
{{- end -}}
{{- end -}}
{{- $chartEnv := printf "%s\n%s\n%s\n%s\n" (include "autheris.gatewayEnv" .) (include "autheris.highAvailabilityEnv" .) (include "autheris.appEnv" .) (include "autheris.jobEnv" .) | lower -}}
{{- /* Explicit env beats envFrom, so every ConfigMap key is protected as well. */ -}}
{{- $configKeys := printf "\n%s\n" (include "autheris.configDataEntries" .) | lower -}}
{{- $reserved := list "aspnetcore_environment" "dotnet_environment" "autheris_allow_dev_in_container" "gateway__governancedb__migrations__mode" -}}
{{- $reservedPrefixes := list "gateway__datamasking__" "gateway__hosting__" "gateway__authentication__" "authentication__" "gateway__audit__" "gateway__datasources__" "gateway__governancedb__" "gateway__asyncjobs__" "gateway__dataprotection__" "gateway__highavailability__replicas" "gateway__caching__redis__" -}}
{{- range $i, $entry := .Values.extraEnv -}}
{{- $name := required (printf "extraEnv[%d].name is required" $i) $entry.name | toString | trim | lower -}}
{{- if has $name $reserved -}}
{{- fail (printf "extraEnv[%d] uses a reserved environment variable name; it cannot be set while gateway.production.enforceRequiredSettings is true" $i) -}}
{{- end -}}
{{- range $prefix := $reservedPrefixes -}}
{{- if hasPrefix $prefix $name -}}
{{- fail (printf "extraEnv[%d] uses a reserved environment variable prefix; it cannot be set while gateway.production.enforceRequiredSettings is true" $i) -}}
{{- end -}}
{{- end -}}
{{- if or (contains (printf "- name: %s\n" $name) $chartEnv) (contains (printf "\n%s:" $name) $configKeys) -}}
{{- fail (printf "extraEnv[%d] duplicates an environment variable the chart renders; it cannot be set while gateway.production.enforceRequiredSettings is true" $i) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}
