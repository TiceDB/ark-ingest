{{/* Chart name, truncated to 63 chars. */}}
{{- define "ark.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Fully qualified release name. */}}
{{- define "ark.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "ark.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Common labels. Call with (dict "ctx" $ "component" "coordinator"). */}}
{{- define "ark.labels" -}}
helm.sh/chart: {{ include "ark.chart" .ctx }}
{{ include "ark.selectorLabels" . }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/part-of: ark-ingest
{{- end -}}

{{- define "ark.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ark.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "ark.image" -}}
{{- $tag := .image.tag | default .ctx.Chart.AppVersion -}}
{{- if .image.registry -}}
{{- printf "%s/%s:%s" .image.registry .image.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .image.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "ark.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "ark.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "ark.coordinatorUrl" -}}
{{- printf "http://%s-coordinator:%v" (include "ark.fullname" .) .Values.coordinator.service.port -}}
{{- end -}}

{{/* Name of the Secret holding ARK_PG_URL (and optional ES credentials). */}}
{{- define "ark.secretName" -}}
{{- if .Values.postgres.existingSecret -}}
{{- .Values.postgres.existingSecret -}}
{{- else if .Values.postgres.cnpg.enabled -}}
{{- printf "%s-pg-app" (include "ark.fullname" .) -}}
{{- else -}}
{{- printf "%s-secrets" (include "ark.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "ark.secretKey" -}}
{{- if .Values.postgres.existingSecret -}}
{{- .Values.postgres.existingSecretKey -}}
{{- else if .Values.postgres.cnpg.enabled -}}
uri
{{- else -}}
pgUrl
{{- end -}}
{{- end -}}

{{/*
Convert a Kubernetes memory quantity (e.g. 2Gi, 512Mi, 8G, 1000000) to bytes (integer, as string).
*/}}
{{- define "ark.quantityBytes" -}}
{{- $q := toString . -}}
{{- $num := regexFind "^[0-9.]+" $q -}}
{{- $suf := trimPrefix $num $q -}}
{{- $mult := dict "" 1 "k" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 -}}
{{- if not (hasKey $mult $suf) -}}
{{- fail (printf "unsupported memory quantity %q" $q) -}}
{{- end -}}
{{- mulf (float64 $num) (get $mult $suf) | int64 -}}
{{- end -}}

{{/* Shared-FS volume (RWX PVC) definition. */}}
{{- define "ark.sharedVolume" -}}
- name: shared
  persistentVolumeClaim:
    claimName: {{ .Values.sharedFs.existingClaim | default (printf "%s-shared" (include "ark.fullname" .)) }}
{{- end -}}

{{/* Postgres URL env var (from the Secret). */}}
{{- define "ark.pgEnv" -}}
- name: ARK_PG_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "ark.secretName" . }}
      key: {{ include "ark.secretKey" . }}
{{- end -}}

{{/* Optional ES credentials env vars. */}}
{{- define "ark.esEnv" -}}
{{- if .Values.elasticsearch.existingSecret }}
- name: ES_USERNAME
  valueFrom:
    secretKeyRef:
      name: {{ .Values.elasticsearch.existingSecret }}
      key: {{ .Values.elasticsearch.usernameKey }}
      optional: true
- name: ES_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ .Values.elasticsearch.existingSecret }}
      key: {{ .Values.elasticsearch.passwordKey }}
      optional: true
{{- end }}
{{- end -}}

{{/* Postgres CA bundle (postgres.caSecret) mounted at postgres.caMountPath: volumeMount / volume. */}}
{{- define "ark.pgCaMount" -}}
{{- if .Values.postgres.caSecret -}}
- { name: pg-ca, mountPath: {{ .Values.postgres.caMountPath }}, readOnly: true }
{{- end }}
{{- end -}}
{{- define "ark.pgCaVolume" -}}
{{- if .Values.postgres.caSecret -}}
- name: pg-ca
  secret:
    secretName: {{ .Values.postgres.caSecret }}
{{- end }}
{{- end -}}

{{/* Arkime 7 Postgres cluster db enabled (non-empty string = true). */}}
{{- define "ark.pgCluster" -}}
{{- if or .Values.clusterDb.url .Values.clusterDb.existingSecret -}}true{{- end -}}
{{- end -}}

{{/* ARK_CLUSTER_DB_URL env var (Postgres cluster db DSN) when enabled. */}}
{{- define "ark.clusterDbEnv" -}}
{{- if include "ark.pgCluster" . }}
- name: ARK_CLUSTER_DB_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.clusterDb.existingSecret | default (printf "%s-clusterdb" (include "ark.fullname" .)) }}
      key: {{ if .Values.clusterDb.existingSecret }}{{ .Values.clusterDb.existingSecretKey }}{{ else }}clusterDbUrl{{ end }}
{{- end }}
{{- end -}}
