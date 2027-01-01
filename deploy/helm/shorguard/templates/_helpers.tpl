{{- define "shorguard.fullname" -}}
{{- printf "%s-agent" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "shorguard.selectorLabels" -}}
app.kubernetes.io/name: shorguard
app.kubernetes.io/component: agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* "https" or "http". "helm upgrade --reuse-values" from a chart without
agent.tls leaves it unset, which means the default: on. */}}
{{- define "shorguard.scheme" -}}
{{- $tls := .Values.agent.tls | default dict -}}
{{- if hasKey $tls "enabled" | ternary $tls.enabled true }}https{{ else }}http{{ end -}}
{{- end -}}

{{- define "shorguard.labels" -}}
{{ include "shorguard.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}
