{{- define "markov-honeypot.name" -}}
{{- printf "%s-markov-honeypot" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "markov-honeypot.selector" -}}
app.kubernetes.io/name: markov-honeypot
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "markov-honeypot.labels" -}}
{{ include "markov-honeypot.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "markov-honeypot.container" -}}
image: {{ printf "%s:%s" (required "Set image.repository" .Values.image.repository) (required "Set image.tag" .Values.image.tag) | quote }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
volumeMounts:
  - name: database
    mountPath: /app/instance
  - name: tmp
    mountPath: /tmp
{{- end -}}
