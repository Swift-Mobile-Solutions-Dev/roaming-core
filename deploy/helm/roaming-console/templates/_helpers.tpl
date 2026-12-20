{{- define "roaming-console.name" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "roaming-console.selector" -}}
app.kubernetes.io/name: roaming-console
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
