{{- define "hs.name" -}}
{{- printf "%s-hashserv" .Release.Name | trunc 44 | trimSuffix "-" -}}
{{- end -}}
{{- define "hs.labels" -}}
app.kubernetes.io/name: hashserv-rs
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "hs.database" -}}
{{- $root := .root -}}
{{- $pg := $root.Values.postgresql -}}
{{- $uri := printf "postgres://%s-postgres:5432/%s?sslmode=disable" (include "hs.name" $root) $pg.database -}}
{{- $username := printf "hashserv_%s" .role -}}
{{- if eq $pg.mode "external" -}}
{{- $host := required "postgresql.external.host is required" $pg.external.host -}}
{{- if not (regexMatch "^[a-zA-Z0-9.-]+$" $host) }}{{ fail "invalid external host" }}{{ end -}}
{{- if not (has $pg.external.sslmode (list "disable" "require" "verify-ca" "verify-full")) }}{{ fail "invalid sslmode" }}{{ end -}}
{{- $uri = printf "postgres://%s:%v/%s?sslmode=%s" $host $pg.external.port $pg.database $pg.external.sslmode -}}
{{- if $pg.external.caSecret -}}
{{- $uri = printf "%s&sslrootcert=/db-ca/ca.crt" $uri -}}
{{- end -}}
{{- $username = index $pg.external (printf "%sUser" .role) -}}
{{- end }}
- name: HASHSERVER_DB
  value: {{ $uri | quote }}
- name: HASHSERVER_DB_USERNAME
  value: {{ $username | quote }}
- name: HASHSERVER_DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ $pg.existingSecret }}
      key: {{ .role }}-password
{{- end -}}
{{- define "hs.security" -}}
runAsNonRoot: true
runAsUser: 65532
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end -}}
