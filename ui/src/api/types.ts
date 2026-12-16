interface Artifact {
  id: string
  ecosystem: string
  name: string
  version: string
  upstream_url: string
  sha256: string
  size_bytes: number
  cached_at: string
  last_accessed_at: string
  storage_path: string
  has_override?: boolean
  /** Docker only: config.size + sum(layers[].size). NULL for index manifests,
   * for manifests we couldn't parse, and for any input where the sum would overflow. */
  image_size_bytes?: number
  /** Docker only: TRUE for manifest list / OCI image index (no layers[]). */
  is_index?: boolean
  /** Docker only: TRUE for BuildKit attestation manifests (in-toto config). */
  is_attestation?: boolean
  /** Docker only: manifest media type (e.g. application/vnd.oci.image.manifest.v1+json). */
  media_type?: string
  /** Docker only: len(layers). NULL for index manifests. */
  layer_count?: number
}

interface ArtifactStatus {
  artifact_id: string
  status: 'CLEAN' | 'SUSPICIOUS' | 'QUARANTINED' | 'PENDING_SCAN'
  quarantine_reason?: string
  quarantined_at?: string
  released_at?: string
}

export interface ScanResult {
  id: number
  artifact_id: string
  scanned_at: string
  scanner_name: string
  scanner_version: string
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS'
  confidence: number
  findings_json: string
  duration_ms: number
}

export interface AuditEntry {
  id: number
  ts: string
  event_type: string
  artifact_id?: string
  client_ip?: string
  user_agent?: string
  reason?: string
  metadata_json?: string
  user_email?: string
}

export interface TriageMetadata {
  decision: string
  confidence: number
  explanation: string
  model_used: string
  tokens_used: number
  cache_hit: boolean
}

export interface AuditMetadata {
  ai_triage?: TriageMetadata
}

export interface PolicyModeResponse {
  mode: 'strict' | 'balanced' | 'permissive'
}

export interface RescanQuarantinedResponse {
  queued: number
  message: string
}

export interface PolicyOverride {
  id: number
  /** Owning project; null only for a revoked legacy global row (ADR-023). */
  project_id: number | null
  /** Label of the owning project; empty for a legacy global row. */
  project_label: string
  kind: 'allow' | 'deny'
  ecosystem: string
  name: string
  version: string
  scope: 'version' | 'package'
  reason: string
  created_by: string
  created_at: string
  expires_at?: string
  revoked: boolean
  revoked_at?: string
  /** Components of the owning project whose latest SBOM lists the package. */
  components?: ArtifactComponentRef[]
}

interface ArtifactStatsSection {
  total: number
  clean: number
  suspicious: number
  quarantined: number
  pending_scan: number
}

interface RequestStatsSection {
  served_24h: number
  blocked_24h: number
  served_all: number
  blocked_all: number
}

export interface StatsSummary {
  artifacts: ArtifactStatsSection
  requests: RequestStatsSection
  by_period: Record<string, Record<string, number>>
}

interface ScannerHealth {
  healthy: boolean
  error?: string
}

export interface HealthStatus {
  status: string
  scanners: Record<string, ScannerHealth>
}

export interface PaginatedResponse<T> {
  data: T[]
  page: number
  per_page: number
  total: number
}

interface OverrideInfo {
  id: number
  project_id: number | null
  kind: 'allow' | 'deny'
  scope: 'version' | 'package'
  reason: string
  created_by: string
  created_at: string
  expires_at?: string
}

// Vulnerability-scan component whose latest SBOM lists the artifact (list endpoint only).
export interface ArtifactComponentRef {
  id: number
  project_id: number
  project_label: string
  name: string
  display_name?: string
}

export type ArtifactWithStatus = Artifact & {
  status: ArtifactStatus
  licenses?: string[]
  components?: ArtifactComponentRef[]
}
// A project that requested an artifact (artifact detail only), most recently used first.
export interface ArtifactProjectUsage {
  id: number
  label: string
  display_name: string
  last_used_at: string
}

export type ArtifactDetail = Artifact & {
  status: ArtifactStatus
  scan_results: ScanResult[]
  active_overrides: OverrideInfo[]
  used_by_projects?: ArtifactProjectUsage[]
}

/** Body of POST /artifacts/{id}/release. */
export interface ReleaseArtifactRequest {
  project_id: number
  /** Empty or omitted -> the server stores "manual release". */
  reason?: string
}

export interface DockerRepository {
  id: number
  registry: string
  name: string
  is_internal: boolean
  created_at: string
  last_synced_at: string | null
  sync_enabled: boolean
}

export interface DockerTag {
  tag: string
  manifest_digest: string
  created_at: string
  updated_at: string
}

export interface DockerRegistry {
  host: string
  url: string
}

export interface UserInfo {
  sub: string
  email: string
  name: string
}

export interface APIKey {
  id: number
  name: string
  owner_email: string
  enabled: boolean
  created_at: string
  last_used_at?: string
  scopes?: string
}

/**
 * PATCH /api-keys/{id}. An omitted field is left unchanged; scopes replaces the whole
 * list. Send expected_scopes (the scopes the edit is based on) with it, so the server
 * answers 409 if they were changed elsewhere instead of overwriting that change.
 */
export interface APIKeyUpdateRequest {
  name?: string
  scopes?: string[]
  expected_scopes?: string[]
}

export interface PublicURLs {
  pypi?: string
  npm?: string
  nuget?: string
  docker?: string
  maven?: string
  rubygems?: string
  gomod?: string
}

export interface APIKeyCreateResponse {
  id: number
  name: string
  owner_email: string
  enabled: boolean
  created_at: string
  scopes?: string[]
  token: string
}

/**
 * Scope tokens that can be granted or removed in the UI. This is a subset of
 * model.AllScopes in Go: keys:manage is managed via the API only, so a key may hold
 * scopes that are not listed here and must not lose them when edited.
 * proxy:fetch — required for Basic-auth proxy traffic
 * scan:upload — required for POST .../components/{name}/scans
 * admin:read  — read-only admin API access (artifacts, audit, vulns)
 * admin:write — write admin API access (overrides, ignores, deletes)
 */
export type APIKeyScope = 'proxy:fetch' | 'scan:upload' | 'admin:read' | 'admin:write'

export const ALL_SCOPES: APIKeyScope[] = [
  'proxy:fetch',
  'scan:upload',
  'admin:read',
  'admin:write',
]

// ---- v1.2+ projects & license policy ------------------------------------

export interface Project {
  id: number
  label: string
  display_name: string
  description?: string
  created_at: string
  created_via: 'lazy' | 'api' | 'seed'
  enabled: boolean
}

export interface ProjectsListResponse {
  projects: Project[]
}

export type ProjectArtifactDecision =
  | 'CLEAN'
  | 'BLOCKED_LICENSE'
  | 'WHITELISTED'
  | 'BLACKLISTED'

export type ProjectOverrideKind = 'allow' | 'deny'
export type ProjectOverrideScope = 'package' | 'version'

export interface ProjectArtifact {
  /** Real artifact id when present (pulled or has audit row); empty for
   * standalone overrides on packages the project never pulled. */
  id?: string
  ecosystem: string
  name: string
  version?: string
  decision: ProjectArtifactDecision
  first_used_at?: string
  last_used_at?: string
  use_count?: number
  licenses?: string[]
  /** SPDX expression that triggered the most recent license block. */
  blocked_license?: string
  last_blocked_at?: string
  block_count?: number
  override_id?: number
  override_kind?: ProjectOverrideKind
  override_scope?: ProjectOverrideScope
  override_reason?: string
  override_expires_at?: string
}

export interface ProjectArtifactsResponse {
  artifacts: ProjectArtifact[] | null
}

export interface ProjectOverrideRequest {
  ecosystem: string
  name: string
  version?: string
  scope: ProjectOverrideScope
  kind: ProjectOverrideKind
  reason: string
  expires_at?: string
}

export interface ProjectOverride {
  id: number
  project_id: number
  ecosystem: string
  name: string
  version?: string
  scope: ProjectOverrideScope
  kind: ProjectOverrideKind
  reason: string
  created_by: string
  created_at: string
  expires_at?: string
  revoked: boolean
  revoked_at?: string
  /** Components of this project whose latest SBOM lists the package (list responses). */
  components?: ArtifactComponentRef[]
}

/** Active CVE ignore of one of the project's components (read-only). */
export interface ProjectCVEIgnore {
  id: number
  component_id: number
  component_name: string
  component_display_name?: string
  /** False for a disabled component (ignore still listed, marked). */
  component_enabled: boolean
  cve_id: string
  package_name: string
  package_version?: string
  reason: string
  created_by_email: string
  created_at: string
  expires_at?: string
}

/** GET /projects/{id}/exceptions — every active exception of a project. */
export interface ProjectExceptions {
  project_id: number
  project_label: string
  overrides: ProjectOverride[]
  cve_ignores: ProjectCVEIgnore[]
}

export type LicensePolicyMode = 'inherit' | 'override' | 'disabled'
export type LicenseAction = 'allow' | 'warn' | 'block'
export type OrSemantics = 'any_allowed' | 'all_allowed'

export interface ProjectLicensePolicyView {
  project_id: number
  mode: LicensePolicyMode
  blocked?: string[]
  warned?: string[]
  allowed?: string[]
  unknown_action?: LicenseAction | ''
  updated_at?: string
  updated_by?: string
  effective_source?: string
}

export interface ProjectLicensePolicyUpdate {
  mode: LicensePolicyMode
  blocked: string[]
  warned: string[]
  allowed: string[]
  unknown_action: LicenseAction | ''
}

export interface GlobalLicensePolicyView {
  enabled: boolean
  blocked: string[]
  warned: string[]
  allowed: string[]
  unknown_action: LicenseAction | ''
  on_sbom_error: LicenseAction | ''
  or_semantics: OrSemantics
  updated_at?: string
  updated_by?: string
  source: 'db' | 'config'
}

export interface GlobalLicensePolicyUpdate {
  enabled?: boolean
  blocked: string[]
  warned: string[]
  allowed: string[]
  unknown_action: LicenseAction
  on_sbom_error: LicenseAction
  or_semantics: OrSemantics
}

export interface ArtifactLicenses {
  artifact_id: string
  licenses: string[]
  component_count?: number
  generator?: string
  generated_at?: string
}
