import axios from 'axios'
import type {
  ArtifactWithStatus,
  ArtifactDetail,
  AuditEntry,
  PolicyOverride,
  StatsSummary,
  HealthStatus,
  PublicURLs,
  PaginatedResponse,
  DockerRepository,
  DockerTag,
  DockerRegistry,
  UserInfo,
  APIKey,
  APIKeyCreateResponse,
  APIKeyUpdateRequest,
  PolicyModeResponse,
  RescanQuarantinedResponse,
  Project,
  ProjectsListResponse,
  ProjectArtifactsResponse,
  ProjectLicensePolicyView,
  ProjectLicensePolicyUpdate,
  ProjectOverride,
  ProjectExceptions,
  ProjectOverrideRequest,
  GlobalLicensePolicyView,
  GlobalLicensePolicyUpdate,
  ArtifactLicenses,
  ReleaseArtifactRequest,
} from './types'

// Custom header asserting the request is same-origin. The backend CSRF guard accepts
// a cookie-authenticated mutation when this header is present (cross-site forms and
// cross-site fetches cannot set custom headers without a CORS preflight we never allow).
const csrfHeaders = { 'X-Shieldoo-CSRF': '1' }

export const api = axios.create({
  baseURL: '/api/v1',
  headers: csrfHeaders,
})

// Axios instance for auth endpoints (no /api/v1 prefix).
const authApi = axios.create({
  headers: csrfHeaders,
})

// Redirect to OIDC login on 401 (unauthenticated).
const on401 = (error: unknown) => {
  if (axios.isAxiosError(error) && error.response?.status === 401) {
    window.location.href = '/auth/login'
    return new Promise(() => {}) // never resolves — page is navigating away
  }
  return Promise.reject(error)
}
api.interceptors.response.use((r) => r, on401)
authApi.interceptors.response.use((r) => r, on401)

export const artifactsApi = {
  list: (
    page = 1,
    perPage = 50,
    ecosystem?: string,
    status?: string,
    name?: string,
    version?: string,
    componentId?: number,
  ) =>
    api
      .get<PaginatedResponse<ArtifactWithStatus>>('/artifacts', {
        params: { page, per_page: perPage, ecosystem, status, name, version, component_id: componentId },
      })
      .then((r) => r.data),

  get: (id: string) =>
    api.get<ArtifactDetail>(`/artifacts/${encodeURIComponent(id)}`).then((r) => r.data),

  rescan: (id: string) =>
    api.post(`/artifacts/${encodeURIComponent(id)}/rescan`).then((r) => r.data),

  /**
   * Hard manual quarantine. scope "version" (per-file Maven artifacts only)
   * quarantines every file of the version; default is the artifact itself.
   */
  quarantine: (id: string, scope?: 'file' | 'version') =>
    api
      .post(`/artifacts/${encodeURIComponent(id)}/quarantine`, scope ? { scope } : undefined)
      .then((r) => r.data),

  /** Per-project release (ADR-023): creates an ALLOW override for one project. */
  release: (id: string, body: ReleaseArtifactRequest) =>
    api.post(`/artifacts/${encodeURIComponent(id)}/release`, body).then((r) => r.data),

  delete: (id: string) =>
    api.delete(`/artifacts/${encodeURIComponent(id)}`).then((r) => r.data),
}

export const statsApi = {
  summary: () => api.get<StatsSummary>('/stats/summary').then((r) => r.data),
}

export const auditApi = {
  list: (page = 1, perPage = 50, eventType?: string) =>
    api
      .get<PaginatedResponse<AuditEntry>>('/audit', {
        params: { page, per_page: perPage, event_type: eventType },
      })
      .then((r) => r.data),
}

export const overridesApi = {
  /** `project` filters by project label (exact match). */
  list: (page = 1, perPage = 50, active?: boolean, ecosystem?: string, name?: string, project?: string) =>
    api
      .get<PaginatedResponse<PolicyOverride>>('/overrides', {
        params: { page, per_page: perPage, active: active ? 'true' : undefined, ecosystem, name, project },
      })
      .then((r) => r.data),

  create: (data: {
    project_id: number
    ecosystem: string
    name: string
    version: string
    scope: string
    kind?: 'allow' | 'deny'
    reason: string
  }) =>
    api.post('/overrides', data).then((r) => r.data),

  revoke: (id: number) =>
    api.delete(`/overrides/${id}`).then((r) => r.data),
}

export const healthApi = {
  check: () => api.get<HealthStatus>('/health').then((r) => r.data),
}

export const configApi = {
  publicURLs: () => api.get<PublicURLs>('/public-urls').then((r) => r.data),
}

export const dockerApi = {
  listRepositories: (registry?: string) =>
    api
      .get<DockerRepository[]>('/docker/repositories', {
        params: registry ? { registry } : {},
      })
      .then((r) => r.data),

  listTags: (repoId: number) =>
    api.get<DockerTag[]>(`/docker/repositories/${repoId}/tags`).then((r) => r.data),

  createTag: (repoId: number, data: { tag: string; manifest_digest: string }) =>
    api.post<DockerTag>(`/docker/repositories/${repoId}/tags`, data).then((r) => r.data),

  deleteTag: (repoId: number, tag: string) =>
    api.delete(`/docker/repositories/${repoId}/tags/${encodeURIComponent(tag)}`),

  triggerSync: (repoId: number) =>
    api.post(`/docker/sync/${repoId}`),

  listRegistries: () =>
    api.get<DockerRegistry[]>('/docker/registries').then((r) => r.data),
}

export const userApi = {
  me: () => authApi.get<UserInfo>('/auth/userinfo').then((r) => r.data),
  logout: () =>
    authApi.post<{ status: string; logout_url?: string }>('/auth/logout'),
  /** Slides the session idle expiry (capped server-side at the absolute lifetime). */
  refreshSession: () => authApi.post<{ status: string }>('/auth/refresh'),
}

export const apiKeysApi = {
  list: () => api.get<APIKey[]>('/api-keys').then((r) => r.data),
  create: (name: string, scopes?: string[]) =>
    api
      .post<APIKeyCreateResponse>('/api-keys', { name, scopes })
      .then((r) => r.data),
  update: (id: number, body: APIKeyUpdateRequest) =>
    api.patch<APIKey>(`/api-keys/${id}`, body).then((r) => r.data),
  regenerate: (id: number) =>
    api.post<APIKeyCreateResponse>(`/api-keys/${id}/regenerate`).then((r) => r.data),
  revoke: (id: number) => api.delete(`/api-keys/${id}`),
}

export const adminApi = {
  rescanQuarantined: () =>
    api.post<RescanQuarantinedResponse>('/admin/rescan-quarantined').then((r) => r.data),

  getPolicyMode: () =>
    api.get<PolicyModeResponse>('/admin/policy-mode').then((r) => r.data),

  setPolicyMode: (mode: string) =>
    api.put<PolicyModeResponse>('/admin/policy-mode', { mode }).then((r) => r.data),
}

// ---- v1.2+ projects & licenses ------------------------------------------

export const projectsApi = {
  list: () =>
    api.get<ProjectsListResponse>('/projects').then((r) => r.data.projects),

  get: (id: number) =>
    api.get<Project>(`/projects/${id}`).then((r) => r.data),

  create: (data: { label: string; display_name?: string; description?: string }) =>
    api.post<Project>('/projects', data).then((r) => r.data),

  update: (id: number, data: { display_name?: string; description?: string; enabled?: boolean }) =>
    api.patch<Project>(`/projects/${id}`, data).then((r) => r.data),

  disable: (id: number) => api.delete(`/projects/${id}`),

  listArtifacts: (id: number) =>
    api.get<ProjectArtifactsResponse>(`/projects/${id}/artifacts`).then((r) => r.data.artifacts ?? []),

  /**
   * Download URL for the project's CycloneDX 1.5 SBOM. Server sends
   * Content-Disposition: attachment, so a plain <a href> or window.location
   * assign triggers a browser download with a meaningful filename
   * (sbom-<label>-YYYYMMDD.cdx.json). Generated fresh on every request —
   * not cached — because the set of pulled artifacts changes continuously.
   */
  sbomURL: (id: number) => `/api/v1/projects/${id}/sbom`,

  getLicensePolicy: (id: number) =>
    api.get<ProjectLicensePolicyView>(`/projects/${id}/license-policy`).then((r) => r.data),

  putLicensePolicy: (id: number, body: ProjectLicensePolicyUpdate) =>
    api.put<ProjectLicensePolicyView>(`/projects/${id}/license-policy`, body).then((r) => r.data),

  deleteLicensePolicy: (id: number) =>
    api
      .delete<ProjectLicensePolicyView>(`/projects/${id}/license-policy`)
      .then((r) => r.data),

  /** Whitelist (kind=allow) or blacklist (kind=deny) a package for this project. */
  createOverride: (id: number, body: ProjectOverrideRequest) =>
    api.post<ProjectOverride>(`/projects/${id}/overrides`, body).then((r) => r.data),

  /** List per-project overrides (active + revoked). */
  listOverrides: (id: number) =>
    api
      .get<{ items: ProjectOverride[] }>(`/projects/${id}/overrides`)
      .then((r) => r.data.items ?? []),

  /** Active overrides + CVE ignores of the project (Overrides tab). */
  getExceptions: (id: number) =>
    api.get<ProjectExceptions>(`/projects/${id}/exceptions`).then((r) => r.data),

  /**
   * Convenience helper for releasing a license-blocked artifact for one
   * project: writes a kind=allow override scoped to the exact version when
   * provided, package-scope otherwise. Mirrors the global Release semantics
   * for license-flavoured quarantines (the global endpoint refuses these
   * with 409 + a project-scope hint — see internal/api/artifacts.go).
   */
  releaseLicenseBlocked: (
    id: number,
    ecosystem: string,
    name: string,
    version: string | null,
    reason: string,
  ) =>
    api
      .post<ProjectOverride>(`/projects/${id}/overrides`, {
        ecosystem,
        name,
        version: version ?? '',
        scope: version ? 'version' : 'package',
        kind: 'allow',
        reason,
      })
      .then((r) => r.data),

  /** Revoke an active per-project override (idempotent). */
  revokeOverride: (id: number, overrideId: number, reason: string) =>
    api
      .post<{ id: number; revoked: boolean }>(
        `/projects/${id}/overrides/${overrideId}/revoke`,
        { reason }
      )
      .then((r) => r.data),
}

export const globalLicensePolicyApi = {
  get: () =>
    api.get<GlobalLicensePolicyView>('/policy/licenses').then((r) => r.data),

  put: (body: GlobalLicensePolicyUpdate) =>
    api.put<GlobalLicensePolicyView>('/policy/licenses', body).then((r) => r.data),

  /** Reverts to the YAML fallback (source becomes "config"). */
  reset: () =>
    api.delete<GlobalLicensePolicyView>('/policy/licenses').then((r) => r.data),
}

export const artifactLicensesApi = {
  get: (id: string) =>
    api.get<ArtifactLicenses>(`/artifacts/${encodeURIComponent(id)}/licenses`).then((r) => r.data),
}
