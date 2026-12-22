import type {
  ApprovalRow,
  IncidentDetail,
  RunSnapshot,
  RunSummary,
  ScenarioDef,
  ThreatDef,
  UserInfo,
} from "./types";

function getCookie(name: string): string | null {
  const parts = document.cookie.split(";").map((c) => c.trim());
  for (const part of parts) {
    if (part.startsWith(name + "=")) {
      return decodeURIComponent(part.slice(name.length + 1));
    }
  }
  return null;
}

export function newIdempotencyKey(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `idem-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
  options: { idempotent?: boolean } = {}
): Promise<T> {
  const headers = new Headers(init.headers || {});
  const method = (init.method || "GET").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrf = getCookie("traceproof_csrf");
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
    if (options.idempotent && !headers.has("Idempotency-Key")) {
      headers.set("Idempotency-Key", newIdempotencyKey());
    }
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(path, {
    ...init,
    headers,
    credentials: "same-origin",
  });

  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errData = await resp.json();
      if (errData?.detail) detail = String(errData.detail);
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export const api = {
  health: () =>
    apiFetch<{
      status: string;
      simulation_banner: string;
      crypto: {
        available: boolean;
        algorithm: string;
        signature_bytes: number | null;
        reload_verified: boolean;
        error: string | null;
      };
    }>("/api/v1/health"),

  me: () => apiFetch<UserInfo>("/api/v1/me"),

  authStatus: () => apiFetch<{ authenticated: boolean; user: UserInfo | null }>("/api/v1/auth/status"),

  login: (username: string, password: string) =>
    apiFetch<{ user: UserInfo; csrf_token: string }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),

  logout: () =>
    apiFetch<{ logged_out: boolean }>("/api/v1/auth/logout", {
      method: "POST",
    }),

  scenarios: () => apiFetch<{ scenarios: ScenarioDef[] }>("/api/v1/scenarios"),

  threats: () => apiFetch<{ threats: ThreatDef[] }>("/api/v1/threats"),

  injectThreat: (runId: string, threatId: string, sessionRef: string = "S501") =>
    apiFetch<{
      threat_id: string;
      run_id: string;
      session_ref: string;
      packets: Array<Record<string, unknown>>;
    }>(`/api/v1/runs/${encodeURIComponent(runId)}/threats`, {
      method: "POST",
      body: JSON.stringify({ threat_id: threatId, session_ref: sessionRef }),
    }),

  runs: () => apiFetch<{ runs: RunSummary[] }>("/api/v1/runs"),

  createRun: (payload: {
    scenario: string;
    include_background?: boolean;
    step_mode?: boolean;
    auto_pause_at_review?: boolean;
  }) =>
    apiFetch<RunSummary>("/api/v1/runs", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  snapshot: (runId: string) =>
    apiFetch<RunSnapshot>(`/api/v1/runs/${encodeURIComponent(runId)}/snapshot`),

  control: (
    runId: string,
    payload: {
      action: string;
      speed?: number;
      session_ref?: string;
      incident_id?: string;
      enabled?: boolean;
    }
  ) =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/runs/${encodeURIComponent(runId)}/control`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),

  packetDetail: (packetId: number) =>
    apiFetch<{
      packet: Record<string, unknown>;
      event: Record<string, unknown> | null;
      pinned_key: Record<string, unknown> | null;
    }>(`/api/v1/packets/${packetId}`),

  reverifyPacket: (packetId: number) =>
    apiFetch<{
      packet_id: number;
      stored_verdict: string;
      signature_valid: boolean;
      verify_ms?: number;
      reason: string;
      key_fingerprint?: string;
      raw_sha3: string;
      signature_bytes: number;
    }>(`/api/v1/packets/${packetId}/reverify`, { method: "POST" }),

  incidentDetail: (incidentId: string) =>
    apiFetch<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(incidentId)}`),

  addNote: (incidentId: string, body: string) =>
    apiFetch<{ id: string }>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/notes`, {
      method: "POST",
      body: JSON.stringify({ body }),
    }),

  createProposal: (
    incidentId: string,
    payload: {
      kind: "containment" | "recovery" | "dismissal";
      actions: Array<{ action_id: string; target: string }>;
      justification: string;
    }
  ) =>
    apiFetch<ApprovalRow>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/proposals`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      { idempotent: true }
    ),

  resolveIncident: (incidentId: string, resolution_notes: string) =>
    apiFetch<{ id: string; status: string }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/resolve`,
      {
        method: "POST",
        body: JSON.stringify({ resolution_notes }),
      },
      { idempotent: true }
    ),

  approvals: (runId?: string) =>
    apiFetch<{ approvals: ApprovalRow[] }>(
      `/api/v1/approvals${runId ? `?run_id=${encodeURIComponent(runId)}` : ""}`
    ),

  decideApproval: (
    approvalId: string,
    payload: {
      decision: "approve" | "reject" | "request_evidence";
      reason: string;
      password: string;
      expected_digest?: string;
    }
  ) =>
    apiFetch<{ id: string; state: string; incident_status: string; effects: unknown[] }>(
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/decision`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      { idempotent: true }
    ),

  cancelApproval: (approvalId: string, reason: string) =>
    apiFetch<{ id: string; state: string }>(
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/cancel`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      }
    ),

  exportReport: (incidentId: string) =>
    apiFetch<{
      report_id: string;
      incident_id: string;
      version: number;
      key_id: string;
      key_fingerprint: string;
      pdf_sha3: string;
      manifest_sha3: string;
      signature_bytes: number;
    }>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/reports`, {
      method: "POST",
    }),

  trustKeys: () =>
    apiFetch<{
      keys: Array<{
        key_id: string;
        source_id: string;
        purpose: string;
        fingerprint: string;
        public_der_b64: string;
      }>;
    }>("/api/v1/trust-keys"),

  verifyReportUpload: (file: File, trustedPublicKeyB64: string) => {
    const form = new FormData();
    form.append("bundle", file);
    form.append("trusted_public_key_b64", trustedPublicKeyB64);
    return apiFetch<Record<string, unknown>>("/api/v1/reports/verify", {
      method: "POST",
      body: form,
    });
  },

  auditLog: (runId: string) =>
    apiFetch<{ audit: Array<Record<string, unknown>> }>(
      `/api/v1/runs/${encodeURIComponent(runId)}/audit`
    ),

  verifyAudit: () => apiFetch<Record<string, unknown>>("/api/v1/audit/verify"),

  createCheckpoint: () =>
    apiFetch<Record<string, unknown>>("/api/v1/audit/checkpoints", {
      method: "POST",
    }),

  compareRuns: (leftRunId: string, rightRunId: string) =>
    apiFetch<{ left: RunSnapshot; right: RunSnapshot }>(
      `/api/v1/compare?left_run_id=${encodeURIComponent(leftRunId)}&right_run_id=${encodeURIComponent(rightRunId)}`
    ),
};

export function formatUtcAndIst(ms: number, showIst: boolean): string {
  const d = new Date(ms);
  const utc = d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  if (!showIst) return utc;
  const ist = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kolkata",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(d);
  return `${utc} (${ist} IST)`;
}

export function formatTimeShort(ms: number, showIst: boolean): string {
  const d = new Date(ms);
  const utc = d.toISOString().slice(11, 19) + "Z";
  if (!showIst) return utc;
  const ist = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kolkata",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(d);
  return `${utc} / ${ist} IST`;
}
