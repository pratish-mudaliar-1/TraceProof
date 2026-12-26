import { useCallback, useEffect, useRef, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  BookOpen,
  CheckSquare,
  FileText,
  FolderSearch,
  LayoutDashboard,
  LogOut,
  Pause,
  Play,
  RotateCcw,
  Shield,
  SkipForward,
  Volume2,
  VolumeX,
  Zap,
} from "lucide-react";
import { api, formatUtcAndIst } from "./api";
import { HowItWorksDrawer } from "./components/HowItWorksDrawer";
import { AttackStudioPage } from "./pages/AttackStudioPage";
import { AuditReportsPage } from "./pages/AuditReportsPage";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { EvidencePage } from "./pages/EvidencePage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RecoveryPage } from "./pages/RecoveryPage";
import { SimulationPage } from "./pages/SimulationPage";
import type {
  IncidentDetail,
  RunSnapshot,
  RunSummary,
  ScenarioDef,
  ThreatDef,
  UserInfo,
} from "./types";

function playAlertChime() {
  try {
    const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(660, ctx.currentTime);
    gain.gain.setValueAtTime(0.06, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.25);
  } catch {
    // Audio optional
  }
}

export function App() {
  const location = useLocation();
  const navigate = useNavigate();
  const [user, setUser] = useState<UserInfo | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [loginUser, setLoginUser] = useState("");
  const [loginPass, setLoginPass] = useState("");
  const [loginError, setLoginError] = useState<string | null>(null);

  const [scenarios, setScenarios] = useState<ScenarioDef[]>([]);
  const [threats, setThreats] = useState<ThreatDef[]>([]);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [activeRunId, setActiveRunId] = useState<string>("");
  const [snapshot, setSnapshot] = useState<RunSnapshot | null>(null);
  const [incidentDetail, setIncidentDetail] = useState<IncidentDetail | null>(null);
  const [selectedEventId, setSelectedEventId] = useState<number | null>(null);

  const [connState, setConnState] = useState<"ws" | "polling" | "offline">("polling");
  const [showIst, setShowIst] = useState(false);
  const [chimeEnabled, setChimeEnabled] = useState(false);
  const [howItWorksOpen, setHowItWorksOpen] = useState(false);
  const lastAlertCountRef = useRef(0);

  const loadAuth = useCallback(async () => {
    try {
      const res = await api.authStatus();
      setUser(res.user);
    } catch {
      setUser(null);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    void loadAuth();
  }, [loadAuth]);

  const refreshWorkspace = useCallback(
    async (explicitRunId?: string) => {
      if (!user) return;
      try {
        const [scRes, thRes, runsRes] = await Promise.all([
          api.scenarios(),
          api.threats(),
          api.runs(),
        ]);
        setScenarios(scRes.scenarios);
        setThreats(thRes.threats);
        setRuns(runsRes.runs);
        const targetRun =
          explicitRunId || activeRunId || runsRes.runs[0]?.id || "";
        if (!targetRun) return;
        if (targetRun !== activeRunId) {
          setActiveRunId(targetRun);
        }
        const snap = await api.snapshot(targetRun);
        setSnapshot(snap);
        if (snap.incidents.length > 0) {
          const detail = await api.incidentDetail(snap.incidents[0].id);
          setIncidentDetail(detail);
        } else {
          setIncidentDetail(null);
        }
        if (chimeEnabled && snap.alerts.length > lastAlertCountRef.current) {
          playAlertChime();
        }
        lastAlertCountRef.current = snap.alerts.length;
        setConnState((prev) => (prev === "offline" ? "polling" : prev));
      } catch {
        setConnState("offline");
      }
    },
    [user, activeRunId, chimeEnabled]
  );

  useEffect(() => {
    if (user) {
      void refreshWorkspace();
    }
  }, [user, activeRunId, refreshWorkspace]);

  const refreshRef = useRef(refreshWorkspace);
  refreshRef.current = refreshWorkspace;
  const cursorRef = useRef(0);
  cursorRef.current = snapshot?.outbox_cursor ?? 0;

  // WebSocket stream + polling fallback
  useEffect(() => {
    if (!user || !activeRunId) return;
    let ws: WebSocket | null = null;
    let closed = false;
    let refreshTimer: number | null = null;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const cursor = cursorRef.current;

    try {
      ws = new WebSocket(`${proto}//${window.location.host}/ws/runs/${encodeURIComponent(activeRunId)}?after=${cursor}`);
      ws.onopen = () => {
        if (!closed) setConnState("ws");
      };
      ws.onmessage = () => {
        if (closed || refreshTimer !== null) return;
        // The stream can replay many outbox rows at once (for example after a reconnect).
        // Coalesce them into one workspace refresh so we do not flood the API.
        refreshTimer = window.setTimeout(() => {
          refreshTimer = null;
          if (!closed) void refreshRef.current(activeRunId);
        }, 250);
      };
      ws.onerror = () => {
        if (!closed) setConnState("polling");
      };
      ws.onclose = () => {
        if (!closed) setConnState("polling");
      };
    } catch {
      setConnState("polling");
    }

    const pollTimer = window.setInterval(() => {
      if (!closed) void refreshRef.current(activeRunId);
    }, 2000);

    return () => {
      closed = true;
      window.clearInterval(pollTimer);
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      if (ws && ws.readyState <= 1) ws.close();
    };
  }, [user, activeRunId]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    try {
      const res = await api.login(loginUser, loginPass);
      setUser(res.user);
      setLoginPass("");
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "Login failed");
    }
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    setUser(null);
    setSnapshot(null);
    setIncidentDetail(null);
  };

  const handleQuickControl = async (action: string, extra: Record<string, unknown> = {}) => {
    if (!activeRunId) return;
    await api.control(activeRunId, { action, ...extra });
    await refreshWorkspace(activeRunId);
  };

  const handleRestartNewRun = async () => {
    if (!snapshot) return;
    const created = await api.createRun({
      scenario: snapshot.run.scenario,
      step_mode: Boolean(snapshot.scheduler?.step_mode),
      include_background: Boolean(snapshot.scheduler?.include_background ?? 1),
      auto_pause_at_review: Boolean(snapshot.scheduler?.auto_pause_at_review ?? 0),
    });
    setSelectedEventId(null);
    setActiveRunId(created.id);
    await refreshWorkspace(created.id);
  };

  if (!authChecked) {
    return (
      <div style={{ display: "grid", placeItems: "center", height: "100vh" }}>
        Loading TraceProof…
      </div>
    );
  }

  if (!user) {
    return (
      <div style={{ display: "grid", placeItems: "center", minHeight: "100vh", padding: 16 }}>
        <form
          onSubmit={handleLogin}
          className="panel"
          style={{ width: "min(400px, 94vw)", display: "flex", flexDirection: "column", gap: 12 }}
        >
          <div className="brand-group" style={{ justifyContent: "space-between" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span className="geo-marks">
                <span className="mark-circle" />
                <span className="mark-triangle" />
                <span className="mark-square" />
              </span>
              <strong style={{ fontSize: 16 }}>TraceProof</strong>
            </div>
            <span className="sim-badge">SIMULATION • LOCAL DATA</span>
          </div>
          <p style={{ margin: 0, fontSize: 12, color: "var(--muted)" }}>
            Sign in with your local role account (<code>analyst</code>, <code>reviewer</code>, or{" "}
            <code>auditor</code>). Loopback session cookies are HttpOnly and CSRF-protected.
          </p>
          {loginError && (
            <div style={{ color: "#ff77b3", fontSize: 12 }} role="alert">
              {loginError}
            </div>
          )}
          <input
            className="input"
            placeholder="Username (analyst / reviewer / auditor)"
            value={loginUser}
            onChange={(e) => setLoginUser(e.target.value)}
            autoComplete="username"
            required
          />
          <input
            className="input"
            type="password"
            placeholder="Password"
            value={loginPass}
            onChange={(e) => setLoginPass(e.target.value)}
            autoComplete="current-password"
            required
          />
          <button type="submit" className="btn btn-primary" data-testid="btn-login">
            Sign In to Local Simulator
          </button>
        </form>
      </div>
    );
  }

  const pendingCount = snapshot?.metrics.pending_decisions ?? 0;
  const criticalOpen = snapshot?.incidents.some(
    (i) => i.status === "open" && i.risk >= 75
  );
  const decisionsDisabled = connState === "offline";

  return (
    <div className="app-shell">
      {/* Top Bar */}
      <header className="topbar">
        <div className="brand-group">
          <span className="geo-marks" aria-hidden="true">
            <span className="mark-circle" />
            <span className="mark-triangle" />
            <span className="mark-square" />
          </span>
          <strong style={{ fontSize: 15 }}>TraceProof</strong>
          <span className="sim-badge" data-testid="sim-badge">
            SIMULATION • LOCAL DATA
          </span>
        </div>

        <div className="topbar-meta">
          <select
            className="select mono"
            aria-label="Active simulation run"
            value={activeRunId}
            onChange={(e) => {
              setSelectedEventId(null);
              setActiveRunId(e.target.value);
            }}
            style={{ maxWidth: 260 }}
          >
            {runs.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id} ({r.scenario})
              </option>
            ))}
          </select>

          {snapshot && (
            <button
              type="button"
              className="btn mono"
              onClick={() => setShowIst((v) => !v)}
              title="Toggle UTC / IST time display"
            >
              {formatUtcAndIst(snapshot.run.virtual_ms, showIst)}
            </button>
          )}

          <span
            className={`status-pill ${
              connState === "ws"
                ? "pill-verified"
                : connState === "polling"
                  ? "pill-pending"
                  : "pill-critical"
            }`}
            data-testid="conn-state"
          >
            {connState === "ws" ? "LIVE WS" : connState === "polling" ? "POLLING" : "OFFLINE"}
          </span>

          <span className="status-pill pill-muted" data-testid="auth-role">
            {user.username} ({user.role})
          </span>

          {pendingCount > 0 && (
            <span className="status-pill pill-pending" data-testid="pending-badge">
              {pendingCount} Pending
            </span>
          )}

          <button type="button" className="btn" onClick={() => setHowItWorksOpen(true)}>
            <BookOpen size={13} /> How it works
          </button>
          <button type="button" className="btn" onClick={handleLogout} aria-label="Log out">
            <LogOut size={13} />
          </button>
        </div>
      </header>

      {/* Sticky Simulation Control Strip */}
      {snapshot && (
        <div className="sim-toolbar">
          <div className="sim-controls-group">
            <button
              type="button"
              className="btn btn-primary"
              disabled={user.role === "auditor" || snapshot.run.state === "playing" || decisionsDisabled}
              onClick={() => handleQuickControl("play")}
              data-testid="btn-play"
            >
              <Play size={13} /> Play
            </button>
            <button
              type="button"
              className="btn"
              disabled={user.role === "auditor" || snapshot.run.state !== "playing"}
              onClick={() => handleQuickControl("pause")}
              data-testid="btn-pause"
            >
              <Pause size={13} /> Pause
            </button>
            <button
              type="button"
              className="btn"
              disabled={user.role === "auditor" || decisionsDisabled}
              onClick={() => handleQuickControl("step")}
              data-testid="btn-step"
            >
              <SkipForward size={13} /> Next Event
            </button>
            {[1, 5, 20].map((spd) => (
              <button
                key={spd}
                type="button"
                className={`btn ${snapshot.run.speed === spd ? "btn-amber" : ""}`}
                disabled={user.role === "auditor"}
                onClick={() => handleQuickControl("speed", { speed: spd })}
              >
                {spd}×
              </button>
            ))}
            <button
              type="button"
              className="btn"
              disabled={user.role === "auditor"}
              onClick={handleRestartNewRun}
              data-testid="btn-restart-new-run"
            >
              <RotateCcw size={13} /> Restart as NEW Run
            </button>
            <button
              type="button"
              className="btn btn-critical"
              onClick={() => navigate("/attacks")}
              data-testid="btn-open-attack-studio"
            >
              <Zap size={13} /> Simulate Threat
            </button>
          </div>

          <div className="sim-controls-group">
            <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
              State: <strong>{snapshot.run.state}</strong> • Event #{snapshot.run.cursor}
            </span>
            <label style={{ fontSize: 11, display: "inline-flex", alignItems: "center", gap: 4 }}>
              <input
                type="checkbox"
                checked={Boolean(snapshot.scheduler?.auto_pause_at_review)}
                disabled={user.role === "auditor"}
                onChange={(e) => handleQuickControl("auto_pause", { enabled: e.target.checked })}
              />
              Auto-pause at review
            </label>
            <button
              type="button"
              className="btn"
              onClick={() => setChimeEnabled((c) => !c)}
              title="Toggle optional alert chime"
            >
              {chimeEnabled ? <Volume2 size={13} /> : <VolumeX size={13} />}
            </button>
          </div>
        </div>
      )}

      {/* Left Nav + Main Workspace */}
      <div className="workspace-body">
        <nav className="left-nav" aria-label="Workspace sections">
          <NavLink to="/overview" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <LayoutDashboard size={14} /> Overview
            </span>
          </NavLink>
          <NavLink to="/simulation" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <Activity size={14} /> Simulation
            </span>
          </NavLink>
          <NavLink to="/attacks" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <Zap size={14} /> Attack Studio
            </span>
          </NavLink>
          <NavLink to="/incidents" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <AlertOctagon size={14} /> Incidents
            </span>
            {snapshot && snapshot.metrics.active_cases > 0 && (
              <span className="mono" style={{ fontSize: 11 }}>{snapshot.metrics.active_cases}</span>
            )}
          </NavLink>
          <NavLink to="/evidence" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <FolderSearch size={14} /> Evidence
            </span>
          </NavLink>
          <NavLink to="/approvals" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <CheckSquare size={14} /> Approvals
            </span>
            {pendingCount > 0 && (
              <span className="status-pill pill-pending">{pendingCount}</span>
            )}
          </NavLink>
          <NavLink to="/recovery" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <Shield size={14} /> Recovery
            </span>
          </NavLink>
          <NavLink to="/audit" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <FileText size={14} /> Audit &amp; Reports
            </span>
          </NavLink>
        </nav>

        <main className="main-content">
          {connState === "offline" && (
            <div className="decision-banner" role="alert">
              <strong>Connection offline / stale — decision buttons disabled until reconnected.</strong>
            </div>
          )}

          {criticalOpen && (
            <div className="decision-banner" role="status" data-testid="human-decision-banner">
              <div>
                <strong style={{ color: "#ff77b3" }}>Human decision required</strong> — Critical
                cross-source chain detected. Automated detectors never execute containment actions.
              </div>
              <button
                type="button"
                className="btn btn-critical"
                data-testid="btn-banner-review-propose"
                onClick={() => {
                  if (location.pathname !== "/incidents") {
                    navigate("/incidents#proposal-section");
                  } else {
                    const el = document.getElementById("proposal-section");
                    if (el) {
                      el.scrollIntoView({ behavior: "smooth", block: "start" });
                    }
                  }
                }}
              >
                {user.role === "analyst"
                  ? location.pathname === "/incidents"
                    ? "Jump to Proposal Form ↓"
                    : "Review Evidence & Propose"
                  : "Inspect Case & Evidence"}
              </button>
            </div>
          )}

          {snapshot ? (
            <Routes>
              <Route
                path="/overview"
                element={
                  <OverviewPage
                    snapshot={snapshot}
                    incidentDetail={incidentDetail}
                    user={user}
                    showIst={showIst}
                    selectedEventId={selectedEventId}
                    onSelectEvent={setSelectedEventId}
                  />
                }
              />
              <Route
                path="/simulation"
                element={
                  <SimulationPage
                    scenarios={scenarios}
                    runs={runs}
                    snapshot={snapshot}
                    user={user}
                    onSelectRun={(id) => setActiveRunId(id)}
                    onRefresh={() => refreshWorkspace(activeRunId)}
                  />
                }
              />
              <Route
                path="/attacks"
                element={
                  <AttackStudioPage
                    threats={threats}
                    snapshot={snapshot}
                    user={user}
                    onSelectRun={(id) => setActiveRunId(id)}
                    onRefresh={() => refreshWorkspace(activeRunId)}
                  />
                }
              />
              <Route
                path="/incidents"
                element={
                  <IncidentsPage
                    snapshot={snapshot}
                    incidentDetail={incidentDetail}
                    user={user}
                    showIst={showIst}
                    selectedEventId={selectedEventId}
                    onSelectEvent={setSelectedEventId}
                    onRefresh={() => refreshWorkspace(activeRunId)}
                  />
                }
              />
              <Route
                path="/evidence"
                element={
                  <EvidencePage
                    snapshot={snapshot}
                    user={user}
                    showIst={showIst}
                    onRefresh={() => refreshWorkspace(activeRunId)}
                  />
                }
              />
              <Route
                path="/approvals"
                element={
                  <ApprovalsPage
                    snapshot={snapshot}
                    user={user}
                    showIst={showIst}
                    onRefresh={() => refreshWorkspace(activeRunId)}
                  />
                }
              />
              <Route
                path="/recovery"
                element={
                  <RecoveryPage
                    snapshot={snapshot}
                    user={user}
                    showIst={showIst}
                    onRefresh={() => refreshWorkspace(activeRunId)}
                  />
                }
              />
              <Route
                path="/audit"
                element={
                  <AuditReportsPage
                    snapshot={snapshot}
                    incidentDetail={incidentDetail}
                    user={user}
                    showIst={showIst}
                    onRefresh={() => refreshWorkspace(activeRunId)}
                  />
                }
              />
              <Route path="*" element={<Navigate to="/overview" replace />} />
            </Routes>
          ) : (
            <div className="panel">Loading simulation snapshot…</div>
          )}
        </main>
      </div>

      <HowItWorksDrawer open={howItWorksOpen} onClose={() => setHowItWorksOpen(false)} />
    </div>
  );
}
export default App;
