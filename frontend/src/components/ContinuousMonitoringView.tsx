'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Activity,
  Bell,
  Clock,
  GitMerge,
  RefreshCw,
  CheckCircle,
  Plus,
} from 'lucide-react';
import {
  API_BASE,
  apiClient,
  Asset,
  AssessmentMode,
  IntegrationConfig,
  NotificationEvent,
  PostureSnapshot,
  ScanSchedule,
  User,
} from '@/lib/api';

interface ContinuousMonitoringViewProps {
  projectId: string;
  currentUser: User;
  assets: Asset[];
  onToast: (msg: string) => void;
}

export function ContinuousMonitoringView({
  projectId,
  currentUser,
  assets,
  onToast,
}: ContinuousMonitoringViewProps) {
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [history, setHistory] = useState<PostureSnapshot[]>([]);
  const [notifications, setNotifications] = useState<NotificationEvent[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationConfig[]>([]);
  const [loading, setLoading] = useState(false);

  // Form state
  const [schedAssetId, setSchedAssetId] = useState(assets[0]?.id || '');
  const [cronExpr, setCronExpr] = useState('0 2 * * *');
  const [provName, setProvName] = useState('GITHUB');
  const [integName, setIntegName] = useState('');
  const [webhookSecret, setWebhookSecret] = useState('');

  const canAdmin = currentUser.role === 'SECURITY_ADMIN' || currentUser.role === 'SUPERADMIN';
  const canMutate = currentUser.role !== 'AUDITOR';
  const activeSchedAssetId = assets.some((a) => a.id === schedAssetId) ? schedAssetId : (assets[0]?.id || '');
  const assetMap = new Map(assets.map((a) => [a.id, a]));

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [sc, hist, notifs, ints] = await Promise.all([
        apiClient.getSchedules(projectId),
        apiClient.getPostureHistory(projectId),
        apiClient.getNotifications(),
        apiClient.getIntegrations(),
      ]);
      setSchedules(sc);
      setHistory(hist);
      setNotifications(notifs);
      setIntegrations(ints);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed loading continuous monitoring state');
    } finally {
      setLoading(false);
    }
  }, [projectId, onToast]);

  useEffect(() => {
    let mounted = true;
    Promise.all([
      apiClient.getSchedules(projectId),
      apiClient.getPostureHistory(projectId),
      apiClient.getNotifications(),
      apiClient.getIntegrations(),
    ])
      .then(([sc, hist, notifs, ints]) => {
        if (!mounted) return;
        setSchedules(sc);
        setHistory(hist);
        setNotifications(notifs);
        setIntegrations(ints);
      })
      .catch((err: unknown) => {
        if (mounted) onToast(err instanceof Error ? err.message : 'Failed loading continuous monitoring state');
      });
    return () => {
      mounted = false;
    };
  }, [projectId, onToast]);

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeSchedAssetId) return;
    try {
      await apiClient.createSchedule(projectId, {
        asset_id: activeSchedAssetId,
        scan_type: 'FULL',
        assessment_mode: 'CONTINUOUS' as AssessmentMode,
        cron_expression: cronExpr.trim() || '0 2 * * *',
      });
      await loadAll();
      onToast('Recurring monitoring schedule registered.');
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed saving schedule');
    }
  };

  const handleCaptureSnapshot = async () => {
    try {
      const snap = await apiClient.capturePostureSnapshot(projectId);
      await loadAll();
      onToast(`Posture snapshot captured (${snap.policy_status}, ${snap.total_findings} findings).`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed capturing snapshot');
    }
  };

  const handleMarkRead = async (id: string) => {
    try {
      await apiClient.markNotificationRead(id);
      setNotifications((prev) => prev.map((n) => (n.id === id ? { ...n, is_read: true } : n)));
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed marking notification read');
    }
  };

  const handleCreateIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!integName.trim()) return;
    try {
      await apiClient.createIntegration({
        provider: provName,
        name: integName.trim(),
        webhook_secret: webhookSecret.trim() || undefined,
      });
      setIntegName('');
      setWebhookSecret('');
      await loadAll();
      onToast('CI/CD integration configured.');
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed configuring integration');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-serif-luxury text-2xl font-bold text-[#1E252B]">
            Continuous Monitoring & CI/CD Webhooks
          </h2>
          <p className="text-xs text-[#5C6670] mt-1">
            Automated scan schedules, posture drift snapshots, security alerts, and HMAC-verified CI/CD hooks.
          </p>
        </div>
        <div className="flex gap-2">
          {canMutate && (
            <button
              type="button"
              onClick={handleCaptureSnapshot}
              className="btn-emerald px-4 py-2 text-xs flex items-center space-x-1.5"
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Capture Posture Snapshot</span>
            </button>
          )}
          <button
            type="button"
            onClick={loadAll}
            disabled={loading}
            className="btn-clay px-4 py-2 text-xs font-bold flex items-center space-x-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Notifications & Posture Snapshots */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="clay-card p-6 space-y-4">
          <div className="flex items-center space-x-2">
            <Bell className="w-4 h-4 text-[#8F3B2F]" />
            <h3 className="font-bold text-sm text-[#1E252B]">Security Alert Inbox</h3>
          </div>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {notifications.map((n) => (
              <div
                key={n.id}
                className={`p-3 rounded-xl border text-xs flex items-start justify-between gap-3 ${
                  n.is_read
                    ? 'bg-[#F3EFE7] border-[#EAE4D8] text-[#5C6670]'
                    : 'bg-amber-50 border-amber-200 text-[#1E252B]'
                }`}
              >
                <div>
                  <div className="font-bold">
                    [{n.severity}] {n.title}
                  </div>
                  <p className="mt-0.5">{n.message}</p>
                </div>
                {!n.is_read && (
                  <button
                    type="button"
                    onClick={() => handleMarkRead(n.id)}
                    className="text-[#46583E] font-bold shrink-0 flex items-center space-x-1"
                  >
                    <CheckCircle className="w-3.5 h-3.5" />
                    <span>Ack</span>
                  </button>
                )}
              </div>
            ))}
            {notifications.length === 0 && (
              <p className="text-xs text-[#5C6670]">No active notifications.</p>
            )}
          </div>
        </div>

        <div className="clay-card p-6 space-y-4">
          <div className="flex items-center space-x-2">
            <Activity className="w-4 h-4 text-[#46583E]" />
            <h3 className="font-bold text-sm text-[#1E252B]">Posture Drift Trend ({history.length})</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#EAE4D8] text-[10px] font-bold uppercase text-[#5C6670]">
                  <th scope="col" className="py-2 pr-3">Captured</th>
                  <th scope="col" className="py-2 pr-3">Total</th>
                  <th scope="col" className="py-2 pr-3">Crit / High</th>
                  <th scope="col" className="py-2 pr-3">Avg Risk</th>
                  <th scope="col" className="py-2">Policy</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0ECE2]">
                {history.map((snap) => (
                  <tr key={snap.id}>
                    <td className="py-2 pr-3">{new Date(snap.captured_at).toLocaleString()}</td>
                    <td className="py-2 pr-3 font-bold">{snap.total_findings}</td>
                    <td className="py-2 pr-3">
                      {snap.critical_count} / {snap.high_count}
                    </td>
                    <td className="py-2 pr-3">{snap.avg_risk_score.toFixed(1)}</td>
                    <td className="py-2 font-bold">{snap.policy_status}</td>
                  </tr>
                ))}
                {history.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-[#5C6670]">
                      Capture a posture snapshot to begin tracking trend history.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Schedules & CI/CD Integrations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="clay-card p-6 space-y-4">
          <div className="flex items-center space-x-2">
            <Clock className="w-4 h-4 text-[#46583E]" />
            <h3 className="font-bold text-sm text-[#1E252B]">Recurring Assessment Schedules</h3>
          </div>

          {canMutate && assets.length > 0 && (
            <div className="space-y-2">
              <div className="flex flex-wrap gap-1.5 text-[10px]">
                {[
                  { label: 'Daily 2 AM UTC', expr: '0 2 * * *' },
                  { label: 'Every 6 Hours', expr: '0 */6 * * *' },
                  { label: 'Weekly Mon', expr: '0 3 * * 1' },
                ].map((preset) => (
                  <button
                    key={preset.expr}
                    type="button"
                    onClick={() => setCronExpr(preset.expr)}
                    className={`px-2.5 py-1 rounded-full border font-bold ${
                      cronExpr === preset.expr
                        ? 'bg-[#46583E] text-white border-[#46583E]'
                        : 'bg-[#F3EFE7] text-[#5C6670] border-[#DFD8CB]'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
              <form onSubmit={handleCreateSchedule} className="flex flex-wrap gap-2">
                <select
                  value={activeSchedAssetId}
                  onChange={(e) => setSchedAssetId(e.target.value)}
                  aria-label="Schedule target asset"
                  className="flex-1 bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                >
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  value={cronExpr}
                  onChange={(e) => setCronExpr(e.target.value)}
                  placeholder="0 2 * * *"
                  aria-label="Cron expression"
                  className="w-32 font-mono bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
                <button type="submit" className="btn-emerald px-4 py-2 text-xs flex items-center space-x-1">
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Schedule</span>
                </button>
              </form>
            </div>
          )}

          <div className="space-y-2">
            {schedules.map((s) => (
              <div
                key={s.id}
                className="p-3 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] text-xs flex items-center justify-between"
              >
                <div>
                  <div className="font-bold text-[#1E252B]">
                    {assetMap.get(s.asset_id)?.name || 'Target Asset'} · {s.scan_type} ({s.assessment_mode})
                  </div>
                  <div className="font-mono text-[11px] text-[#5C6670]">Cron: {s.cron_expression}</div>
                </div>
                <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold">
                  {s.is_active ? 'ACTIVE' : 'PAUSED'}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="clay-card p-6 space-y-4">
          <div className="flex items-center space-x-2">
            <GitMerge className="w-4 h-4 text-[#46583E]" />
            <h3 className="font-bold text-sm text-[#1E252B]">CI/CD & DevSecOps Integrations</h3>
          </div>

          {canAdmin && (
            <form onSubmit={handleCreateIntegration} className="space-y-2">
              <div className="flex gap-2">
                <select
                  value={provName}
                  onChange={(e) => setProvName(e.target.value)}
                  aria-label="Integration provider"
                  className="bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                >
                  <option value="GITHUB">GITHUB</option>
                  <option value="GITLAB">GITLAB</option>
                  <option value="BITBUCKET">BITBUCKET</option>
                  <option value="SLACK">SLACK</option>
                  <option value="JIRA">JIRA</option>
                </select>
                <input
                  type="text"
                  required
                  value={integName}
                  onChange={(e) => setIntegName(e.target.value)}
                  placeholder="Production GitHub Repo Hook"
                  aria-label="Integration name"
                  className="flex-1 bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
              </div>
              <div className="flex gap-2">
                <input
                  type="password"
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecret(e.target.value)}
                  placeholder="HMAC-SHA256 webhook secret"
                  aria-label="Webhook secret"
                  className="flex-1 bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
                <button type="submit" className="btn-emerald px-4 py-2 text-xs">
                  Register Hook
                </button>
              </div>
            </form>
          )}

          <div className="space-y-2">
            {integrations.map((cfg) => (
              <div
                key={cfg.id}
                className="p-3 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] text-xs space-y-1"
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold text-[#1E252B]">
                    {cfg.provider} · {cfg.name}
                  </span>
                  <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold">
                    {cfg.has_webhook_secret ? 'HMAC-SHA256 Signed' : 'Configured'}
                  </span>
                </div>
                <div className="font-mono text-[10px] text-[#5C6670] break-all">
                  POST {API_BASE}/webhooks/ci/{cfg.id}
                </div>
                <pre className="p-2 rounded-lg bg-[#1E252B] text-[#E6E0D2] font-mono text-[10px] overflow-x-auto">
                  {`curl -X POST "${API_BASE}/webhooks/ci/${cfg.id}" -H "Content-Type: application/json" -d '{"ref":"refs/heads/main"}'`}
                </pre>
              </div>
            ))}
            {integrations.length === 0 && (
              <p className="text-xs text-[#5C6670]">No CI/CD webhooks registered yet.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
