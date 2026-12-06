'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Upload,
  Play,
  RefreshCw,
  AlertTriangle,
  Download,
  FileText,
  CheckCircle,
  Layers,
  Shield,
  Eye,
  ArrowRight,
  Cpu,
} from 'lucide-react';
import {
  apiClient,
  Finding,
  InspectPreview,
  UniversalInspectionDetail,
  UniversalInspectionSummary,
  UniversalRecommendation,
  User,
} from '@/lib/api';

interface InspectAnythingViewProps {
  projectId: string;
  currentUser: User;
  initialInput?: string;
  initialInspectionId?: string;
  onSelectFinding: (f: Finding) => void;
  onNavigateTab?: (tab: string) => void;
  onRefreshProject: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function InspectAnythingView({
  projectId,
  currentUser,
  initialInput = '',
  initialInspectionId,
  onSelectFinding,
  onNavigateTab,
  onRefreshProject,
  onToast,
}: InspectAnythingViewProps) {
  const [inputValue, setInputValue] = useState(initialInput);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<InspectPreview | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [history, setHistory] = useState<UniversalInspectionSummary[]>([]);
  const [activeDetail, setActiveDetail] = useState<UniversalInspectionDetail | null>(null);
  const [expandedRecId, setExpandedRecId] = useState<string | null>(null);
  const [aiProvider, setAiProvider] = useState<'mock' | 'gemini' | 'openai' | 'anthropic'>('mock');
  const [aiApiKey, setAiApiKey] = useState('');
  const [deepReviewing, setDeepReviewing] = useState(false);
  const [deepReviewResult, setDeepReviewResult] = useState<{
    mode: string;
    provider_used: string;
    tool_trace: string[];
    executive_verdict: string;
    false_positive_checks: Array<{ finding_title: string; assessment: string; confidence: string }>;
    priority_attack_path: string;
    production_architecture_steps: string[];
    error_note?: string;
  } | null>(null);

  const canMutate = currentUser.role !== 'AUDITOR';

  const loadHistory = useCallback(async () => {
    try {
      const rows = await apiClient.listInspections(projectId);
      setHistory(rows);
    } catch {
      // ignore
    }
  }, [projectId]);

  useEffect(() => {
    let mounted = true;
    apiClient
      .listInspections(projectId)
      .then((rows) => {
        if (!mounted) return;
        setHistory(rows);
        const targetId = initialInspectionId || (!initialInput && rows.length > 0 ? rows[0].id : null);
        if (targetId) {
          apiClient
            .getInspection(targetId)
            .then((detail) => {
              if (mounted) setActiveDetail(detail);
            })
            .catch(() => {});
        }
      })
      .catch(() => {});
    return () => {
      mounted = false;
    };
  }, [projectId, initialInspectionId, initialInput]);

  // Automatic classification preview
  useEffect(() => {
    const trimmed = inputValue.trim();
    if (!trimmed && !selectedFile) {
      return;
    }
    const timer = setTimeout(() => {
      apiClient
        .previewInspect({
          input_value: selectedFile ? undefined : trimmed,
          filename: selectedFile?.name,
        })
        .then(setPreview)
        .catch(() => {});
    }, 250);
    return () => clearTimeout(timer);
  }, [inputValue, selectedFile]);

  const handleInspectSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputValue.trim() && !selectedFile) {
      setFormError('Paste a website URL, a GitHub repository link, or upload an application file.');
      return;
    }
    setFormError(null);
    setInspecting(true);
    try {
      const res = await apiClient.executeInspect(
        projectId,
        selectedFile ? undefined : inputValue.trim(),
        selectedFile
      );
      setActiveDetail(res);
      setSelectedFile(null);
      await Promise.all([loadHistory(), onRefreshProject()]);
      onToast(`Inspection ${res.status}: ${res.detected_type}`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Inspection failed';
      setFormError(msg);
      onToast(msg);
    } finally {
      setInspecting(false);
    }
  };

  const handleOpenHistory = async (id: string) => {
    try {
      const detail = await apiClient.getInspection(id);
      setActiveDetail(detail);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed loading inspection details');
    }
  };

  const handleReverify = async (id: string) => {
    setInspecting(true);
    try {
      const updated = await apiClient.reverifyInspection(id);
      setActiveDetail(updated);
      await Promise.all([loadHistory(), onRefreshProject()]);
      onToast(`Re-verification completed (${updated.status}).`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Re-verification failed');
    } finally {
      setInspecting(false);
    }
  };

  const handleExport = async (id: string, format: 'pdf' | 'json') => {
    try {
      if (format === 'pdf') {
        const blob = await apiClient.exportInspectReportPdfBlob(id);
        const u = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = u;
        a.download = `sentinel-inspection-${id.slice(0, 8)}.pdf`;
        a.click();
        URL.revokeObjectURL(u);
      } else {
        const data = await apiClient.exportInspectReportJson(id);
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const u = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = u;
        a.download = `sentinel-inspection-${id.slice(0, 8)}.json`;
        a.click();
        URL.revokeObjectURL(u);
      }
      onToast(`Inspection report exported (${format.toUpperCase()}).`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Export failed');
    }
  };

  const scores = activeDetail?.scores_json as Record<string, unknown> | undefined;
  const accuracyMetrics = scores?.accuracy_metrics as
    | { accuracy_rating_pct?: number; accuracy_label?: string; signals?: string[] }
    | undefined;
  const hackingRisk = scores?.hacking_risk as
    | {
        hack_risk_pct?: number;
        hack_risk_level?: string;
        summary?: string;
        alerts_count?: number;
        security_alerts?: Array<{ severity: string; title: string; location: string; why_urgent: string }>;
      }
    | undefined;
  const timeLapse = scores?.time_lapse_seconds as number | undefined;
  const appModel = activeDetail?.application_model_json as Record<string, unknown> | undefined;
  const recs: UniversalRecommendation[] = activeDetail?.action_plan_json?.all_recommendations || [];
  const generatedTests = activeDetail?.action_plan_json?.generated_test_cases || [];
  const prodHardening = activeDetail?.action_plan_json?.production_architecture_hardening || [];

  const handleDeepReview = async () => {
    if (!activeDetail) return;
    setDeepReviewing(true);
    try {
      const res = await apiClient.runAiDeepReview(activeDetail.id, {
        provider: aiProvider,
        api_key: aiApiKey.trim() || undefined,
      });
      setDeepReviewResult(res);
      setAiApiKey('');
      onToast(`Tool-calling agent review completed (${res.provider_used}).`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Deep review failed');
    } finally {
      setDeepReviewing(false);
    }
  };

  const scoreTiles: Array<{ label: string; key: string }> = [
    { label: 'Frontend', key: 'frontend_score' },
    { label: 'Backend', key: 'backend_score' },
    { label: 'API Security', key: 'api_score' },
    { label: 'Auth & Identity', key: 'authentication_score' },
    { label: 'Dependencies', key: 'dependency_score' },
    { label: 'Infrastructure', key: 'infrastructure_score' },
    { label: 'Data & Secrets', key: 'data_score' },
    { label: 'Workflows', key: 'workflow_score' },
  ];

  return (
    <div className="space-y-6">
      {/* Central Unified Input Bento Card */}
      <form onSubmit={handleInspectSubmit} className="clay-card p-6 md:p-8 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-[10px] font-semibold uppercase tracking-[0.18em] text-[#46583E]">
              <span>Universal Application Understanding Engine</span>
            </div>
            <h1 className="font-serif-luxury text-3xl md:text-4xl font-normal text-[#1F1D1A] mt-1 leading-tight">
              What do you want SentinelAI to inspect?
            </h1>
            <p className="text-xs text-[#5C544C] mt-1.5 max-w-3xl leading-relaxed">
              Paste a Website URL, GitHub repository link, API URL — or upload a `.zip` codebase, `.apk`, OpenAPI spec, `Dockerfile`, or `.tf` artifact. SentinelAI automatically identifies the system and runs matching security engines.
            </p>
          </div>
          <button
            type="button"
            onClick={loadHistory}
            className="btn-clay px-4 py-2 text-xs font-semibold flex items-center space-x-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>History</span>
          </button>
        </div>

        <div className="flex flex-col md:flex-row gap-3">
          <input
            type="text"
            aria-label="Inspect anything URL or repository input"
            value={inputValue}
            onChange={(e) => {
              setInputValue(e.target.value);
              if (e.target.value) setSelectedFile(null);
            }}
            placeholder="https://github.com/org/repo  or  https://your-app.com"
            className="flex-1 bg-[#EFE9DF] border border-[#D4CBBF] rounded-full px-5 py-3 text-sm text-[#1F1D1A] placeholder:text-[#786F66] focus:outline-none focus:border-[#46583E]"
          />
          <label className="btn-clay px-5 py-3 text-xs font-semibold flex items-center justify-center space-x-2 cursor-pointer shrink-0">
            <Upload className="w-4 h-4 text-[#46583E]" />
            <span>{selectedFile ? selectedFile.name : 'Upload App / File'}</span>
            <input
              type="file"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0] || null;
                setSelectedFile(f);
                if (f) setInputValue('');
              }}
            />
          </label>
          <button
            type="submit"
            disabled={!canMutate || inspecting}
            className="btn-emerald px-6 py-3 text-xs flex items-center justify-center space-x-2 shrink-0 disabled:opacity-60"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{inspecting ? 'Inspecting...' : 'Inspect Automatically'}</span>
          </button>
        </div>

        {/* Auto-Detection Preview Pill */}
        {(inputValue.trim() || selectedFile) && preview && (
          <div
            className={`p-3.5 rounded-xl border text-xs space-y-1.5 ${
              preview.supported
                ? 'bg-[#F3EFE7] border-[#46583E]/30 text-[#1E252B]'
                : 'bg-amber-50 border-amber-200 text-amber-900'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 font-bold">
              <span>
                Auto-Detected: <span className="text-[#46583E]">{preview.detected_type}</span> ({preview.inspection_mode})
              </span>
              {preview.selected_engines.length > 0 && (
                <span className="font-mono text-[10px] text-[#5C6670]">
                  Engines: {preview.selected_engines.join(', ')}
                </span>
              )}
            </div>
            <p className="text-[11px] text-[#5C6670]">{preview.summary}</p>
            {!preview.supported && preview.recommended_alternative && (
              <p className="text-[11px] font-semibold">Suggested alternative: {preview.recommended_alternative}</p>
            )}
          </div>
        )}

        {formError && (
          <div
            role="alert"
            className="p-3.5 rounded-xl bg-red-50 border border-red-200 text-xs text-red-800 font-semibold flex items-start space-x-2"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 text-red-600 mt-0.5" />
            <span>{formError}</span>
          </div>
        )}
      </form>

      {/* Recent Inspections */}
      {history.length > 0 && (
        <div className="clay-card p-5 space-y-3">
          <h2 className="font-bold text-sm text-[#1E252B]">Recent Inspections ({history.length})</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {history.slice(0, 6).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => handleOpenHistory(item.id)}
                className={`text-left p-3.5 rounded-xl border flex items-center justify-between gap-2 text-xs ${
                  activeDetail?.id === item.id ? 'border-[#46583E] bg-[#F3EFE7]' : 'border-[#E6E0D2] bg-[#F3EFE7]'
                }`}
              >
                <div className="min-w-0">
                  <div className="font-bold truncate">{item.submitted_input}</div>
                  <div className="text-[10px] text-[#5C6670]">
                    {item.detected_type} · Score:{' '}
                    {item.scores_json?.overall_score != null ? `${item.scores_json.overall_score}/100` : 'N/A'}
                  </div>
                </div>
                <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold shrink-0">
                  {item.status}
                </span>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Active Inspection Full Intelligence Report */}
      {activeDetail && (
        <div className="space-y-6">
          {/* Header + Export + Reverify */}
          <div className="clay-card p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#EAE4D8] pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-[10px] font-bold">
                  <span className="px-2.5 py-0.5 rounded-full bg-[#46583E]/10 text-[#46583E]">
                    {activeDetail.detected_type}
                  </span>
                  <span className="px-2.5 py-0.5 rounded-full bg-[#F2EFE7] text-[#8F3B2F]">
                    {activeDetail.inspection_mode}
                  </span>
                  <span className="px-2.5 py-0.5 rounded-full bg-emerald-100 text-emerald-800">
                    {activeDetail.status}
                  </span>
                </div>
                <h2 className="font-serif-luxury text-xl font-bold mt-2 break-all">
                  {activeDetail.submitted_input}
                </h2>
              </div>

              <div className="flex flex-wrap gap-2">
                {canMutate && activeDetail.input_kind !== 'FILE_UPLOAD' && (
                  <button
                    type="button"
                    onClick={() => handleReverify(activeDetail.id)}
                    disabled={inspecting}
                    className="btn-clay px-3.5 py-1.5 text-xs font-bold flex items-center space-x-1"
                  >
                    <CheckCircle className="w-3.5 h-3.5 text-[#46583E]" />
                    <span>Re-Verify Fixes</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => handleExport(activeDetail.id, 'pdf')}
                  className="btn-emerald px-3.5 py-1.5 text-xs flex items-center space-x-1"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>PDF Report</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleExport(activeDetail.id, 'json')}
                  className="btn-clay px-3.5 py-1.5 text-xs font-bold flex items-center space-x-1"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>JSON</span>
                </button>
              </div>
            </div>

            {/* Image-1 Editorial Bento Score Grid + Accuracy, Time Lapse & Hacking Risk */}
            {scores && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                  {/* Bento 1: Forest Olive Security Posture */}
                  <div className="bento-sage p-5 flex flex-col justify-between min-h-[146px]">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-semibold uppercase tracking-[0.16em] text-white/75">
                        Security Posture
                      </span>
                      <span className="editorial-circle-btn w-7 h-7 text-white/80">
                        <ArrowRight className="w-3.5 h-3.5 -rotate-45" />
                      </span>
                    </div>
                    <div className="mt-3">
                      <div className="text-4xl font-bold tracking-tight text-[#F7F3EB]">
                        {String(scores.overall_score ?? 0)}
                        <span className="text-sm font-normal text-white/70"> / 100</span>
                      </div>
                      <div className="border-t border-white/20 mt-2.5 pt-2 text-[11px] font-medium text-white/90">
                        {String(scores.posture_rating || '')}
                      </div>
                    </div>
                  </div>

                  {/* Bento 2: Warm Stone Accuracy & Coverage */}
                  <div className="clay-card-warm p-5 flex flex-col justify-between min-h-[146px]">
                    <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-[#5C544C]">
                      Accuracy &amp; Coverage
                    </div>
                    <div className="mt-3">
                      <div className="text-4xl font-bold tracking-tight text-[#1F1D1A]">
                        {accuracyMetrics?.accuracy_rating_pct != null
                          ? `${accuracyMetrics.accuracy_rating_pct}%`
                          : `${String(scores.coverage_percentage ?? 0)}%`}
                      </div>
                      <div className="border-t border-[#D6CEC0] mt-2.5 pt-2 text-[11px] font-semibold text-[#46583E]">
                        {accuracyMetrics?.accuracy_label || 'Confidence'}: {String(scores.confidence_level || 'MEDIUM')}
                      </div>
                    </div>
                  </div>

                  {/* Bento 3: Espresso Charcoal Time Lapse & Telemetry */}
                  <div className="bento-espresso p-5 flex flex-col justify-between min-h-[146px]">
                    <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-white/65">
                      Inspection Time Lapse
                    </div>
                    <div className="mt-3">
                      <div className="text-4xl font-bold tracking-tight text-[#F4EFE7]">
                        {timeLapse != null ? `${timeLapse}s` : '—'}
                      </div>
                      <div className="border-t border-white/15 mt-2.5 pt-2 text-[11px] text-white/80">
                        Findings: {String((scores.counts as Record<string, number> | undefined)?.total ?? 0)} · Crit:{' '}
                        {(scores.counts as Record<string, number> | undefined)?.critical ?? 0} · High:{' '}
                        {(scores.counts as Record<string, number> | undefined)?.high ?? 0}
                      </div>
                    </div>
                  </div>

                  {/* Bento 4: Image-1 Crimson / Sage Hacking Risk Card */}
                  <div
                    className={`p-5 flex flex-col justify-between min-h-[146px] ${
                      hackingRisk?.hack_risk_level === 'CRITICAL' || hackingRisk?.hack_risk_level === 'ELEVATED'
                        ? 'bento-crimson'
                        : 'clay-card-warm'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span
                        className={`text-[10px] font-semibold uppercase tracking-[0.16em] ${
                          hackingRisk?.hack_risk_level === 'CRITICAL' || hackingRisk?.hack_risk_level === 'ELEVATED'
                            ? 'text-white/80'
                            : 'text-[#5C544C]'
                        }`}
                      >
                        Hacking Risk &amp; Alerts
                      </span>
                      <span
                        className={`text-xs font-bold px-2 py-0.5 rounded-full ${
                          hackingRisk?.hack_risk_level === 'CRITICAL' || hackingRisk?.hack_risk_level === 'ELEVATED'
                            ? 'bg-white/20 text-white'
                            : 'bg-[#46583E]/15 text-[#46583E]'
                        }`}
                      >
                        {hackingRisk?.hack_risk_pct ?? 10}%
                      </span>
                    </div>
                    <div className="mt-3">
                      <div className="text-3xl font-bold tracking-tight">
                        {hackingRisk?.hack_risk_level || 'LOW'}
                      </div>
                      <div
                        className={`mt-2.5 pt-2 text-[11px] font-medium border-t ${
                          hackingRisk?.hack_risk_level === 'CRITICAL' || hackingRisk?.hack_risk_level === 'ELEVATED'
                            ? 'border-white/25 text-white/90'
                            : 'border-[#D6CEC0] text-[#46583E]'
                        }`}
                      >
                        {hackingRisk?.alerts_count ?? 0} Active Security Alert(s)
                      </div>
                    </div>
                  </div>
                </div>

                {hackingRisk?.security_alerts && hackingRisk.security_alerts.length > 0 && (
                  <div className="bento-crimson p-5 text-xs space-y-2">
                    <div className="font-semibold text-white flex items-center space-x-2">
                      <AlertTriangle className="w-4 h-4 text-white shrink-0" />
                      <span>Active Compromise / Security Alerts ({hackingRisk.summary})</span>
                    </div>
                    <div className="border-t border-white/25 pt-2 space-y-1">
                      {hackingRisk.security_alerts.slice(0, 3).map((al, i) => (
                        <div key={i} className="text-white/90">
                          • <strong>[{al.severity}] {al.title}</strong> ({al.location})
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2.5 text-center text-xs">
                  {scoreTiles.map((tile) => {
                    const val = scores[tile.key] as number | null | undefined;
                    return (
                      <div key={tile.key} className="p-3.5 rounded-2xl bg-[#EFE9DF] border border-[#D8CFC2]">
                        <div className="text-[10px] font-semibold uppercase tracking-wider text-[#5C544C]">{tile.label}</div>
                        <div className="font-serif-luxury text-2xl text-[#1F1D1A] mt-1">
                          {val == null ? '—' : `${val}`}
                        </div>
                        <div className="text-[9px] text-[#786F66]">
                          {val == null ? 'Not Inspected' : '/ 100'}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Stage Timeline */}
            {activeDetail.stage_progress_json && (
              <div className="space-y-2">
                <div className="text-xs font-bold">Applicable Inspection Stages Executed</div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                  {activeDetail.stage_progress_json.map((st, idx) => (
                    <div key={idx} className="p-2.5 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] flex items-start justify-between gap-2">
                      <div>
                        <span className="font-bold uppercase text-[10px] text-[#46583E]">{st.stage}</span>
                        <div className="text-[11px] text-[#3D4650]">{st.detail}</div>
                      </div>
                      <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[9px] font-bold shrink-0">
                        {st.status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Application Architecture Model */}
          {appModel && (
            <div className="clay-card p-6 space-y-4">
              <div className="flex items-center space-x-2">
                <Cpu className="w-4 h-4 text-[#46583E]" />
                <h3 className="font-bold text-sm">Discovered Application Architecture Model</h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                <div className="p-3.5 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8]">
                  <div className="font-bold text-[#46583E]">Frontend & Languages</div>
                  <div className="mt-1 text-[#3D4650]">
                    Languages: {(appModel.languages as string[] | undefined)?.join(', ') || 'None observed'}
                  </div>
                  <div className="text-[#3D4650]">
                    UI: {((appModel.frontend as { frameworks?: string[] } | undefined)?.frameworks || []).join(', ') || 'Unknown / Not exposed'}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8]">
                  <div className="font-bold text-[#46583E]">Backend, Auth & Databases</div>
                  <div className="mt-1 text-[#3D4650]">
                    Backend: {((appModel.backend as { frameworks?: string[] } | undefined)?.frameworks || []).join(', ') || 'Not observable'}
                  </div>
                  <div className="text-[#3D4650]">
                    DBs: {(appModel.databases as string[] | undefined)?.join(', ') || 'Not observable'}
                  </div>
                  <div className="text-[#3D4650]">
                    Auth: {(appModel.authentication as string[] | undefined)?.join(', ') || 'Unknown'}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8]">
                  <div className="font-bold text-[#46583E]">APIs, Services & Infra</div>
                  <div className="mt-1 text-[#3D4650]">
                    APIs Mapped: {(appModel.apis as unknown[] | undefined)?.length ?? 0} endpoints
                  </div>
                  <div className="text-[#3D4650]">
                    Workflows Audited: {(appModel.workflows as unknown[] | undefined)?.length ?? 0}
                  </div>
                  <div className="text-[#3D4650]">
                    External AI/Cloud: {(appModel.external_services as string[] | undefined)?.join(', ') || 'None'}
                  </div>
                </div>
              </div>
              {(appModel.unknowns as string[] | undefined)?.length ? (
                <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-[11px] text-amber-900">
                  <strong>Inspection Boundaries / Unknowns:</strong>{' '}
                  {(appModel.unknowns as string[]).join(' ')}
                </div>
              ) : null}
            </div>
          )}

          {/* 7-Part "What Needs to Be Done?" Action Plan */}
          <div className="clay-card p-6 space-y-4">
            <div className="flex items-center space-x-2">
              <Layers className="w-4 h-4 text-[#46583E]" />
              <h3 className="font-bold text-sm">
                What Needs to Be Done? — Actionable Remediation Plan ({recs.length})
              </h3>
            </div>

            {recs.length === 0 ? (
              <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-900">
                No active weaknesses flagged within the inspected scope. Review uninspected domains above before treating as complete assurance.
              </div>
            ) : (
              <div className="space-y-3">
                {recs.map((rec) => {
                  const isOpen = expandedRecId === rec.finding_id;
                  const matchingFinding = activeDetail.findings.find((f) => f.id === rec.finding_id);
                  return (
                    <div key={rec.finding_id} className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] space-y-2 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="px-2 py-0.5 rounded-full bg-red-100 text-red-700 text-[10px] font-bold">
                            {rec.priority} ({rec.risk_score.toFixed(0)})
                          </span>
                          <span className="px-2 py-0.5 rounded-full bg-[#46583E]/10 text-[#46583E] text-[10px] font-bold">
                            {rec.smart_action_label}
                          </span>
                          <span className="font-bold text-sm text-[#1E252B]">{rec.title}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          {matchingFinding && (
                            <button
                              type="button"
                              onClick={() => onSelectFinding(matchingFinding)}
                              className="btn-clay px-3 py-1 text-[11px] font-bold flex items-center space-x-1"
                            >
                              <Eye className="w-3 h-3" />
                              <span>Evidence</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => setExpandedRecId(isOpen ? null : rec.finding_id)}
                            className="btn-emerald px-3 py-1 text-[11px] flex items-center space-x-1"
                          >
                            <span>{isOpen ? 'Hide 7-Part Guide' : 'What To Do'}</span>
                            <ArrowRight className="w-3 h-3" />
                          </button>
                        </div>
                      </div>

                      <div className="text-[11px] text-[#5C6670]">
                        Where: <span className="font-mono text-[#1E252B]">{rec.where_is_problem}</span> · Role:{' '}
                        <strong>{rec.required_role}</strong>
                      </div>

                      {isOpen && (
                        <div className="pt-3 border-t border-[#E6E0D2] grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                          <div>
                            <strong className="text-[#46583E]">1. What is the problem?</strong>
                            <p className="mt-0.5 text-[#3D4650]">{rec.what_is_problem}</p>
                          </div>
                          <div>
                            <strong className="text-[#46583E]">2. Where is it located?</strong>
                            <p className="mt-0.5 font-mono text-[#3D4650]">{rec.where_is_problem}</p>
                          </div>
                          <div>
                            <strong className="text-[#46583E]">3. Why is it a problem?</strong>
                            <p className="mt-0.5 text-[#3D4650]">{rec.why_it_matters}</p>
                          </div>
                          <div>
                            <strong className="text-[#46583E]">4. How can it be fixed?</strong>
                            <p className="mt-0.5 text-[#3D4650]">{rec.how_to_fix}</p>
                          </div>
                          <div>
                            <strong className="text-[#46583E]">5. What should you execute?</strong>
                            <ul className="list-disc pl-4 mt-0.5 text-[#3D4650]">
                              {rec.what_to_execute.map((step, i) => (
                                <li key={i}>{step}</li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <strong className="text-[#46583E]">6. How to verify &amp; 7. If unfixed:</strong>
                            <p className="mt-0.5 text-[#3D4650]">{rec.how_to_verify}</p>
                            <p className="mt-1 text-red-700 font-semibold">{rec.if_not_fixed}</p>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Production Architecture Hardening + Generated App Test Cases */}
          {(prodHardening.length > 0 || generatedTests.length > 0) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="clay-card p-6 space-y-3">
                <h3 className="font-bold text-sm text-[#1E252B]">Production Architecture Hardening</h3>
                <div className="space-y-2 text-xs">
                  {prodHardening.map((item, i) => (
                    <div key={i} className="p-3 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8]">
                      <div className="font-bold text-[#46583E]">{item.layer}</div>
                      <div className="text-[#3D4650] mt-0.5">{item.recommendation}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="clay-card p-6 space-y-3">
                <h3 className="font-bold text-sm text-[#1E252B]">
                  Generated Security Test Cases ({generatedTests.length})
                </h3>
                <div className="space-y-2 text-xs max-h-72 overflow-y-auto">
                  {generatedTests.map((tc) => (
                    <div key={tc.id} className="p-3 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-[#1E252B]">
                          {tc.id}: {tc.title}
                        </span>
                        <span className="text-[10px] font-mono text-[#46583E]">{tc.type}</span>
                      </div>
                      <pre className="p-2 rounded-lg bg-[#1E252B] text-[#E6E0D2] font-mono text-[10px] overflow-x-auto">
                        {tc.snippet}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Optional Multi-Model Tool-Calling Deep Review */}
          {canMutate && (
            <div className="clay-card p-6 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="font-bold text-sm text-[#1E252B]">
                    Tool-Calling AI Cross-Verification Agent (Optional API Key)
                  </h3>
                  <p className="text-[11px] text-[#5C6670]">
                    Runs grounded tool checks automatically at $0; optionally pass a Gemini, OpenAI, or Anthropic key (used once in memory, never saved) for multi-model false-positive review.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap gap-2 text-xs">
                <select
                  aria-label="AI provider selection"
                  value={aiProvider}
                  onChange={(e) => setAiProvider(e.target.value as 'mock' | 'gemini' | 'openai' | 'anthropic')}
                  className="bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                >
                  <option value="mock">Built-in Tool Agent ($0 Free)</option>
                  <option value="gemini">Google Gemini (2.5 Flash)</option>
                  <option value="openai">OpenAI (GPT-4o-mini)</option>
                  <option value="anthropic">Anthropic (Claude Sonnet)</option>
                </select>
                {aiProvider !== 'mock' && (
                  <input
                    type="password"
                    aria-label="Transient LLM API Key"
                    value={aiApiKey}
                    onChange={(e) => setAiApiKey(e.target.value)}
                    placeholder={`Paste transient ${aiProvider} API key (never stored)...`}
                    className="flex-1 min-w-[220px] bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                  />
                )}
                <button
                  type="button"
                  onClick={handleDeepReview}
                  disabled={deepReviewing}
                  className="btn-emerald px-4 py-2 text-xs"
                >
                  {deepReviewing ? 'Running Tool Agent...' : 'Run Tool-Calling Review'}
                </button>
              </div>
              {deepReviewResult && (
                <div className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] text-xs space-y-2.5">
                  <div className="font-bold text-[#46583E]">
                    Verdict ({deepReviewResult.provider_used} · {deepReviewResult.mode}): {deepReviewResult.executive_verdict}
                  </div>
                  {deepReviewResult.priority_attack_path && (
                    <div>
                      <strong>Priority Attack Path:</strong> {deepReviewResult.priority_attack_path}
                    </div>
                  )}
                  {deepReviewResult.false_positive_checks && deepReviewResult.false_positive_checks.length > 0 && (
                    <div className="space-y-1">
                      <strong>False-Positive Verification ({deepReviewResult.false_positive_checks.length}):</strong>
                      {deepReviewResult.false_positive_checks.slice(0, 5).map((fp, i) => (
                        <div key={`${fp.finding_title}-${i}`} className="text-[11px] bg-white px-2.5 py-1.5 rounded-lg border border-[#EAE4D8]">
                          <span className="font-bold">{fp.finding_title}</span> — {fp.assessment} ({fp.confidence})
                        </div>
                      ))}
                    </div>
                  )}
                  {deepReviewResult.production_architecture_steps && deepReviewResult.production_architecture_steps.length > 0 && (
                    <div className="space-y-1">
                      <strong>Production Architecture Next Steps:</strong>
                      <ul className="list-disc pl-4 text-[11px] space-y-0.5">
                        {deepReviewResult.production_architecture_steps.map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {deepReviewResult.error_note && (
                    <div className="text-amber-800">{deepReviewResult.error_note}</div>
                  )}
                  <div className="font-mono text-[10px] text-[#5C6670]">
                    Tools: {deepReviewResult.tool_trace.join(' → ')}
                  </div>
                </div>
              )}
              {onNavigateTab && (
                <div className="pt-2 border-t border-[#EAE4D8] flex flex-wrap gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() => onNavigateTab('findings')}
                    className="btn-clay px-3 py-1.5 font-bold"
                  >
                    Open Security Findings →
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('tech-inventory')}
                    className="btn-clay px-3 py-1.5 font-bold"
                  >
                    Open Tech Inventory →
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('remediation')}
                    className="btn-clay px-3 py-1.5 font-bold"
                  >
                    Propose Fix &amp; Verify →
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('policy')}
                    className="btn-clay px-3 py-1.5 font-bold"
                  >
                    SBOM &amp; Release Gate →
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Evidence & Skipped Scanner Notes */}
          {activeDetail.coverage_json && (
            <div className="clay-card p-5 text-xs space-y-2">
              <div className="font-bold flex items-center space-x-1.5">
                <Shield className="w-4 h-4 text-[#46583E]" />
                <span>Inspection Coverage &amp; Scanner Transparency</span>
              </div>
              <div>
                <strong>Executed Engines:</strong>{' '}
                {(activeDetail.coverage_json.tested_scanners || []).join(', ') || 'None'}
              </div>
              {activeDetail.coverage_json.skipped_or_failed_scanners &&
                activeDetail.coverage_json.skipped_or_failed_scanners.length > 0 && (
                  <div className="text-[#5C6670]">
                    <strong>Skipped / Unavailable CLI Binaries:</strong>{' '}
                    {activeDetail.coverage_json.skipped_or_failed_scanners
                      .map((s) => `${s.scanner} (${s.reason})`)
                      .join('; ')}
                  </div>
                )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
