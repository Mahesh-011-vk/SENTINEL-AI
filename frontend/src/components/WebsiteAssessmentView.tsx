'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Globe,
  ShieldCheck,
  ShieldAlert,
  Lock,
  Play,
  StopCircle,
  RefreshCw,
  Download,
  FileText,
  CheckCircle,
  Eye,
  AlertTriangle,
} from 'lucide-react';
import {
  apiClient,
  Finding,
  OwnershipVerification,
  OwnershipVerificationMethod,
  User,
  WebsiteAssessmentDetail,
  WebsiteAssessmentSummary,
  WebsiteAssessmentType,
  WebsiteScanProfile,
  WebsiteTarget,
} from '@/lib/api';

interface WebsiteAssessmentViewProps {
  projectId: string;
  currentUser: User;
  onSelectFinding: (f: Finding) => void;
  onRefreshProject: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function WebsiteAssessmentView({
  projectId,
  currentUser,
  onSelectFinding,
  onRefreshProject,
  onToast,
}: WebsiteAssessmentViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [description, setDescription] = useState('');
  const [assessmentType, setAssessmentType] = useState<WebsiteAssessmentType>('PUBLIC_PASSIVE');
  const [scanProfile, setScanProfile] = useState<WebsiteScanProfile>('PASSIVE');
  const [declarationChecked, setDeclarationChecked] = useState(false);

  // Verification workflow
  const [registeredTarget, setRegisteredTarget] = useState<WebsiteTarget | null>(null);
  const [verMethod, setVerMethod] = useState<OwnershipVerificationMethod>('DNS_TXT');
  const [challenge, setChallenge] = useState<OwnershipVerification | null>(null);
  const [verifying, setVerifying] = useState(false);

  // Authorized scope options
  const [allowedDomainsRaw, setAllowedDomainsRaw] = useState('');
  const [inScopePathsRaw, setInScopePathsRaw] = useState('');
  const [excludedPathsRaw, setExcludedPathsRaw] = useState('/logout,/billing');
  const [rateLimitRps, setRateLimitRps] = useState(2);
  const [maxPages, setMaxPages] = useState(10);
  const [testingWindowNote, setTestingWindowNote] = useState('');
  const [bearerTokenInput, setBearerTokenInput] = useState('');

  // History & Active Detail
  const [assessments, setAssessments] = useState<WebsiteAssessmentSummary[]>([]);
  const [activeDetail, setActiveDetail] = useState<WebsiteAssessmentDetail | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const canMutate = currentUser.role !== 'AUDITOR';

  const loadHistory = useCallback(async () => {
    try {
      const rows = await apiClient.listWebsiteAssessments(projectId);
      setAssessments(rows);
    } catch {
      // ignore initial
    }
  }, [projectId]);

  useEffect(() => {
    let mounted = true;
    apiClient
      .listWebsiteAssessments(projectId)
      .then((rows) => {
        if (mounted) setAssessments(rows);
      })
      .catch(() => {});
    return () => {
      mounted = false;
    };
  }, [projectId]);

  const handleModeSwitch = (nextType: WebsiteAssessmentType) => {
    setAssessmentType(nextType);
    if (nextType === 'PUBLIC_PASSIVE') {
      setScanProfile('PASSIVE');
    } else if (scanProfile === 'PASSIVE') {
      setScanProfile('STANDARD');
    }
  };

  const normalizeInputUrl = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return '';
    if (!trimmed.includes('://') && /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(trimmed)) {
      return `https://${trimmed}`;
    }
    return trimmed;
  };

  const handleIssueChallenge = async () => {
    const targetUrl = normalizeInputUrl(urlInput);
    if (!targetUrl) {
      setFormError('Enter a target Website URL first (e.g. https://example.com).');
      return;
    }
    setFormError(null);
    setUrlInput(targetUrl);
    try {
      const tgt = await apiClient.registerWebsiteTarget({
        project_id: projectId,
        url: targetUrl,
        display_name: displayName.trim() || undefined,
        business_description: description.trim() || undefined,
      });
      setRegisteredTarget(tgt);
      const ch = await apiClient.createOwnershipChallenge(tgt.id, verMethod);
      setChallenge(ch);
      onToast(`Ownership challenge generated via ${verMethod}.`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed generating challenge';
      setFormError(msg);
      onToast(msg);
    }
  };

  const handleVerifyChallenge = async () => {
    if (!registeredTarget || !challenge) return;
    setVerifying(true);
    try {
      const res = await apiClient.verifyOwnershipChallenge(registeredTarget.id, challenge.id);
      setChallenge(res);
      onToast(
        res.status === 'VERIFIED'
          ? 'Website ownership verified! Authorized Standard/Advanced profiles unlocked.'
          : `Verification ${res.status}: ${res.evidence_detail || 'Token did not match'}`
      );
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setVerifying(false);
    }
  };

  const handleStartAssessment = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetUrl = normalizeInputUrl(urlInput);
    if (!targetUrl) {
      setFormError('Enter a website URL to assess (e.g. https://example.com).');
      return;
    }
    setUrlInput(targetUrl);
    setFormError(null);
    setSubmitting(true);
    try {
      const detail = await apiClient.submitWebsiteAssessment({
        project_id: projectId,
        url: targetUrl,
        display_name: displayName.trim() || undefined,
        business_description: description.trim() || undefined,
        assessment_type: assessmentType,
        scan_profile: scanProfile,
        ownership_declaration_confirmed: declarationChecked,
        verification_id: challenge?.status === 'VERIFIED' ? challenge.id : undefined,
        allowed_domains: allowedDomainsRaw
          ? allowedDomainsRaw.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined,
        in_scope_paths: inScopePathsRaw
          ? inScopePathsRaw.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined,
        excluded_paths: excludedPathsRaw
          ? excludedPathsRaw.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined,
        rate_limit_rps: rateLimitRps,
        max_pages: maxPages,
        testing_window_note: testingWindowNote.trim() || undefined,
        test_credentials: bearerTokenInput.trim()
          ? { bearer_token: bearerTokenInput.trim() }
          : undefined,
      });
      setActiveDetail(detail);
      setBearerTokenInput('');
      await Promise.all([loadHistory(), onRefreshProject()]);
      onToast(`Website assessment completed: ${detail.scan_status}`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Assessment submission rejected';
      setFormError(msg);
      onToast(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const handleSelectAssessment = async (id: string) => {
    try {
      const detail = await apiClient.getWebsiteAssessment(id);
      setActiveDetail(detail);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed loading assessment details');
    }
  };

  const handleKillSwitch = async (id: string) => {
    try {
      await apiClient.killWebsiteAssessment(id);
      await handleSelectAssessment(id);
      await loadHistory();
      onToast('Emergency kill switch activated.');
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Kill switch failed');
    }
  };

  const handleReassess = async (id: string) => {
    setSubmitting(true);
    try {
      const updated = await apiClient.reassessWebsite(id);
      setActiveDetail(updated);
      await Promise.all([loadHistory(), onRefreshProject()]);
      onToast(`Fix re-verification scan finished (${updated.scan_status}).`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Re-assessment failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleExport = async (id: string, format: 'pdf' | 'json') => {
    try {
      if (format === 'pdf') {
        const blob = await apiClient.exportWebsiteReportPdfBlob(id);
        const u = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = u;
        a.download = `website-assessment-${id.slice(0, 8)}.pdf`;
        a.click();
        URL.revokeObjectURL(u);
      } else {
        const data = await apiClient.exportWebsiteReportJson(id);
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const u = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = u;
        a.download = `website-assessment-${id.slice(0, 8)}.json`;
        a.click();
        URL.revokeObjectURL(u);
      }
      onToast(`Website report exported (${format.toUpperCase()}).`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Report export failed');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-serif-luxury text-2xl font-bold text-[#1E252B] flex items-center space-x-2">
            <Globe className="w-6 h-6 text-[#46583E]" />
            <span>Universal Website Security Assessment Engine</span>
          </h2>
          <p className="text-xs text-[#5C6670] mt-1">
            Assess public websites passively or conduct verified authorized testing with strict SSRF & scope controls.
          </p>
        </div>
        <button
          type="button"
          onClick={loadHistory}
          className="btn-clay px-4 py-2 text-xs font-bold flex items-center space-x-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh History</span>
        </button>
      </div>

      {/* Mode Selector */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <button
          type="button"
          onClick={() => handleModeSwitch('PUBLIC_PASSIVE')}
          className={`text-left clay-card p-5 border-2 transition-all ${
            assessmentType === 'PUBLIC_PASSIVE' ? 'border-[#46583E] bg-[#F3EFE7]' : 'border-[#E8E2D5]'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="font-bold text-sm text-[#1E252B]">Option A: Public Website Assessment</span>
            <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold">
              PASSIVE ONLY
            </span>
          </div>
          <p className="text-xs text-[#5C6670] mt-1.5">
            TLS, HTTPS enforcement, HTTP security headers, cookies, DNS, robots.txt, security.txt, and safe tech
            observations. Zero exploit payloads or intrusive crawling.
          </p>
        </button>

        <button
          type="button"
          onClick={() => handleModeSwitch('AUTHORIZED')}
          className={`text-left clay-card p-5 border-2 transition-all ${
            assessmentType === 'AUTHORIZED' ? 'border-[#8F3B2F] bg-[#FFFDF8]' : 'border-[#E8E2D5]'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="font-bold text-sm text-[#1E252B]">Option B: Authorized Website Assessment</span>
            <span className="px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 text-[10px] font-bold">
              VERIFICATION REQUIRED
            </span>
          </div>
          <p className="text-xs text-[#5C6670] mt-1.5">
            Controlled scoped crawling, safe DAST, API/GraphQL audit, CORS reflection, CSRF checks, and
            authenticated tests. Requires DNS TXT / .well-known / Admin verification.
          </p>
        </button>
      </div>

      {/* Submission Form */}
      <form onSubmit={handleStartAssessment} className="clay-card p-6 space-y-5">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="md:col-span-2">
            <label htmlFor="ws-url" className="block font-bold mb-1">
              Website URL (https:// or http://)
            </label>
            <input
              id="ws-url"
              type="text"
              required
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com"
              className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3.5 py-2.5 text-sm"
            />
          </div>
          <div>
            <label htmlFor="ws-name" className="block font-bold mb-1">
              Optional Assessment Name
            </label>
            <input
              id="ws-name"
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Customer Portal"
              className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3.5 py-2.5"
            />
          </div>
          <div className="md:col-span-3">
            <label htmlFor="ws-desc" className="block font-bold mb-1">
              Optional Application / Business Context
            </label>
            <input
              id="ws-desc"
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Public storefront and customer dashboard"
              className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3.5 py-2"
            />
          </div>
        </div>

        {/* Scan Profile Selection */}
        <div className="space-y-2">
          <div className="text-xs font-bold text-[#1E252B]">Scan Profile</div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            {(
              [
                {
                  id: 'PASSIVE',
                  title: '1. PASSIVE SCAN',
                  desc: 'TLS, headers, cookies, DNS, HTTPS, robots.txt & passive observations.',
                  locked: false,
                },
                {
                  id: 'STANDARD',
                  title: '2. STANDARD SCAN',
                  desc: 'Passive + scoped crawl, ZAP baseline, Nuclei safe templates & API discovery.',
                  locked: assessmentType === 'PUBLIC_PASSIVE',
                },
                {
                  id: 'ADVANCED',
                  title: '3. ADVANCED SCAN',
                  desc: 'Standard + authenticated checks, IAM/JWT, and scoped service discovery.',
                  locked: assessmentType === 'PUBLIC_PASSIVE',
                },
              ] as const
            ).map((p) => (
              <button
                key={p.id}
                type="button"
                disabled={p.locked}
                onClick={() => setScanProfile(p.id)}
                className={`p-3.5 rounded-xl border text-left transition-all ${
                  scanProfile === p.id
                    ? 'border-[#46583E] bg-[#F3EFE7] font-semibold'
                    : 'border-[#E6E0D2] bg-[#F3EFE7]'
                } ${p.locked ? 'opacity-50 cursor-not-allowed' : ''}`}
              >
                <div className="font-bold flex items-center justify-between">
                  <span>{p.title}</span>
                  {p.locked && <Lock className="w-3.5 h-3.5 text-[#5C6670]" />}
                </div>
                <p className="text-[11px] text-[#5C6670] mt-1 font-normal">{p.desc}</p>
              </button>
            ))}
          </div>
        </div>

        {/* Option B Verification & Scope Panel */}
        {assessmentType === 'AUTHORIZED' && (
          <div className="clay-card-warm p-5 rounded-2xl border border-[#E6E0D2] space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-bold text-sm flex items-center space-x-2">
                <ShieldCheck className="w-4 h-4 text-[#46583E]" />
                <span>Domain Ownership Verification (Mandatory for Standard / Advanced)</span>
              </div>
              {challenge && (
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold ${
                    challenge.status === 'VERIFIED'
                      ? 'bg-emerald-100 text-emerald-800'
                      : challenge.status === 'FAILED'
                      ? 'bg-red-100 text-red-700'
                      : 'bg-amber-100 text-amber-800'
                  }`}
                >
                  {challenge.status}
                </span>
              )}
            </div>

            <div className="flex flex-wrap gap-2 items-center">
              <select
                aria-label="Ownership verification method"
                value={verMethod}
                onChange={(e) => setVerMethod(e.target.value as OwnershipVerificationMethod)}
                className="bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
              >
                <option value="DNS_TXT">DNS TXT Record</option>
                <option value="HTTP_WELL_KNOWN">HTTP .well-known File</option>
                <option value="GITHUB_INTEGRATION">Linked GitHub Integration</option>
                <option value="ADMIN_ATTESTATION">Security Admin Attestation</option>
              </select>
              <button type="button" onClick={handleIssueChallenge} className="btn-clay px-4 py-2 font-bold">
                1. Generate Challenge Token
              </button>
              {challenge && challenge.status !== 'VERIFIED' && (
                <button
                  type="button"
                  onClick={handleVerifyChallenge}
                  disabled={verifying}
                  className="btn-emerald px-4 py-2"
                >
                  {verifying ? 'Verifying...' : '2. Verify Ownership Now'}
                </button>
              )}
            </div>

            {challenge && (
              <div className="p-3 rounded-xl bg-white border border-[#E0D9CB] font-mono text-[11px] space-y-1">
                <div>Target: {challenge.verification_target}</div>
                <div>Token: {challenge.challenge_token}</div>
                {challenge.evidence_detail && <div className="text-[#46583E]">{challenge.evidence_detail}</div>}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-[#E6E0D2]">
              <div>
                <label htmlFor="ws-domains" className="block font-bold mb-1">
                  Allowed Domains / Subdomains
                </label>
                <input
                  id="ws-domains"
                  value={allowedDomainsRaw}
                  onChange={(e) => setAllowedDomainsRaw(e.target.value)}
                  placeholder="app.example.com"
                  className="w-full bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div>
                <label htmlFor="ws-inscope" className="block font-bold mb-1">
                  In-Scope Paths (comma-sep)
                </label>
                <input
                  id="ws-inscope"
                  value={inScopePathsRaw}
                  onChange={(e) => setInScopePathsRaw(e.target.value)}
                  placeholder="/,/api,/app"
                  className="w-full bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div>
                <label htmlFor="ws-excl" className="block font-bold mb-1">
                  Excluded Paths (comma-sep)
                </label>
                <input
                  id="ws-excl"
                  value={excludedPathsRaw}
                  onChange={(e) => setExcludedPathsRaw(e.target.value)}
                  className="w-full bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div>
                <label htmlFor="ws-rps" className="block font-bold mb-1">
                  Rate Limit (req/sec)
                </label>
                <input
                  id="ws-rps"
                  type="number"
                  step="0.5"
                  min={0.5}
                  max={10}
                  value={rateLimitRps}
                  onChange={(e) => setRateLimitRps(Number(e.target.value))}
                  className="w-full bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div>
                <label htmlFor="ws-pages" className="block font-bold mb-1">
                  Max Crawl Pages
                </label>
                <input
                  id="ws-pages"
                  type="number"
                  min={1}
                  max={30}
                  value={maxPages}
                  onChange={(e) => setMaxPages(Number(e.target.value))}
                  className="w-full bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div>
                <label htmlFor="ws-window" className="block font-bold mb-1">
                  Authorized Testing Window
                </label>
                <input
                  id="ws-window"
                  value={testingWindowNote}
                  onChange={(e) => setTestingWindowNote(e.target.value)}
                  placeholder="2026-12-06 02:00-04:00 UTC"
                  className="w-full bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div className="md:col-span-3">
                <label htmlFor="ws-creds" className="block font-bold mb-1">
                  Optional Test Bearer Token (encrypted at rest; never exposed in responses or reports)
                </label>
                <input
                  id="ws-creds"
                  type="password"
                  value={bearerTokenInput}
                  onChange={(e) => setBearerTokenInput(e.target.value)}
                  placeholder="Optional sandbox/test user bearer token..."
                  className="w-full bg-white border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
            </div>

            <label className="flex items-center space-x-2 text-xs font-semibold">
              <input
                type="checkbox"
                checked={declarationChecked}
                onChange={(e) => setDeclarationChecked(e.target.checked)}
              />
              <span>
                I confirm explicit written authorization to test the specified domain & scope within configured limits.
              </span>
            </label>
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

        <button
          type="submit"
          disabled={!canMutate || submitting}
          className="btn-emerald px-6 py-2.5 text-xs flex items-center space-x-2 disabled:opacity-60"
        >
          <Play className="w-4 h-4" />
          <span>{submitting ? 'Executing Website Assessment...' : 'Start Website Assessment'}</span>
        </button>
      </form>

      {/* Recent Website Assessments */}
      {assessments.length > 0 && (
        <div className="clay-card p-6 space-y-3">
          <h3 className="font-bold text-sm">Recent Website Security Assessments</h3>
          <div className="space-y-2">
            {assessments.map((a) => (
              <button
                key={a.id}
                type="button"
                onClick={() => handleSelectAssessment(a.id)}
                className={`w-full text-left p-3.5 rounded-xl border flex flex-wrap items-center justify-between gap-2 text-xs ${
                  activeDetail?.id === a.id
                    ? 'border-[#46583E] bg-[#F3EFE7]'
                    : 'border-[#E6E0D2] bg-[#F3EFE7]'
                }`}
              >
                <div>
                  <span className="font-bold text-[#1E252B]">{a.display_name}</span>
                  <span className="text-[#5C6670] ml-2 font-mono">{a.url}</span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="px-2 py-0.5 rounded-full bg-[#F2EFE7] text-[10px] font-bold">
                    {a.scan_profile} · {a.authorization_state}
                  </span>
                  <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold">
                    {a.scan_status}
                  </span>
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Detailed Report View (Phases 4, 5, 6, 7, 8) */}
      {activeDetail && (
        <div className="clay-card p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#EAE4D8] pb-4">
            <div>
              <div className="flex flex-wrap items-center gap-2 text-[10px] font-bold">
                <span className="px-2 py-0.5 rounded-full bg-[#46583E]/10 text-[#46583E]">
                  {activeDetail.assessment_type} · {activeDetail.scan_profile}
                </span>
                <span className="px-2 py-0.5 rounded-full bg-amber-100 text-amber-800">
                  {activeDetail.authorization_state}
                </span>
                <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800">
                  {activeDetail.scan_status}
                </span>
              </div>
              <h3 className="font-serif-luxury text-xl font-bold mt-2">
                {activeDetail.display_name} — {activeDetail.canonical_origin}
              </h3>
            </div>
            <div className="flex flex-wrap gap-2">
              {canMutate && activeDetail.scan_status === 'RUNNING' && (
                <button
                  type="button"
                  onClick={() => handleKillSwitch(activeDetail.id)}
                  className="btn-clay px-3 py-1.5 text-xs font-bold text-red-700 flex items-center space-x-1"
                >
                  <StopCircle className="w-3.5 h-3.5" />
                  <span>Emergency Kill Switch</span>
                </button>
              )}
              {canMutate && (
                <button
                  type="button"
                  onClick={() => handleReassess(activeDetail.id)}
                  disabled={submitting}
                  className="btn-clay px-3 py-1.5 text-xs font-bold flex items-center space-x-1"
                >
                  <CheckCircle className="w-3.5 h-3.5 text-[#46583E]" />
                  <span>Re-assess & Verify Fixes</span>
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

          {/* Posture Summary Metrics */}
          {activeDetail.posture_summary_json && (
            <div className="grid grid-cols-2 sm:grid-cols-6 gap-3 text-center text-xs">
              <div className="clay-card-warm p-3 rounded-xl">
                <div className="text-[10px] font-bold uppercase text-[#5C6670]">Overall Risk</div>
                <div className="text-xl font-extrabold text-[#1E252B] mt-1">
                  {Number(activeDetail.posture_summary_json.overall_risk_score || 0).toFixed(1)}
                </div>
              </div>
              {(['critical', 'high', 'medium', 'low', 'info'] as const).map((k) => (
                <div key={k} className="clay-card-warm p-3 rounded-xl">
                  <div className="text-[10px] font-bold uppercase text-[#5C6670]">{k}</div>
                  <div className="text-xl font-extrabold text-[#1E252B] mt-1">
                    {activeDetail.posture_summary_json?.[k] ?? 0}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Scanner Execution Logs */}
          {activeDetail.executions.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-bold">Scanner Execution Telemetry</div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                {activeDetail.executions.map((ex) => (
                  <div key={ex.id} className="p-3 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] space-y-1">
                    <div className="flex items-center justify-between font-bold">
                      <span>
                        {ex.scanner_name} ({ex.scanner_version})
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] ${
                          ex.status === 'SUCCESS'
                            ? 'bg-emerald-100 text-emerald-800'
                            : ex.status === 'SKIPPED'
                            ? 'bg-amber-100 text-amber-800'
                            : 'bg-red-100 text-red-700'
                        }`}
                      >
                        {ex.status} · {ex.execution_time_seconds}s
                      </span>
                    </div>
                    {ex.error_log && <p className="text-[11px] text-[#5C6670]">{ex.error_log}</p>}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 16-Category OWASP Matrix */}
          {activeDetail.category_matrix_json && (
            <div className="space-y-2">
              <div className="text-xs font-bold">16-Category OWASP Website Security Classification Matrix</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-xs">
                {activeDetail.category_matrix_json.map((cat) => (
                  <div key={cat.category} className="p-3 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8]">
                    <div className="font-bold text-[#1E252B]">{cat.category}</div>
                    <div className="flex items-center justify-between mt-1">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          cat.status === 'CONFIRMED'
                            ? 'bg-red-100 text-red-700'
                            : cat.status === 'POTENTIAL'
                            ? 'bg-amber-100 text-amber-800'
                            : cat.status === 'NOT_TESTED'
                            ? 'bg-gray-200 text-gray-700'
                            : 'bg-emerald-100 text-emerald-800'
                        }`}
                      >
                        {cat.status}
                      </span>
                      <span className="text-[11px] text-[#5C6670]">{cat.findings_count} findings</span>
                    </div>
                    <p className="text-[10px] text-[#5C6670] mt-1">{cat.reason}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Findings List */}
          <div className="space-y-2">
            <div className="text-xs font-bold">Evidence-Backed Findings ({activeDetail.findings.length})</div>
            {activeDetail.findings.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => onSelectFinding(f)}
                className="w-full text-left p-4 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] hover:border-[#46583E] flex items-center justify-between gap-3 text-xs"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="px-2 py-0.5 rounded-full bg-red-100 text-red-700 text-[10px] font-bold">
                      {f.internal_risk_level} ({f.internal_risk_score.toFixed(0)})
                    </span>
                    <span className="px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 text-[10px] font-bold">
                      {f.validation_status || 'DETECTED'} · {f.detection_method || 'RULE'}
                    </span>
                    <span className="font-mono text-[10px] text-[#5C6670]">
                      {f.cwe_id || f.scanner_rule_id}
                    </span>
                  </div>
                  <div className="font-bold text-sm mt-1">{f.title}</div>
                  <div className="text-[11px] text-[#5C6670] mt-0.5">
                    {f.affected_url || activeDetail.url} · Confidence: {f.confidence || 'MEDIUM'}
                  </div>
                </div>
                <Eye className="w-4 h-4 text-[#46583E] shrink-0" />
              </button>
            ))}
            {activeDetail.findings.length === 0 && (
              <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center space-x-2">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>No weaknesses detected by executed checks. See coverage boundaries above.</span>
              </div>
            )}
          </div>

          {/* Limitations */}
          {activeDetail.coverage_json?.limitations && (
            <div className="p-4 rounded-xl bg-amber-50 border border-amber-200 text-[11px] text-amber-900 space-y-1">
              <div className="font-bold flex items-center space-x-1">
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Assessment Coverage & Limitations</span>
              </div>
              {activeDetail.coverage_json.limitations.map((lim, i) => (
                <div key={i}>• {lim}</div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
