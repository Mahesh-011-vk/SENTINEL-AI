'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Wrench, CheckSquare, Check, X, ShieldCheck, RefreshCw, Sparkles } from 'lucide-react';
import {
  apiClient,
  Asset,
  Finding,
  RemediationRecord,
  User,
  VerificationResult,
} from '@/lib/api';

interface RemediationWorkspaceProps {
  projectId: string;
  currentUser: User;
  assets?: Asset[];
  findings: Finding[];
  onRefreshProject: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function RemediationWorkspace({
  projectId,
  currentUser,
  assets = [],
  findings,
  onRefreshProject,
  onToast,
}: RemediationWorkspaceProps) {
  const [remediations, setRemediations] = useState<RemediationRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState(findings[0]?.id || '');
  const [patchText, setPatchText] = useState('');
  const [notesText, setNotesText] = useState('');
  const [workspacePath, setWorkspacePath] = useState(() => {
    const repoAsset = assets.find((a) => a.asset_type === 'REPOSITORY');
    return repoAsset?.target_locator || '';
  });
  const [draftingAi, setDraftingAi] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [lastVerification, setLastVerification] = useState<VerificationResult | null>(null);

  const canApprove = currentUser.role === 'SECURITY_ADMIN' || currentUser.role === 'SUPERADMIN';
  const canMutate = currentUser.role !== 'AUDITOR';
  const activeFindingId = findings.some((f) => f.id === selectedFindingId) ? selectedFindingId : (findings[0]?.id || '');

  const loadRemediations = useCallback(async () => {
    setLoading(true);
    try {
      const rows = await apiClient.getProjectRemediations(projectId);
      setRemediations(rows);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed loading remediations');
    } finally {
      setLoading(false);
    }
  }, [projectId, onToast]);

  useEffect(() => {
    let mounted = true;
    apiClient
      .getProjectRemediations(projectId)
      .then((rows) => {
        if (mounted) setRemediations(rows);
      })
      .catch((err: unknown) => {
        if (mounted) onToast(err instanceof Error ? err.message : 'Failed loading remediations');
      });
    return () => {
      mounted = false;
    };
  }, [projectId, onToast]);

  const handlePropose = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeFindingId) return;
    setSubmitting(true);
    try {
      await apiClient.createRemediation(activeFindingId, {
        finding_id: activeFindingId,
        assigned_to_id: currentUser.id,
        proposed_patch: patchText || undefined,
        remediation_notes: notesText || undefined,
      });
      setPatchText('');
      setNotesText('');
      await Promise.all([loadRemediations(), onRefreshProject()]);
      onToast('Remediation proposal created and queued for Security Admin review.');
    } catch (err: unknown) {
      onToast(`Failed proposing remediation: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setSubmitting(false);
    }
  };

  const handleReview = async (remId: string, decision: 'APPROVED' | 'REJECTED') => {
    try {
      await apiClient.reviewRemediation(
        remId,
        decision,
        decision === 'APPROVED' ? 'Approved via Remediation Workspace' : 'Rejected: requires changes'
      );
      await loadRemediations();
      onToast(`Patch marked as ${decision}.`);
    } catch (err: unknown) {
      onToast(`Review failed: ${err instanceof Error ? err.message : 'Error'}`);
    }
  };

  const handleDraftWithAi = async () => {
    if (!activeFindingId) return;
    setDraftingAi(true);
    try {
      const advice = await apiClient.getAIExplanation(activeFindingId);
      setNotesText(advice.remediation_guidance || advice.summary);
      if (advice.illustrative_patch_diff) {
        setPatchText(advice.illustrative_patch_diff);
      }
      onToast('Drafted remediation guidance & patch diff from SentinelAI advisory.');
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed drafting AI guidance');
    } finally {
      setDraftingAi(false);
    }
  };

  const handleSandboxVerify = async (remId: string) => {
    const matchingFinding = findingById.get(remediations.find((r) => r.id === remId)?.finding_id || '');
    const matchingAsset = matchingFinding ? assets.find((a) => a.id === matchingFinding.asset_id) : undefined;
    const effectivePath = workspacePath.trim() || matchingAsset?.target_locator || '';
    if (!effectivePath) {
      onToast('Select a repository asset or enter a local directory / GitHub URL for sandbox verification.');
      return;
    }
    setVerifyingId(remId);
    try {
      const result = await apiClient.applyAndVerifyRemediation(remId, effectivePath);
      setLastVerification(result);
      await onRefreshProject();
      onToast(`Sandbox verification outcome: ${result.outcome}`);
    } catch (err: unknown) {
      onToast(`Sandbox verify failed: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setVerifyingId(null);
    }
  };

  const findingById = new Map(findings.map((f) => [f.id, f]));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-serif-luxury text-2xl font-bold text-[#1E252B]">
            Remediation & Sandbox Fix Verification
          </h2>
          <p className="text-xs text-[#5C6670] mt-1">
            Human-in-the-loop patch approval workflow and isolated sandbox re-verification.
          </p>
        </div>
        <button
          type="button"
          onClick={loadRemediations}
          disabled={loading}
          className="btn-clay px-4 py-2 text-xs font-bold flex items-center space-x-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Queue</span>
        </button>
      </div>

      {canMutate && (
        <form onSubmit={handlePropose} className="clay-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center space-x-2">
              <Wrench className="w-4 h-4 text-[#46583E]" />
              <h3 className="font-bold text-sm text-[#1E252B]">Propose Remediation Patch</h3>
            </div>
            <button
              type="button"
              onClick={handleDraftWithAi}
              disabled={!activeFindingId || draftingAi}
              className="btn-clay px-3 py-1.5 text-xs font-bold flex items-center space-x-1.5"
            >
              <Sparkles className="w-3.5 h-3.5 text-[#8F3B2F]" />
              <span>{draftingAi ? 'Drafting...' : 'Auto-Draft Fix & Diff'}</span>
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="rem-finding" className="block text-xs font-bold text-[#3D4650] mb-1">
                Target Finding
              </label>
              <select
                id="rem-finding"
                value={activeFindingId}
                onChange={(e) => setSelectedFindingId(e.target.value)}
                className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs text-[#1E252B]"
              >
                {findings.map((f) => (
                  <option key={f.id} value={f.id}>
                    [{f.internal_risk_level}] {f.title}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="rem-notes" className="block text-xs font-bold text-[#3D4650] mb-1">
                Engineering Notes
              </label>
              <input
                id="rem-notes"
                type="text"
                value={notesText}
                onChange={(e) => setNotesText(e.target.value)}
                placeholder="Parameterized query / upgraded dependency..."
                className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs text-[#1E252B]"
              />
            </div>
          </div>

          <div>
            <label htmlFor="rem-diff" className="block text-xs font-bold text-[#3D4650] mb-1">
              Unified Diff Patch (Optional)
            </label>
            <textarea
              id="rem-diff"
              rows={4}
              value={patchText}
              onChange={(e) => setPatchText(e.target.value)}
              placeholder={'--- a/app.py\n+++ b/app.py\n@@ -10 +10 @@\n-old_code\n+new_safe_code'}
              className="w-full font-mono bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs text-[#1E252B]"
            />
          </div>

          <button
            type="submit"
            disabled={!activeFindingId || submitting}
            className="btn-emerald px-5 py-2 text-xs disabled:opacity-60"
          >
            {submitting ? 'Submitting Proposal...' : 'Submit Patch Proposal'}
          </button>
        </form>
      )}

      <div className="clay-card p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center space-x-2">
            <CheckSquare className="w-4 h-4 text-[#46583E]" />
            <h3 className="font-bold text-sm text-[#1E252B]">
              Remediation Approval & Verification Queue ({remediations.length})
            </h3>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              list="sandbox-workspace-presets"
              value={workspacePath}
              onChange={(e) => setWorkspacePath(e.target.value)}
              placeholder="GitHub Repo URL or local workspace folder..."
              aria-label="Authorized workspace path"
              className="w-full md:w-96 bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-1.5 text-xs text-[#1E252B]"
            />
            <datalist id="sandbox-workspace-presets">
              {assets
                .filter((a) => a.asset_type === 'REPOSITORY')
                .map((a) => (
                  <option key={a.id} value={a.target_locator}>
                    {a.name}
                  </option>
                ))}
            </datalist>
          </div>
        </div>

        {lastVerification && (
          <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-xs space-y-1">
            <div className="font-bold text-emerald-900">
              Latest Sandbox Result: {lastVerification.outcome} ({lastVerification.new_finding_status})
            </div>
            <p className="text-emerald-800">{lastVerification.comparison_notes}</p>
          </div>
        )}

        <div className="space-y-3">
          {remediations.map((rem) => {
            const f = findingById.get(rem.finding_id);
            return (
              <div
                key={rem.id}
                className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center space-x-2">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          rem.patch_review_status === 'APPROVED'
                            ? 'bg-emerald-100 text-emerald-800'
                            : rem.patch_review_status === 'REJECTED'
                            ? 'bg-red-100 text-red-700'
                            : 'bg-amber-100 text-amber-800'
                        }`}
                      >
                        {rem.patch_review_status}
                      </span>
                      <span className="font-bold text-xs text-[#1E252B]">
                        {f ? f.title : `Finding ${rem.finding_id.slice(0, 8)}`}
                      </span>
                    </div>
                    {rem.remediation_notes && (
                      <p className="text-xs text-[#5C6670] mt-1">{rem.remediation_notes}</p>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {canApprove && rem.patch_review_status === 'PROPOSED' && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleReview(rem.id, 'APPROVED')}
                          className="btn-emerald px-3 py-1.5 text-[11px] flex items-center space-x-1"
                        >
                          <Check className="w-3 h-3" />
                          <span>Approve</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleReview(rem.id, 'REJECTED')}
                          className="btn-clay px-3 py-1.5 text-[11px] font-bold text-red-700 flex items-center space-x-1"
                        >
                          <X className="w-3 h-3" />
                          <span>Reject</span>
                        </button>
                      </>
                    )}
                    {canMutate && rem.patch_review_status === 'APPROVED' && (
                      <button
                        type="button"
                        onClick={() => handleSandboxVerify(rem.id)}
                        disabled={verifyingId === rem.id}
                        className="btn-emerald px-3 py-1.5 text-[11px] flex items-center space-x-1"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>
                          {verifyingId === rem.id ? 'Verifying in Sandbox...' : 'Apply & Verify in Sandbox'}
                        </span>
                      </button>
                    )}
                  </div>
                </div>

                {rem.proposed_patch && (
                  <pre className="p-3 rounded-xl bg-[#1E252B] text-[#E6E0D2] text-[11px] font-mono overflow-x-auto">
                    {rem.proposed_patch}
                  </pre>
                )}
              </div>
            );
          })}
          {remediations.length === 0 && (
            <p className="text-xs text-[#5C6670]">
              No remediations proposed yet for this project.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
