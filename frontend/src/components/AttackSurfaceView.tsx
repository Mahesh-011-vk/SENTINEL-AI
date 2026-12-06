'use client';

import React, { useState, useEffect } from 'react';
import {
  Radar,
  Cpu,
  Bot,
  Gauge,
  RefreshCw,
  GitBranch,
  Search,
  ShieldAlert,
  ExternalLink,
} from 'lucide-react';
import {
  apiClient,
  Asset,
  AssetComponent,
  Finding,
  FindingRelationship,
  VulnerabilityIntel,
} from '@/lib/api';

interface AttackSurfaceViewProps {
  projectId: string;
  assets: Asset[];
  findings: Finding[];
  initialSubTab?: 'surface' | 'inventory' | 'ai-security' | 'risk-intel';
  onSelectFinding: (f: Finding) => void;
  onRefreshProject: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function AttackSurfaceView({
  projectId,
  assets,
  findings,
  initialSubTab = 'surface',
  onSelectFinding,
  onRefreshProject,
  onToast,
}: AttackSurfaceViewProps) {
  const [subTab, setSubTab] = useState<'surface' | 'inventory' | 'ai-security' | 'risk-intel'>(initialSubTab);
  const [selectedAssetId, setSelectedAssetId] = useState<string>('ALL');
  const [components, setComponents] = useState<AssetComponent[]>([]);
  const [relationships, setRelationships] = useState<FindingRelationship[]>([]);
  const [discovering, setDiscovering] = useState(false);
  const [correlating, setCorrelating] = useState(false);
  const [enriching, setEnriching] = useState(false);
  const [recalculatingId, setRecalculatingId] = useState<string | null>(null);
  const [cveQuery, setCveQuery] = useState('CVE-2023-32681');
  const [cveIntel, setCveIntel] = useState<VulnerabilityIntel | null>(null);
  const [loadingIntel, setLoadingIntel] = useState(false);

  const activeAssetId =
    selectedAssetId === 'ALL'
      ? 'ALL'
      : assets.some((a) => a.id === selectedAssetId)
      ? selectedAssetId
      : 'ALL';

  useEffect(() => {
    let mounted = true;
    const compPromise =
      activeAssetId === 'ALL'
        ? apiClient.getProjectComponents(projectId)
        : apiClient.getAssetComponents(activeAssetId);

    compPromise
      .then((rows) => {
        if (mounted) setComponents(rows);
      })
      .catch(() => {
        if (mounted) setComponents([]);
      });
    return () => {
      mounted = false;
    };
  }, [projectId, activeAssetId]);

  useEffect(() => {
    let mounted = true;
    apiClient
      .getProjectRelationships(projectId)
      .then((edges) => {
        if (mounted) setRelationships(edges);
      })
      .catch(() => {});
    return () => {
      mounted = false;
    };
  }, [projectId]);

  const handleDiscover = async () => {
    const targetId = activeAssetId === 'ALL' ? assets[0]?.id : activeAssetId;
    if (!targetId) return;
    setDiscovering(true);
    try {
      const discovered = await apiClient.discoverAsset(targetId);
      if (activeAssetId === 'ALL') {
        const allComps = await apiClient.getProjectComponents(projectId);
        setComponents(allComps);
      } else {
        setComponents(discovered);
      }
      onToast(`Discovery completed: ${discovered.length} technology component(s) mapped.`);
    } catch (err: unknown) {
      onToast(`Discovery failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setDiscovering(false);
    }
  };

  const handleCorrelate = async () => {
    setCorrelating(true);
    try {
      const edges = await apiClient.correlateProject(projectId);
      setRelationships(edges);
      onToast(`Attack-surface correlation mapped ${edges.length} relationship edges.`);
    } catch (err: unknown) {
      onToast(`Correlation failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setCorrelating(false);
    }
  };

  const handleEnrichIntel = async () => {
    setEnriching(true);
    try {
      const res = await apiClient.enrichThreatIntel(projectId, true);
      await onRefreshProject();
      onToast(`Threat intelligence enriched: ${res.findings_enriched ?? 0} finding(s) updated.`);
    } catch (err: unknown) {
      onToast(`Threat intel enrichment failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setEnriching(false);
    }
  };

  const handleCveLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cveQuery.trim()) return;
    setLoadingIntel(true);
    try {
      const data = await apiClient.getCveIntel(cveQuery.trim(), true);
      setCveIntel(data);
    } catch (err: unknown) {
      setCveIntel(null);
      onToast(err instanceof Error ? err.message : 'CVE record not found locally or via OSV/KEV/EPSS');
    } finally {
      setLoadingIntel(false);
    }
  };

  const handleRecalculateRisk = async (findingId: string) => {
    setRecalculatingId(findingId);
    try {
      await apiClient.recalculateRisk(findingId);
      await onRefreshProject();
      onToast('Deterministic Risk Engine v1.1 recalculated finding score.');
    } catch (err: unknown) {
      onToast(`Recalculation failed: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setRecalculatingId(null);
    }
  };

  const exposedAssets = assets.filter((a) => a.exposure === 'INTERNET_FACING');
  const aiFindings = findings.filter(
    (f) =>
      f.scanner_name === 'AI_SECURITY' ||
      f.scanner_rule_id.startsWith('ai.') ||
      f.title.toLowerCase().includes('llm') ||
      f.title.toLowerCase().includes('prompt')
  );
  const aiComponents = components.filter((c) => c.component_type === 'AI_SDK');

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-serif-luxury text-2xl font-bold text-[#1E252B]">
            Security Intelligence & Attack Surface
          </h2>
          <p className="text-xs text-[#5C6670] mt-1">
            Application discovery, attack-path correlation, OWASP LLM guardrails, and KEV/EPSS risk intelligence.
          </p>
        </div>
        <div role="tablist" aria-label="Intelligence views" className="flex flex-wrap gap-1.5 bg-[#8D7D6E] p-1.5 rounded-full shadow-inner">
          {(
            [
              { id: 'surface', label: 'Attack Surface', icon: Radar },
              { id: 'inventory', label: 'Tech Inventory', icon: Cpu },
              { id: 'ai-security', label: 'AI / LLM Security', icon: Bot },
              { id: 'risk-intel', label: 'Risk & Threat Intel', icon: Gauge },
            ] as const
          ).map((t) => {
            const Icon = t.icon;
            const active = subTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setSubTab(t.id)}
                className={`px-3.5 py-1.5 rounded-full text-xs font-semibold flex items-center space-x-1.5 transition-all ${
                  active ? 'glass-tab-active' : 'glass-tab'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {subTab === 'surface' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="clay-card p-5">
              <div className="text-xs font-bold uppercase tracking-wider text-[#5C6670]">
                Internet-Facing Assets
              </div>
              <div className="text-3xl font-extrabold text-[#1E252B] mt-2">{exposedAssets.length}</div>
              <p className="text-[11px] text-[#5C6670] mt-1">Out of {assets.length} registered targets</p>
            </div>
            <div className="clay-card p-5">
              <div className="text-xs font-bold uppercase tracking-wider text-[#5C6670]">
                Correlated Attack Chains
              </div>
              <div className="text-3xl font-extrabold text-[#46583E] mt-2">{relationships.length}</div>
              <p className="text-[11px] text-[#5C6670] mt-1">Multi-finding exposure edges mapped</p>
            </div>
            <div className="clay-card p-5 flex flex-col justify-between">
              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-[#5C6670]">
                  Correlation Graph Engine
                </div>
                <p className="text-[11px] text-[#5C6670] mt-1">
                  Detect shared-asset pivot chains across SAST, Secrets, IaC, and API findings.
                </p>
              </div>
              <button
                type="button"
                onClick={handleCorrelate}
                disabled={correlating}
                className="btn-emerald px-4 py-2 text-xs mt-3 flex items-center justify-center space-x-1.5"
              >
                <GitBranch className={`w-3.5 h-3.5 ${correlating ? 'animate-spin' : ''}`} />
                <span>{correlating ? 'Mapping Attack Paths...' : 'Run Attack-Path Correlation'}</span>
              </button>
            </div>
          </div>

          <div className="clay-card p-6 space-y-4">
            <h3 className="font-bold text-sm text-[#1E252B]">Exposed Entry Points & Target Topology</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#EAE4D8] text-[11px] font-bold uppercase tracking-wider text-[#5C6670]">
                    <th scope="col" className="py-2.5 pr-4">Asset</th>
                    <th scope="col" className="py-2.5 pr-4">Type</th>
                    <th scope="col" className="py-2.5 pr-4">Exposure</th>
                    <th scope="col" className="py-2.5 pr-4">Criticality</th>
                    <th scope="col" className="py-2.5">Locator</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0ECE2] text-xs">
                  {assets.map((a) => (
                    <tr key={a.id}>
                      <td className="py-3 pr-4 font-bold text-[#1E252B]">{a.name}</td>
                      <td className="py-3 pr-4">{a.asset_type}</td>
                      <td className="py-3 pr-4">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            a.exposure === 'INTERNET_FACING'
                              ? 'bg-red-100 text-red-700'
                              : 'bg-emerald-100 text-emerald-800'
                          }`}
                        >
                          {a.exposure}
                        </span>
                      </td>
                      <td className="py-3 pr-4 font-semibold">{a.business_criticality}</td>
                      <td className="py-3 font-mono text-[11px] text-[#5C6670] truncate max-w-xs">
                        {a.target_locator}
                      </td>
                    </tr>
                  ))}
                  {assets.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-[#5C6670]">
                        No assets registered yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="clay-card p-6 space-y-4">
            <h3 className="font-bold text-sm text-[#1E252B]">Correlated Finding Relationships</h3>
            {relationships.length === 0 ? (
              <p className="text-xs text-[#5C6670]">
                Click &quot;Run Attack-Path Correlation&quot; to compute chained exposure paths across active findings.
              </p>
            ) : (
              <div className="space-y-3">
                {relationships.map((rel) => (
                  <div
                    key={rel.id}
                    className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] flex items-center justify-between gap-4"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center space-x-2">
                        <span className="px-2 py-0.5 rounded-full bg-[#46583E]/10 text-[#46583E] text-[10px] font-bold">
                          {rel.relationship_type}
                        </span>
                        <span className="text-[11px] font-bold text-[#8F3B2F]">
                          Confidence {(rel.confidence * 100).toFixed(0)}%
                        </span>
                      </div>
                      <p className="text-xs text-[#1E252B] font-medium">{rel.rationale}</p>
                      <p className="text-[11px] font-mono text-[#5C6670]">
                        {rel.source_finding_id.slice(0, 8)} → {rel.target_finding_id.slice(0, 8)}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {subTab === 'inventory' && (
        <div className="clay-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center space-x-3">
              <label htmlFor="discover-asset-select" className="text-xs font-bold text-[#3D4650]">
                Target Asset:
              </label>
              <select
                id="discover-asset-select"
                value={activeAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs text-[#1E252B]"
              >
                <option value="ALL">All Inspected Targets (Project-Wide)</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.asset_type})
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              onClick={handleDiscover}
              disabled={assets.length === 0 || discovering}
              className="btn-emerald px-4 py-2 text-xs flex items-center space-x-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${discovering ? 'animate-spin' : ''}`} />
              <span>{discovering ? 'Discovering Stack...' : 'Refresh Technology Discovery'}</span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#EAE4D8] text-[11px] font-bold uppercase tracking-wider text-[#5C6670]">
                  <th scope="col" className="py-2.5 pr-4">Component</th>
                  <th scope="col" className="py-2.5 pr-4">Type</th>
                  <th scope="col" className="py-2.5 pr-4">Version</th>
                  <th scope="col" className="py-2.5 pr-4">Ecosystem</th>
                  <th scope="col" className="py-2.5 pr-4">PURL</th>
                  <th scope="col" className="py-2.5">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0ECE2] text-xs">
                {components.map((c) => (
                  <tr key={c.id}>
                    <td className="py-3 pr-4 font-bold text-[#1E252B]">{c.name}</td>
                    <td className="py-3 pr-4">
                      <span className="px-2 py-0.5 rounded-full bg-[#F2EFE7] text-[10px] font-bold">
                        {c.component_type}
                      </span>
                    </td>
                    <td className="py-3 pr-4 font-mono">{c.version || '—'}</td>
                    <td className="py-3 pr-4">{c.ecosystem || '—'}</td>
                    <td className="py-3 pr-4 font-mono text-[11px] text-[#5C6670]">{c.purl || '—'}</td>
                    <td className="py-3 text-[#5C6670]">{c.source_file || c.discovery_mode}</td>
                  </tr>
                ))}
                {components.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-[#5C6670]">
                      No technology components indexed for this asset yet. Run Division 01 Discovery above.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'ai-security' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="clay-card p-5">
              <div className="text-xs font-bold uppercase text-[#5C6670]">AI / LLM Findings</div>
              <div className="text-3xl font-extrabold text-[#1E252B] mt-2">{aiFindings.length}</div>
              <p className="text-[11px] text-[#5C6670] mt-1">OWASP LLM Top 10 & Agentic Security checks</p>
            </div>
            <div className="clay-card p-5">
              <div className="text-xs font-bold uppercase text-[#5C6670]">Detected AI SDKs</div>
              <div className="text-3xl font-extrabold text-[#46583E] mt-2">{aiComponents.length}</div>
              <p className="text-[11px] text-[#5C6670] mt-1">OpenAI, Anthropic, LangChain, Gemini SDKs</p>
            </div>
            <div className="clay-card p-5">
              <div className="text-xs font-bold uppercase text-[#5C6670]">Coverage Domains</div>
              <p className="text-xs font-semibold text-[#1E252B] mt-2">
                LLM01 Prompt Injection · LLM02 Output Handling · LLM06 Excessive Agency · LLM08 RAG Isolation
              </p>
            </div>
          </div>

          <div className="clay-card p-6 space-y-3">
            <h3 className="font-bold text-sm text-[#1E252B]">Division 09 AI & Agent Security Findings</h3>
            {aiFindings.length === 0 ? (
              <p className="text-xs text-[#5C6670]">
                No AI/LLM security findings reported for this project yet. Trigger a SAST or FULL scan on repositories containing LLM integrations.
              </p>
            ) : (
              <div className="space-y-3">
                {aiFindings.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => onSelectFinding(f)}
                    className="w-full text-left clay-card-warm p-4 rounded-xl border border-[#E6E0D2] hover:border-[#46583E] transition-colors flex items-center justify-between"
                  >
                    <div>
                      <div className="flex items-center space-x-2">
                        <span className="px-2 py-0.5 rounded-full bg-red-100 text-red-700 text-[10px] font-bold">
                          {f.internal_risk_level}
                        </span>
                        <span className="font-mono text-[11px] text-[#5C6670]">{f.scanner_rule_id}</span>
                      </div>
                      <div className="font-bold text-sm text-[#1E252B] mt-1">{f.title}</div>
                    </div>
                    <ShieldAlert className="w-5 h-5 text-[#8F3B2F]" />
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {subTab === 'risk-intel' && (
        <div className="space-y-6">
          <div className="clay-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="font-bold text-sm text-[#1E252B]">
                  Division 10 Threat Intelligence (CVE / CISA KEV / EPSS)
                </h3>
                <p className="text-xs text-[#5C6670] mt-0.5">
                  Enrich project findings with authoritative vulnerability metadata without fabricated exploit claims.
                </p>
              </div>
              <button
                type="button"
                onClick={handleEnrichIntel}
                disabled={enriching}
                className="btn-emerald px-4 py-2 text-xs flex items-center space-x-1.5"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${enriching ? 'animate-spin' : ''}`} />
                <span>{enriching ? 'Enriching Findings...' : 'Enrich Project Threat Intel'}</span>
              </button>
            </div>

            <form onSubmit={handleCveLookup} className="flex flex-wrap gap-2">
              <input
                type="text"
                value={cveQuery}
                onChange={(e) => setCveQuery(e.target.value)}
                placeholder="CVE-2023-32681"
                aria-label="CVE identifier lookup"
                className="flex-1 min-w-[220px] bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3.5 py-2 text-xs text-[#1E252B]"
              />
              <button type="submit" disabled={loadingIntel} className="btn-clay px-4 py-2 text-xs font-bold flex items-center space-x-1.5">
                <Search className="w-3.5 h-3.5" />
                <span>{loadingIntel ? 'Querying KEV/EPSS/OSV...' : 'Lookup Live CVE Intel'}</span>
              </button>
            </form>

            {cveIntel && (
              <div className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                <div>
                  <div className="text-[10px] font-bold uppercase text-[#5C6670]">CVE ID</div>
                  <div className="font-bold text-[#1E252B]">{cveIntel.cve_id}</div>
                </div>
                <div>
                  <div className="text-[10px] font-bold uppercase text-[#5C6670]">CVSS v3 / EPSS</div>
                  <div className="font-bold text-[#1E252B]">
                    {cveIntel.cvss_v3_score ?? 'N/A'} /{' '}
                    {cveIntel.epss_score != null ? `${(cveIntel.epss_score * 100).toFixed(1)}%` : 'N/A'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-bold uppercase text-[#5C6670]">CISA KEV</div>
                  <div className={`font-bold ${cveIntel.is_kev ? 'text-red-700' : 'text-emerald-700'}`}>
                    {cveIntel.is_kev ? `ACTIVE KEV (${cveIntel.kev_date_added || 'Yes'})` : 'Not in KEV'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-bold uppercase text-[#5C6670]">Provenance</div>
                  <div className="font-semibold flex items-center space-x-1">
                    <span>{cveIntel.source_name}</span>
                    {cveIntel.source_url && (
                      <a href={cveIntel.source_url} target="_blank" rel="noreferrer" className="text-[#46583E]">
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="clay-card p-6 space-y-3">
            <h3 className="font-bold text-sm text-[#1E252B]">Deterministic Risk Engine v1.1 Scoring Matrix</h3>
            <div className="space-y-2">
              {findings.slice(0, 12).map((f) => (
                <div
                  key={f.id}
                  className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] text-xs"
                >
                  <div>
                    <div className="font-bold text-[#1E252B]">{f.title}</div>
                    <div className="text-[11px] text-[#5C6670] mt-0.5">
                      Score: <strong className="text-[#46583E]">{f.internal_risk_score.toFixed(1)}</strong> (
                      {f.internal_risk_level}) · {f.risk_rationale || 'Contextually scored'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleRecalculateRisk(f.id)}
                    disabled={recalculatingId === f.id}
                    className="btn-clay px-3 py-1.5 text-[11px] font-bold"
                  >
                    {recalculatingId === f.id ? 'Scoring...' : 'Recalculate'}
                  </button>
                </div>
              ))}
              {findings.length === 0 && (
                <p className="text-xs text-[#5C6670]">No findings scored yet.</p>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
