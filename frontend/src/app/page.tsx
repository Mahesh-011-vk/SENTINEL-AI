'use client';

import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Shield,
  AlertTriangle,
  Bug,
  Terminal,
  Cpu,
  FileText,
  CheckCircle,
  RefreshCw,
  Key,
  Layers,
  Eye,
  Download,
  LogOut,
  Lock,
  Play,
  Sparkles,
  ShieldCheck,
  Plus,
  X,
  Home as HomeIcon,
  Search,
  Bell,
  Target,
  Zap,
  Sliders,
  Check,
  FileCode,
  CheckSquare,
  Radar,
  Bot,
  Gauge,
  Wrench,
  Activity,
  Building2,
  Upload,
  Globe,
} from 'lucide-react';
import {
  apiClient,
  IS_DEMO_MODE,
  User,
  Project,
  Asset,
  AssetType,
  Finding,
  FindingRelationship,
  ScanJob,
  AssessmentMode,
  AuditLog,
  AIExplanation,
  PolicyDefinition,
  PolicyEvaluationResult,
  VerificationResult,
  CycloneDXSbom,
  UniversalInspectionSummary,
} from '@/lib/api';
import { AuthScreen } from '@/components/AuthScreen';
import { AttackSurfaceView } from '@/components/AttackSurfaceView';
import { RemediationWorkspace } from '@/components/RemediationWorkspace';
import { ContinuousMonitoringView } from '@/components/ContinuousMonitoringView';
import { EnterpriseAdminView } from '@/components/EnterpriseAdminView';
import { WebsiteAssessmentView } from '@/components/WebsiteAssessmentView';
import { InspectAnythingView } from '@/components/InspectAnythingView';

type ConsoleTab =
  | 'inspect'
  | 'overview'
  | 'attack-surface'
  | 'tech-inventory'
  | 'assets'
  | 'wizard'
  | 'website-assessment'
  | 'scans'
  | 'findings'
  | 'ai-security'
  | 'risk-intel'
  | 'remediation'
  | 'policy'
  | 'monitoring'
  | 'org-admin'
  | 'audit';

export default function SentinelConsole() {
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [apiError, setApiError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ConsoleTab>('inspect');

  // Data State
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [inspections, setInspections] = useState<UniversalInspectionSummary[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);

  // Deep-link / Inspect Anything prefill state
  const [inspectInputPrefill, setInspectInputPrefill] = useState('');
  const [inspectOpenId, setInspectOpenId] = useState<string | undefined>(undefined);
  const [inspectKey, setInspectKey] = useState(0);

  // Search & Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Finding Detail Drawer
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [findingRelationships, setFindingRelationships] = useState<FindingRelationship[]>([]);
  const [aiExplanation, setAiExplanation] = useState<AIExplanation | null>(null);
  const [isAiLoading, setIsAiLoading] = useState(false);
  const [statusRationale, setStatusRationale] = useState('');
  const [isVerifyingFix, setIsVerifyingFix] = useState(false);
  const [verificationOutcome, setVerificationOutcome] = useState<VerificationResult | null>(null);

  // Assessment Wizard & Live Scan State
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [scanType, setScanType] = useState('FULL');
  const [assessmentMode, setAssessmentMode] = useState<AssessmentMode>('WHITE_BOX');
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [liveScan, setLiveScan] = useState<ScanJob | null>(null);

  // Policy, SBOM & Reporting State
  const [savedPolicies, setSavedPolicies] = useState<PolicyDefinition[]>([]);
  const [policyName, setPolicyName] = useState('Enterprise Release Gate');
  const [policyResult, setPolicyResult] = useState<PolicyEvaluationResult | null>(null);
  const [isEvaluatingPolicy, setIsEvaluatingPolicy] = useState(false);
  const [maxCritical, setMaxCritical] = useState<number>(0);
  const [maxHigh, setMaxHigh] = useState<number>(2);
  const [maxRiskScore, setMaxRiskScore] = useState<number>(60);
  const [allowSecrets, setAllowSecrets] = useState<boolean>(false);
  const [maxCvss, setMaxCvss] = useState<number>(8.5);
  const [enforceTls, setEnforceTls] = useState<boolean>(true);
  const [sbomData, setSbomData] = useState<CycloneDXSbom | null>(null);
  const [isGeneratingSbom, setIsGeneratingSbom] = useState(false);

  // Asset Registration & Authorization Modal
  const [showAddAssetModal, setShowAddAssetModal] = useState(false);
  const [newAssetName, setNewAssetName] = useState('');
  const [newAssetType, setNewAssetType] = useState<AssetType>('REPOSITORY');
  const [newAssetLocator, setNewAssetLocator] = useState('');
  const [newAssetEnvironment, setNewAssetEnvironment] = useState<'PRODUCTION' | 'STAGING' | 'DEVELOPMENT'>('PRODUCTION');
  const [newAssetCriticality, setNewAssetCriticality] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('HIGH');
  const [newAssetExposure, setNewAssetExposure] = useState<'INTERNET_FACING' | 'INTERNAL' | 'RESTRICTED'>('INTERNET_FACING');
  const [isSubmittingAsset, setIsSubmittingAsset] = useState(false);
  const [authModalAsset, setAuthModalAsset] = useState<Asset | null>(null);
  const [authScopeDesc, setAuthScopeDesc] = useState('Authorized production security assessment window');
  const [authAllowedDomains, setAuthAllowedDomains] = useState('');

  // Toast
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const showToast = useCallback((msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 4500);
  }, []);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const refreshProjectDetails = useCallback(
    async (projectId: string, userOverride?: User) => {
      try {
        const activeUser = userOverride || currentUser;
        const canViewAudit =
          activeUser?.role === 'SECURITY_ADMIN' ||
          activeUser?.role === 'AUDITOR' ||
          activeUser?.role === 'SUPERADMIN';

        const [ass, fnd, scns, pols, insps] = await Promise.all([
          apiClient.getAssets(projectId),
          apiClient.getFindings(projectId),
          apiClient.getScans(projectId),
          apiClient.getProjectPolicies(projectId).catch(() => []),
          apiClient.listInspections(projectId).catch(() => []),
        ]);
        setAssets(ass);
        setFindings(fnd);
        setScans(scns);
        setSavedPolicies(pols);
        setInspections(insps);

        if (ass.length > 0 && !ass.some((a) => a.id === selectedAssetId)) {
          setSelectedAssetId(ass[0].id);
        }

        const activeRunning = scns.find((s) => s.status === 'PENDING' || s.status === 'RUNNING') || null;
        if (activeRunning) setLiveScan(activeRunning);

        if (canViewAudit) {
          const logs = await apiClient.getAuditLogs().catch(() => []);
          setAuditLogs(logs);
        } else {
          setAuditLogs([]);
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Failed refreshing project data';
        setApiError(msg);
      }
    },
    [currentUser, selectedAssetId]
  );

  const loadProjectData = useCallback(
    async (userOverride?: User) => {
      try {
        const projs = await apiClient.getProjects();
        setProjects(projs);
        if (projs.length > 0) {
          const targetProj =
            selectedProject && projs.some((p) => p.id === selectedProject.id)
              ? selectedProject
              : projs[0];
          setSelectedProject(targetProj);
          await refreshProjectDetails(targetProj.id, userOverride);
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Failed loading projects';
        setApiError(msg);
        showToast(`Failed loading projects: ${msg}`);
      }
    },
    [selectedProject, refreshProjectDetails, showToast]
  );

  // Initial session check
  useEffect(() => {
    let active = true;
    (async () => {
      setAuthChecking(true);
      try {
        if (!IS_DEMO_MODE && !apiClient.getToken()) {
          if (active) setCurrentUser(null);
          return;
        }
        const user = await apiClient.getMe();
        if (!active) return;
        setCurrentUser(user);
        setApiError(null);
        await loadProjectData(user);
      } catch {
        apiClient.clearToken();
        if (active) setCurrentUser(null);
      } finally {
        if (active) setAuthChecking(false);
      }
    })();
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Poll live scan progress when a job is PENDING or RUNNING
  useEffect(() => {
    if (!liveScan || (liveScan.status !== 'PENDING' && liveScan.status !== 'RUNNING')) return;
    const timer = setInterval(async () => {
      try {
        const updated = await apiClient.getScanStatus(liveScan.id);
        setLiveScan(updated);
        if (updated.status !== 'PENDING' && updated.status !== 'RUNNING') {
          if (selectedProject) await refreshProjectDetails(selectedProject.id);
          showToast(`Assessment ${updated.id.slice(0, 8)} finished: ${updated.status}`);
        }
      } catch {
        // stop quietly
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [liveScan, selectedProject, refreshProjectDetails, showToast]);

  const handleLoginSubmit = async (email: string, password: string) => {
    setApiError(null);
    try {
      await apiClient.login(email, password);
      const user = await apiClient.getMe();
      setCurrentUser(user);
      showToast(`Signed in as ${user.full_name} (${user.role})`);
      await loadProjectData(user);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      setApiError(msg);
    }
  };

  const handleRegisterSubmit = async (payload: {
    email: string;
    password: string;
    full_name: string;
    tenant_name: string;
  }) => {
    setApiError(null);
    try {
      await apiClient.register(payload);
      await apiClient.login(payload.email, payload.password);
      const user = await apiClient.getMe();
      setCurrentUser(user);
      showToast(`Organization '${payload.tenant_name}' provisioned.`);
      await loadProjectData(user);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Registration failed';
      setApiError(msg);
    }
  };

  const handleLogout = async () => {
    await apiClient.logout();
    setCurrentUser(null);
    setProjects([]);
    setSelectedProject(null);
    setAssets([]);
    setFindings([]);
    setScans([]);
    setAuditLogs([]);
    showToast('Signed out securely.');
  };

  const openFindingDrawer = async (f: Finding) => {
    setSelectedFinding(f);
    setAiExplanation(null);
    setVerificationOutcome(null);
    try {
      const rels = await apiClient.getFindingRelationships(f.id);
      setFindingRelationships(rels);
    } catch {
      setFindingRelationships([]);
    }
  };

  const handleTriggerScan = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!selectedProject || !selectedAssetId) return;
    setIsScanning(true);
    try {
      const job = uploadFile
        ? await apiClient.uploadScanArchive(selectedProject.id, selectedAssetId, scanType, uploadFile)
        : await apiClient.triggerScan(selectedProject.id, selectedAssetId, scanType, assessmentMode, true);
      setLiveScan(job);
      setUploadFile(null);
      await refreshProjectDetails(selectedProject.id);
      setActiveTab('scans');
      showToast(`Assessment ${job.status}: ${job.scan_type} (${job.assessment_mode || assessmentMode})`);
    } catch (err: unknown) {
      showToast(`Assessment failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setIsScanning(false);
    }
  };

  const handleCancelScan = async (scanId: string) => {
    try {
      const updated = await apiClient.cancelScan(scanId);
      setLiveScan(updated);
      if (selectedProject) await refreshProjectDetails(selectedProject.id);
      showToast(`Scan ${scanId.slice(0, 8)} cancelled.`);
    } catch (err: unknown) {
      showToast(err instanceof Error ? err.message : 'Cannot cancel scan');
    }
  };

  const handleAddAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProject) return;
    setIsSubmittingAsset(true);
    try {
      await apiClient.createAsset(selectedProject.id, {
        name: newAssetName,
        asset_type: newAssetType,
        target_locator: newAssetLocator,
        environment: newAssetEnvironment,
        business_criticality: newAssetCriticality,
        exposure: newAssetExposure,
      });
      setShowAddAssetModal(false);
      setNewAssetName('');
      setNewAssetLocator('');
      await refreshProjectDetails(selectedProject.id);
      showToast(`Registered ${newAssetType} asset.`);
    } catch (err: unknown) {
      showToast(`Asset registration failed: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setIsSubmittingAsset(false);
    }
  };

  const handleAuthorizeAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authModalAsset) return;
    try {
      const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
      await apiClient.authorizeAsset(authModalAsset.id, {
        scope_description: authScopeDesc,
        allowed_domains: authAllowedDomains || authModalAsset.target_locator,
        expires_at: expires,
      });
      setAuthModalAsset(null);
      setAuthAllowedDomains('');
      showToast(`Authorized assessment scope recorded for ${authModalAsset.name}.`);
    } catch (err: unknown) {
      showToast(`Authorization failed: ${err instanceof Error ? err.message : 'Error'}`);
    }
  };

  const handleExplainAi = async (f: Finding) => {
    setIsAiLoading(true);
    try {
      const res = await apiClient.getAIExplanation(f.id);
      setAiExplanation(res);
    } catch (err: unknown) {
      showToast(`AI guidance unavailable: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setIsAiLoading(false);
    }
  };

  const openInspectWithTarget = useCallback((opts: { input?: string; inspectionId?: string }) => {
    setInspectInputPrefill(opts.input || '');
    setInspectOpenId(opts.inspectionId);
    setInspectKey((k) => k + 1);
    setActiveTab('inspect');
  }, []);

  const handleVerifyFix = async (f: Finding) => {
    const assetScan = [...scans]
      .filter((s) => s.asset_id === f.asset_id && s.status === 'COMPLETED')
      .sort((a, b) => new Date(b.completed_at || 0).getTime() - new Date(a.completed_at || 0).getTime())[0];
    if (!assetScan) {
      showToast('Re-inspect or run a new scan on this target first before clicking Verify Fix.');
      return;
    }
    setIsVerifyingFix(true);
    try {
      const result = await apiClient.verifyFindingFix(f.id, assetScan.id);
      setVerificationOutcome(result);
      if (selectedProject) await refreshProjectDetails(selectedProject.id);
      showToast(`Verification complete: ${result.outcome}`);
    } catch (err: unknown) {
      showToast(`Verification failed: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setIsVerifyingFix(false);
    }
  };

  const handleTriageFinding = async (findingId: string, newStatus: string) => {
    if (!statusRationale.trim()) {
      showToast('Provide a triage rationale for the immutable audit trail.');
      return;
    }
    try {
      const updated = await apiClient.updateFindingStatus(findingId, newStatus, statusRationale.trim());
      setSelectedFinding(updated);
      setStatusRationale('');
      if (selectedProject) await refreshProjectDetails(selectedProject.id);
      showToast(`Finding transitioned to ${newStatus}.`);
    } catch (err: unknown) {
      showToast(`Status update failed: ${err instanceof Error ? err.message : 'Error'}`);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProject) return;
    try {
      await apiClient.createProjectPolicy(selectedProject.id, {
        name: policyName.trim() || 'Release Security Gate',
        max_critical_findings: maxCritical,
        max_high_findings: maxHigh,
        max_risk_score: maxRiskScore,
        allow_unresolved_secrets: allowSecrets,
        max_cvss_threshold: maxCvss,
        enforce_production_tls: enforceTls,
      });
      await refreshProjectDetails(selectedProject.id);
      showToast(`Policy '${policyName}' persisted to database.`);
    } catch (err: unknown) {
      showToast(`Policy save failed: ${err instanceof Error ? err.message : 'Error'}`);
    }
  };

  const handleEvaluatePolicy = async () => {
    if (!selectedProject) return;
    setIsEvaluatingPolicy(true);
    try {
      const res = await apiClient.evaluatePolicy(selectedProject.id, {
        max_critical_findings: maxCritical,
        max_high_findings: maxHigh,
        max_risk_score: maxRiskScore,
        allow_unresolved_secrets: allowSecrets,
        max_cvss_threshold: maxCvss,
        enforce_production_tls: enforceTls,
      });
      setPolicyResult(res);
      showToast(`Build gate status: ${res.overall_status}`);
    } catch (err: unknown) {
      showToast(`Policy evaluation failed: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setIsEvaluatingPolicy(false);
    }
  };

  const handleLoadSbom = async () => {
    if (!selectedProject) return;
    setIsGeneratingSbom(true);
    try {
      const data = await apiClient.getSBOM(selectedProject.id);
      setSbomData(data);
      showToast(`CycloneDX ${data.specVersion} SBOM generated (${data.components?.length || 0} components).`);
    } catch (err: unknown) {
      showToast(`SBOM generation failed: ${err instanceof Error ? err.message : 'Error'}`);
    } finally {
      setIsGeneratingSbom(false);
    }
  };

  const handleExportReport = async (reportType: 'PDF' | 'JSON') => {
    if (!selectedProject) return;
    try {
      const rec = await apiClient.generateReport(selectedProject.id, reportType);
      if (reportType === 'PDF') {
        const blob = await apiClient.downloadReportBlob(rec.id);
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `sentinelai-report-${selectedProject.id.slice(0, 8)}.pdf`;
        a.click();
        URL.revokeObjectURL(url);
      } else {
        const json = await apiClient.downloadReportJson(rec.id);
        const blob = new Blob([JSON.stringify(json, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `sentinelai-report-${selectedProject.id.slice(0, 8)}.json`;
        a.click();
        URL.revokeObjectURL(url);
      }
      showToast(`${reportType} compliance report exported.`);
    } catch (err: unknown) {
      showToast(`Report export failed: ${err instanceof Error ? err.message : 'Error'}`);
    }
  };

  if (authChecking) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4">
        <div className="bento-frame px-8 py-6 flex items-center space-x-3 text-sm font-semibold text-[#1F1D1A]">
          <RefreshCw className="w-5 h-5 animate-spin text-[#46583E]" />
          <span>Initializing SentinelAI Security Platform...</span>
        </div>
      </div>
    );
  }

  if (!currentUser) {
    return <AuthScreen onLogin={handleLoginSubmit} onRegister={handleRegisterSubmit} apiError={apiError} />;
  }

  const activeFindings = findings.filter(
    (f) => f.status === 'OPEN' || f.status === 'TRIAGED' || f.status === 'REOPENED'
  );
  const criticalCount = activeFindings.filter((f) => f.internal_risk_level === 'CRITICAL').length;
  const highCount = activeFindings.filter((f) => f.internal_risk_level === 'HIGH').length;
  const maxRiskObserved =
    activeFindings.length > 0 ? Math.max(...activeFindings.map((f) => f.internal_risk_score)) : 0;

  const assetById = new Map(assets.map((a) => [a.id, a]));
  const filteredFindings = findings.filter((f) => {
    const matchesSearch =
      !searchQuery ||
      f.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      f.scanner_rule_id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (f.cwe_id || '').toLowerCase().includes(searchQuery.toLowerCase());
    const matchesSev = severityFilter === 'ALL' || f.internal_risk_level === severityFilter;
    const matchesCat = categoryFilter === 'ALL' || f.category === categoryFilter;
    const matchesStatus = statusFilter === 'ALL' || f.status === statusFilter;
    return matchesSearch && matchesSev && matchesCat && matchesStatus;
  });

  const canMutate = currentUser.role !== 'AUDITOR';
  const canAdmin = currentUser.role === 'SECURITY_ADMIN' || currentUser.role === 'SUPERADMIN';

  const navGroups: Array<{
    group: string;
    items: Array<{ id: ConsoleTab; label: string; icon: React.ComponentType<{ className?: string }> }>;
  }> = [
    {
      group: 'Command & Surface',
      items: [
        { id: 'inspect', label: 'Inspect Anything', icon: Sparkles },
        { id: 'overview', label: 'Security Overview', icon: HomeIcon },
        { id: 'attack-surface', label: 'Attack Surface', icon: Radar },
        { id: 'tech-inventory', label: 'Tech Inventory', icon: Cpu },
        { id: 'assets', label: 'App Inventory', icon: Layers },
      ],
    },
    {
      group: 'Assessments',
      items: [
        { id: 'website-assessment', label: 'Website Security (DAST)', icon: Globe },
        { id: 'wizard', label: 'Custom Asset Scan', icon: Play },
        { id: 'scans', label: 'Inspection History', icon: Terminal },
      ],
    },
    {
      group: 'Intelligence',
      items: [
        { id: 'findings', label: 'Security Findings', icon: Bug },
        { id: 'ai-security', label: 'AI / LLM Security', icon: Bot },
        { id: 'risk-intel', label: 'Risk & Threat Intel', icon: Gauge },
      ],
    },
    {
      group: 'Governance',
      items: [
        { id: 'remediation', label: 'Remediation & Verify', icon: Wrench },
        { id: 'policy', label: 'Policies, SBOM & PDF', icon: Sliders },
        { id: 'monitoring', label: 'Monitoring & CI/CD', icon: Activity },
      ],
    },
    {
      group: 'Enterprise Admin',
      items: [
        { id: 'org-admin', label: 'Org & RBAC Admin', icon: Building2 },
        { id: 'audit', label: 'Audit Logs', icon: Key },
      ],
    },
  ];

  return (
    <div className="min-h-screen text-[#1F1D1A] flex flex-col">
      {IS_DEMO_MODE && (
        <div className="bento-espresso rounded-none px-4 py-1.5 text-center text-xs font-semibold text-[#F4EFE7]">
          DEMO PREVIEW MODE ENABLED — Rendering seeded fixtures (set NEXT_PUBLIC_DEMO_MODE=false for live API).
        </div>
      )}

      {toastMessage && (
        <div className="fixed bottom-5 right-5 z-50 bento-espresso px-5 py-3 text-[#FAF6F0] text-xs font-semibold flex items-center space-x-2 shadow-2xl">
          <Sparkles className="w-4 h-4 text-[#C34235]" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* Header — Image 2 Frosted Taupe Glass Control Bar */}
      <header className="glass-panel sticky top-0 z-30 px-6 py-3 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center space-x-3">
          <div className="w-9 h-9 rounded-full bg-[#46583E] border border-white/30 flex items-center justify-center shadow-md">
            <Shield className="w-4 h-4 text-[#FAF6F0]" />
          </div>
          <div>
            <div className="font-serif-luxury text-xl leading-none text-[#FAF6F0]">SentinelAI</div>
            <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-white/75 mt-0.5">
              Security Intelligence Platform
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {projects.length > 0 && (
            <select
              aria-label="Active Project Selector"
              value={selectedProject?.id || ''}
              onChange={(e) => {
                const p = projects.find((x) => x.id === e.target.value) || null;
                setSelectedProject(p);
                if (p) refreshProjectDetails(p.id);
              }}
              className="glass-control px-4 py-1.5 text-xs font-semibold text-[#FAF6F0] bg-[#3E352D]/60 focus:outline-none"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id} className="bg-[#2B2621] text-[#FAF6F0]">
                  Project: {p.name}
                </option>
              ))}
            </select>
          )}

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-white/75 absolute left-3.5 top-2.5" />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search findings (Cmd+K)..."
              aria-label="Global search"
              className="glass-control pl-9 pr-4 py-1.5 text-xs w-52 text-[#FAF6F0] placeholder:text-white/65 focus:outline-none"
            />
          </div>

          <button
            type="button"
            onClick={() => setActiveTab('monitoring')}
            className="glass-control p-2"
            aria-label="Open security alerts"
          >
            <Bell className="w-4 h-4 text-[#FAF6F0]" />
          </button>

          <div className="flex items-center space-x-2.5 pl-3 border-l border-white/25">
            <div className="text-right">
              <div className="text-xs font-semibold text-[#FAF6F0]">{currentUser.full_name}</div>
              <div className="text-[10px] font-semibold uppercase tracking-wider text-white/75">{currentUser.role}</div>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              className="glass-control p-2 hover:text-red-200"
              aria-label="Sign out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      <div className="flex-1 flex flex-col md:flex-row gap-4 md:p-5 max-w-[1440px] w-full mx-auto">
        {/* Sidebar — Image 2 Frosted Translucent Glass Tab Rail */}
        <nav
          aria-label="Platform navigation"
          className="w-full md:w-64 glass-tab-rail rounded-none md:rounded-[24px] p-4 space-y-5 shrink-0 self-start md:sticky md:top-20"
        >
          {navGroups.map((g) => (
            <div key={g.group} className="space-y-1">
              <div className="px-3 text-[10px] font-semibold uppercase tracking-[0.16em] text-white/65">
                {g.group}
              </div>
              {g.items.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    onClick={() => setActiveTab(item.id)}
                    className={`w-full flex items-center justify-between px-3.5 py-2 rounded-full text-xs font-semibold transition-all ${
                      active ? 'glass-tab-active' : 'glass-tab'
                    }`}
                  >
                    <span className="flex items-center space-x-2.5 min-w-0">
                      <Icon className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {active && <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-[#FAF6F0] shrink-0" />}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Main Workspace — Image 1 Editorial Pewter Bento Frame */}
        <main className="flex-1 min-w-0 p-3 md:p-0">
          <div className="bento-frame p-5 md:p-7 space-y-6">
          {!selectedProject && activeTab !== 'org-admin' && (
            <div className="clay-card p-6 flex items-center justify-between">
              <div>
                <h2 className="font-bold text-base">No Security Project Created Yet</h2>
                <p className="text-xs text-[#5C6670] mt-1">
                  Create your first security project in Org & RBAC Admin to register assets and launch scans.
                </p>
              </div>
              <button type="button" onClick={() => setActiveTab('org-admin')} className="btn-emerald px-5 py-2 text-xs">
                Create First Project
              </button>
            </div>
          )}

          {/* 0: INSPECT ANYTHING PRIMARY ENTRY */}
          {activeTab === 'inspect' && selectedProject && (
            <InspectAnythingView
              key={`${selectedProject.id}-${inspectKey}`}
              projectId={selectedProject.id}
              currentUser={currentUser}
              initialInput={inspectInputPrefill}
              initialInspectionId={inspectOpenId}
              onSelectFinding={openFindingDrawer}
              onNavigateTab={(t) => setActiveTab(t as ConsoleTab)}
              onRefreshProject={() => refreshProjectDetails(selectedProject.id)}
              onToast={showToast}
            />
          )}

          {/* 1. OVERVIEW */}
          {activeTab === 'overview' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="font-serif-luxury text-3xl font-bold text-[#1E252B]">
                    Executive Security Command
                  </h1>
                  <p className="text-xs text-[#5C6670] mt-1">
                    Project-wide risk summary aggregated across all Inspect Anything runs, Website DAST checks, and Asset scans.
                  </p>
                </div>
                {canMutate && (
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => openInspectWithTarget({})}
                      className="btn-emerald px-5 py-2.5 text-xs flex items-center space-x-2"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      <span>Inspect New App / Link</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveTab('website-assessment')}
                      className="btn-clay px-4 py-2.5 text-xs font-bold flex items-center space-x-1.5"
                    >
                      <Globe className="w-3.5 h-3.5 text-[#46583E]" />
                      <span>Website DAST</span>
                    </button>
                  </div>
                )}
              </div>

              {inspections.length > 0 && (
                <div className="clay-card p-5 flex flex-wrap items-center justify-between gap-4 border-l-4 border-l-[#46583E]">
                  <div>
                    <div className="text-[10px] font-bold uppercase tracking-wider text-[#46583E]">
                      Latest Universal Inspection
                    </div>
                    <div className="font-bold text-sm text-[#1E252B] mt-0.5">
                      {inspections[0].submitted_input} ({inspections[0].detected_type})
                    </div>
                    <p className="text-xs text-[#5C6670] mt-0.5">
                      Status: {inspections[0].status}
                      {typeof inspections[0].scores_json?.overall_score === 'number'
                        ? ` · Security Posture ${inspections[0].scores_json.overall_score}/100`
                        : ''}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => openInspectWithTarget({ inspectionId: inspections[0].id })}
                    className="btn-emerald px-4 py-2 text-xs"
                  >
                    Open Inspection Report →
                  </button>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="clay-card p-5">
                  <div className="text-xs font-bold uppercase text-[#5C6670]">Critical Risks</div>
                  <div className="text-3xl font-extrabold text-red-700 mt-2">{criticalCount}</div>
                  <p className="text-[11px] text-[#5C6670] mt-1">{highCount} High severity active</p>
                </div>
                <div className="clay-card p-5">
                  <div className="text-xs font-bold uppercase text-[#5C6670]">Peak Risk Score</div>
                  <div className="text-3xl font-extrabold text-[#1E252B] mt-2">{maxRiskObserved.toFixed(1)}</div>
                  <p className="text-[11px] text-[#5C6670] mt-1">Deterministic Engine v1.1</p>
                </div>
                <div className="clay-card p-5">
                  <div className="text-xs font-bold uppercase text-[#5C6670]">Monitored Assets</div>
                  <div className="text-3xl font-extrabold text-[#46583E] mt-2">{assets.length}</div>
                  <p className="text-[11px] text-[#5C6670] mt-1">{scans.length} total assessments</p>
                </div>
                <div className="clay-card p-5">
                  <div className="text-xs font-bold uppercase text-[#5C6670]">Active Findings</div>
                  <div className="text-3xl font-extrabold text-[#8F3B2F] mt-2">{activeFindings.length}</div>
                  <p className="text-[11px] text-[#5C6670] mt-1">Scoped to {selectedProject?.name || 'tenant'}</p>
                </div>
              </div>

              <div className="clay-card p-6 space-y-4">
                <div className="flex items-center justify-between">
                  <h2 className="font-bold text-sm">Priority Findings Queue</h2>
                  <button
                    type="button"
                    onClick={() => setActiveTab('findings')}
                    className="text-xs font-bold text-[#46583E]"
                  >
                    View All →
                  </button>
                </div>
                <div className="space-y-2">
                  {activeFindings.slice(0, 6).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => openFindingDrawer(f)}
                      className="w-full text-left p-3.5 rounded-xl bg-[#F3EFE7] border border-[#EAE4D8] hover:border-[#46583E] flex items-center justify-between gap-4"
                    >
                      <div>
                        <div className="flex items-center space-x-2">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                              f.internal_risk_level === 'CRITICAL'
                                ? 'bg-red-100 text-red-700'
                                : f.internal_risk_level === 'HIGH'
                                ? 'bg-amber-100 text-amber-800'
                                : 'bg-emerald-100 text-emerald-800'
                            }`}
                          >
                            {f.internal_risk_level} ({f.internal_risk_score.toFixed(0)})
                          </span>
                          <span className="font-mono text-[11px] text-[#5C6670]">{f.scanner_name}</span>
                        </div>
                        <div className="font-bold text-xs text-[#1E252B] mt-1">{f.title}</div>
                      </div>
                      <Eye className="w-4 h-4 text-[#46583E] shrink-0" />
                    </button>
                  ))}
                  {activeFindings.length === 0 && (
                    <p className="text-xs text-[#5C6670]">No unresolved findings in this workspace.</p>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 9, 10, 11, 14: ATTACK SURFACE / TECH INVENTORY / AI SECURITY / RISK INTEL */}
          {(activeTab === 'attack-surface' ||
            activeTab === 'tech-inventory' ||
            activeTab === 'ai-security' ||
            activeTab === 'risk-intel') &&
            selectedProject && (
              <AttackSurfaceView
                key={`${selectedProject.id}-${activeTab}`}
                projectId={selectedProject.id}
                assets={assets}
                findings={findings}
                initialSubTab={
                  activeTab === 'tech-inventory'
                    ? 'inventory'
                    : activeTab === 'ai-security'
                    ? 'ai-security'
                    : activeTab === 'risk-intel'
                    ? 'risk-intel'
                    : 'surface'
                }
                onSelectFinding={openFindingDrawer}
                onRefreshProject={() => refreshProjectDetails(selectedProject.id)}
                onToast={showToast}
              />
            )}

          {/* 3: APPLICATION INVENTORY */}
          {activeTab === 'assets' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="font-serif-luxury text-2xl font-bold">Application & Asset Inventory</h2>
                  <p className="text-xs text-[#5C6670] mt-1">
                    Repositories, Web Apps, APIs, Containers, Mobile Apps, Cloud IaC/IAM, and Databases.
                  </p>
                </div>
                {canMutate && selectedProject && (
                  <button
                    type="button"
                    onClick={() => setShowAddAssetModal(true)}
                    className="btn-emerald px-4 py-2 text-xs flex items-center space-x-1.5"
                  >
                    <Plus className="w-4 h-4" />
                    <span>Register Asset</span>
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {assets.map((asset) => {
                  const assetActiveFindings = activeFindings.filter((f) => f.asset_id === asset.id).length;
                  const canAutoInspectUrl =
                    asset.target_locator.startsWith('http://') ||
                    asset.target_locator.startsWith('https://');
                  return (
                    <div key={asset.id} className="clay-card p-5 space-y-3">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <span className="px-2 py-0.5 rounded-full bg-[#F2EFE7] text-[10px] font-bold text-[#46583E]">
                            {asset.asset_type}
                          </span>
                          <h3 className="font-bold text-base mt-1">{asset.name}</h3>
                          <p className="font-mono text-[11px] text-[#5C6670] break-all">{asset.target_locator}</p>
                        </div>
                        <div className="flex flex-col items-end gap-1">
                          <span className="px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 text-[10px] font-bold">
                            {asset.environment}
                          </span>
                          <span className="text-[10px] font-bold text-[#5C6670]">
                            {assetActiveFindings} active finding(s)
                          </span>
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#EAE4D8] text-[11px]">
                        <span>
                          Criticality: <strong>{asset.business_criticality}</strong> · {asset.exposure}
                        </span>
                        <div className="flex items-center space-x-3">
                          {canMutate && (
                            <button
                              type="button"
                              onClick={() =>
                                canAutoInspectUrl
                                  ? openInspectWithTarget({ input: asset.target_locator })
                                  : setActiveTab('wizard')
                              }
                              className="text-[#46583E] font-bold flex items-center space-x-1"
                            >
                              <Sparkles className="w-3 h-3" />
                              <span>{canAutoInspectUrl ? 'Inspect Now' : 'Custom Scan'}</span>
                            </button>
                          )}
                          {canAdmin && (
                            <button
                              type="button"
                              onClick={() => setAuthModalAsset(asset)}
                              className="text-[#5C6670] hover:text-[#1E252B] font-bold flex items-center space-x-1"
                            >
                              <Lock className="w-3 h-3" />
                              <span>Authorize Scope</span>
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
                {assets.length === 0 && (
                  <div className="clay-card p-6 text-xs text-[#5C6670] md:col-span-2">
                    No assets registered yet. Inspect any URL, repo, or archive in <strong>Inspect Anything</strong> to register and scan it automatically.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* 4: CUSTOM ASSET SCAN WIZARD */}
          {activeTab === 'wizard' && (
            <div className="clay-card p-6 space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-serif-luxury text-2xl font-bold">Custom Engine Scan (Advanced)</h2>
                  <p className="text-xs text-[#5C6670] mt-1">
                    Run a specific engine division (SAST, SCA, Secrets, Config, or Authorized DAST) on an already-registered asset. For effortless auto-detection on any URL, GitHub repo, or file, use Inspect Anything.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => openInspectWithTarget({})}
                    className="btn-emerald px-4 py-2 text-xs flex items-center space-x-1.5"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    <span>Use Inspect Anything →</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab('website-assessment')}
                    className="btn-clay px-4 py-2 text-xs font-bold flex items-center space-x-1.5"
                  >
                    <Globe className="w-3.5 h-3.5 text-[#46583E]" />
                    <span>Website DAST →</span>
                  </button>
                </div>
              </div>

              <form onSubmit={handleTriggerScan} className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div>
                    <label htmlFor="wiz-asset" className="block text-xs font-bold mb-1">
                      Target Asset
                    </label>
                    <select
                      id="wiz-asset"
                      value={selectedAssetId}
                      onChange={(e) => setSelectedAssetId(e.target.value)}
                      className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                    >
                      {assets.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} ({a.asset_type})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="wiz-type" className="block text-xs font-bold mb-1">
                      Engine Scope
                    </label>
                    <select
                      id="wiz-type"
                      value={scanType}
                      onChange={(e) => setScanType(e.target.value)}
                      className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                    >
                      <option value="FULL">FULL (All Applicable Divisions 01–09)</option>
                      <option value="SAST">SAST + AI/LLM + IAM + Mobile Static</option>
                      <option value="SCA">SCA Dependency & SBOM</option>
                      <option value="SECRET">Secret Detection</option>
                      <option value="CONFIG">Config, IaC, Cloud & Database Audit</option>
                      <option value="DAST">Authorized DAST + API Active</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="wiz-mode" className="block text-xs font-bold mb-1">
                      Assessment Mode
                    </label>
                    <select
                      id="wiz-mode"
                      value={assessmentMode}
                      onChange={(e) => setAssessmentMode(e.target.value as AssessmentMode)}
                      className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                    >
                      <option value="WHITE_BOX">WHITE_BOX (Full Source + Config)</option>
                      <option value="GRAY_BOX">GRAY_BOX (Authenticated App + Spec)</option>
                      <option value="BLACK_BOX">BLACK_BOX (Passive/Authorized External)</option>
                      <option value="CONTINUOUS">CONTINUOUS (Automated Regression)</option>
                    </select>
                  </div>
                </div>

                <div className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] space-y-2">
                  <label htmlFor="wiz-zip" className="flex items-center space-x-2 text-xs font-bold text-[#1E252B]">
                    <Upload className="w-4 h-4 text-[#46583E]" />
                    <span>Optional Source Archive Upload (.zip — checked against Zip Slip, symlinks & bombs)</span>
                  </label>
                  <input
                    id="wiz-zip"
                    type="file"
                    accept=".zip"
                    onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                    className="text-xs text-[#5C6670]"
                  />
                </div>

                <button
                  type="submit"
                  disabled={isScanning || !selectedAssetId || !canMutate}
                  className="btn-emerald px-6 py-2.5 text-xs flex items-center space-x-2 disabled:opacity-60"
                >
                  <Zap className="w-4 h-4" />
                  <span>{isScanning ? 'Running Security Engines...' : 'Execute Authorized Assessment'}</span>
                </button>
              </form>
            </div>
          )}

          {/* 4B: UNIVERSAL WEBSITE SECURITY ASSESSMENT ENGINE */}
          {activeTab === 'website-assessment' && selectedProject && (
            <WebsiteAssessmentView
              projectId={selectedProject.id}
              currentUser={currentUser}
              onSelectFinding={openFindingDrawer}
              onRefreshProject={() => refreshProjectDetails(selectedProject.id)}
              onToast={showToast}
            />
          )}

          {/* 5 & 6: INSPECTION HISTORY & ENGINE EXECUTION TELEMETRY */}
          {activeTab === 'scans' && (
            <div className="space-y-6">
              <div className="clay-card p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="font-serif-luxury text-2xl font-bold">Universal Inspections ({inspections.length})</h2>
                    <p className="text-xs text-[#5C6670] mt-0.5">
                      Every link, repository, website, or uploaded artifact inspected by SentinelAI. Click Open Report to view scores, test cases, and hardening steps.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => openInspectWithTarget({})}
                    className="btn-emerald px-4 py-2 text-xs"
                  >
                    + New Inspection
                  </button>
                </div>
                <div className="space-y-2.5">
                  {inspections.map((insp) => (
                    <div
                      key={insp.id}
                      className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] flex flex-wrap items-center justify-between gap-3 text-xs"
                    >
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold">
                            {insp.detected_type}
                          </span>
                          <span className="px-2 py-0.5 rounded-full bg-[#F2EFE7] text-[10px] font-bold">
                            {insp.status}
                          </span>
                          {typeof insp.scores_json?.overall_score === 'number' && (
                            <span className="font-bold text-[#46583E]">
                              Score: {insp.scores_json.overall_score}/100
                            </span>
                          )}
                        </div>
                        <div className="font-bold text-[#1E252B] mt-1 break-all">{insp.submitted_input}</div>
                        <div className="text-[10px] text-[#5C6670] mt-0.5">
                          Started: {new Date(insp.started_at || insp.created_at).toLocaleString()}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => openInspectWithTarget({ inspectionId: insp.id })}
                        className="btn-emerald px-4 py-1.5 text-xs"
                      >
                        Open Report →
                      </button>
                    </div>
                  ))}
                  {inspections.length === 0 && (
                    <p className="text-xs text-[#5C6670]">
                      No universal inspections recorded yet. Launch one from <strong>Inspect Anything</strong>.
                    </p>
                  )}
                </div>
              </div>

              {liveScan && (
                <div className="clay-card p-6 space-y-3 border-l-4 border-l-[#46583E]">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-[10px] font-bold uppercase text-[#46583E]">
                        Scanner Engine Telemetry
                      </div>
                      <h3 className="font-bold text-sm">
                        {assetById.get(liveScan.asset_id)?.name || 'Target'} · {liveScan.scan_type} ({liveScan.assessment_mode || 'WHITE_BOX'})
                      </h3>
                    </div>
                    <div className="flex items-center space-x-2">
                      <span className="px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 text-xs font-bold">
                        {liveScan.status}
                      </span>
                      {(liveScan.status === 'PENDING' || liveScan.status === 'RUNNING') && canMutate && (
                        <button
                          type="button"
                          onClick={() => handleCancelScan(liveScan.id)}
                          className="btn-clay px-3 py-1 text-xs font-bold text-red-700"
                        >
                          Cancel
                        </button>
                      )}
                    </div>
                  </div>
                  {liveScan.executions.length > 0 && (
                    <div className="flex flex-wrap gap-2">
                      {liveScan.executions.map((ex) => (
                        <span
                          key={ex.id}
                          className="px-2.5 py-1 rounded-lg bg-[#F3EFE7] border border-[#EAE4D8] text-[11px] font-mono"
                        >
                          {ex.scanner_name}: {ex.status} ({ex.execution_time_seconds.toFixed(2)}s)
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="clay-card p-6 space-y-4">
                <h2 className="font-serif-luxury text-xl font-bold">Low-Level Scanner Jobs ({scans.length})</h2>
                <div className="space-y-3">
                  {scans.map((s) => (
                    <div key={s.id} className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div>
                          <span className="font-bold text-[#1E252B]">
                            {assetById.get(s.asset_id)?.name || 'Target Asset'} · {s.scan_type} ({s.assessment_mode || 'WHITE_BOX'})
                          </span>
                          <span className="text-[#5C6670] ml-2 font-mono">{s.id.slice(0, 8)}</span>
                        </div>
                        <div className="flex items-center space-x-2">
                          <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold">
                            {s.status}
                          </span>
                          <button
                            type="button"
                            onClick={() => setLiveScan(s)}
                            className="text-[#46583E] font-bold text-[11px]"
                          >
                            View Engines
                          </button>
                        </div>
                      </div>
                      {s.executions.length > 0 && (
                        <div className="flex flex-wrap gap-2">
                          {s.executions.map((ex) => (
                            <span
                              key={ex.id}
                              className={`px-2 py-0.5 rounded-lg text-[10px] font-mono ${
                                ex.status === 'SUCCESS'
                                  ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                                  : ex.status === 'SKIPPED'
                                  ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                  : 'bg-red-50 text-red-700 border border-red-200'
                              }`}
                            >
                              {ex.scanner_name}: {ex.status} ({ex.execution_time_seconds.toFixed(2)}s)
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                  {scans.length === 0 && (
                    <p className="text-xs text-[#5C6670]">No scans executed yet for this project.</p>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 7: SECURITY FINDINGS */}
          {activeTab === 'findings' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="font-serif-luxury text-2xl font-bold">Unified Security Findings</h2>
                  <p className="text-xs text-[#5C6670] mt-1">
                    Normalized, deduplicated findings from all inspections and scanners ({filteredFindings.length} matching filters). Click any item for evidence, AI advisory, or triage.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <select
                    aria-label="Filter by status"
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="bg-white border border-[#DFD8CB] rounded-full px-3 py-1.5 text-xs font-bold"
                  >
                    <option value="ALL">All Statuses</option>
                    <option value="OPEN">OPEN</option>
                    <option value="REMEDIATION_IN_PROGRESS">IN PROGRESS</option>
                    <option value="VERIFIED_RESOLVED">RESOLVED</option>
                    <option value="FALSE_POSITIVE">FALSE POSITIVE</option>
                  </select>
                  <select
                    aria-label="Filter by severity"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="bg-white border border-[#DFD8CB] rounded-full px-3 py-1.5 text-xs font-bold"
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                  <select
                    aria-label="Filter by category"
                    value={categoryFilter}
                    onChange={(e) => setCategoryFilter(e.target.value)}
                    className="bg-white border border-[#DFD8CB] rounded-full px-3 py-1.5 text-xs font-bold"
                  >
                    <option value="ALL">All Categories</option>
                    <option value="SAST">SAST</option>
                    <option value="SCA">SCA</option>
                    <option value="SECRET">SECRET</option>
                    <option value="DAST">DAST</option>
                    <option value="CONFIG">CONFIG</option>
                  </select>
                </div>
              </div>

              <div className="space-y-3">
                {filteredFindings.map((f) => {
                  const targetAsset = assetById.get(f.asset_id);
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => openFindingDrawer(f)}
                      className="w-full text-left clay-card p-5 hover:border-[#46583E] flex flex-wrap items-center justify-between gap-4"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                              f.internal_risk_level === 'CRITICAL'
                                ? 'bg-red-100 text-red-700'
                                : f.internal_risk_level === 'HIGH'
                                ? 'bg-amber-100 text-amber-800'
                                : 'bg-emerald-100 text-emerald-800'
                            }`}
                          >
                            {f.internal_risk_level} · {f.internal_risk_score.toFixed(1)}
                          </span>
                          <span className="px-2 py-0.5 rounded-full bg-[#F2EFE7] text-[10px] font-bold">
                            {f.category} / {f.scanner_name}
                          </span>
                          {targetAsset && (
                            <span className="px-2 py-0.5 rounded-full bg-white border border-[#E0D9CB] text-[10px] font-semibold text-[#3D4650]">
                              {targetAsset.name}
                            </span>
                          )}
                          <span className="text-[10px] font-mono text-[#5C6670]">{f.cwe_id || f.scanner_rule_id}</span>
                        </div>
                        <h3 className="font-bold text-sm text-[#1E252B]">{f.title}</h3>
                        <p className="text-xs text-[#5C6670]">
                          Status: <strong>{f.status}</strong>
                          {f.affected_url ? ` · Target: ${f.affected_url}` : ''}
                        </p>
                      </div>
                      <Target className="w-5 h-5 text-[#46583E] shrink-0" />
                    </button>
                  );
                })}
                {filteredFindings.length === 0 && (
                  <div className="clay-card p-8 text-center text-xs text-[#5C6670]">
                    No findings match your current filters.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* 12 & 13: REMEDIATION & SANDBOX VERIFICATION */}
          {activeTab === 'remediation' && selectedProject && (
            <RemediationWorkspace
              projectId={selectedProject.id}
              currentUser={currentUser}
              assets={assets}
              findings={findings}
              onRefreshProject={() => refreshProjectDetails(selectedProject.id)}
              onToast={showToast}
            />
          )}

          {/* 15 & 16: POLICIES, SBOM & COMPLIANCE REPORTS */}
          {activeTab === 'policy' && selectedProject && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="font-serif-luxury text-2xl font-bold">
                    Policy-as-Code, CycloneDX SBOM & Compliance Reports
                  </h2>
                  <p className="text-xs text-[#5C6670] mt-1">
                    Enforce release gates, export CycloneDX 1.5 SBOMs, and generate executive PDF/JSON reports.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => handleExportReport('PDF')}
                    className="btn-emerald px-4 py-2 text-xs flex items-center space-x-1.5"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleExportReport('JSON')}
                    className="btn-clay px-4 py-2 text-xs font-bold flex items-center space-x-1.5"
                  >
                    <FileText className="w-3.5 h-3.5" />
                    <span>Export JSON</span>
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <form onSubmit={handleSavePolicy} className="clay-card p-6 space-y-4">
                  <h3 className="font-bold text-sm">Release Gate Policy Thresholds</h3>
                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <div className="col-span-2">
                      <label htmlFor="pol-name" className="block font-bold mb-1">
                        Policy Name
                      </label>
                      <input
                        id="pol-name"
                        type="text"
                        value={policyName}
                        onChange={(e) => setPolicyName(e.target.value)}
                        className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                      />
                    </div>
                    <div>
                      <label htmlFor="pol-crit" className="block font-bold mb-1">
                        Max Critical Findings
                      </label>
                      <input
                        id="pol-crit"
                        type="number"
                        value={maxCritical}
                        onChange={(e) => setMaxCritical(Number(e.target.value))}
                        className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                      />
                    </div>
                    <div>
                      <label htmlFor="pol-high" className="block font-bold mb-1">
                        Max High Findings
                      </label>
                      <input
                        id="pol-high"
                        type="number"
                        value={maxHigh}
                        onChange={(e) => setMaxHigh(Number(e.target.value))}
                        className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                      />
                    </div>
                    <div>
                      <label htmlFor="pol-risk" className="block font-bold mb-1">
                        Max Risk Score
                      </label>
                      <input
                        id="pol-risk"
                        type="number"
                        value={maxRiskScore}
                        onChange={(e) => setMaxRiskScore(Number(e.target.value))}
                        className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                      />
                    </div>
                    <div>
                      <label htmlFor="pol-cvss" className="block font-bold mb-1">
                        Max CVSS Threshold
                      </label>
                      <input
                        id="pol-cvss"
                        type="number"
                        step="0.1"
                        value={maxCvss}
                        onChange={(e) => setMaxCvss(Number(e.target.value))}
                        className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                      />
                    </div>
                    <label className="flex items-center space-x-2 col-span-1">
                      <input
                        type="checkbox"
                        checked={allowSecrets}
                        onChange={(e) => setAllowSecrets(e.target.checked)}
                      />
                      <span>Allow Unresolved Secrets</span>
                    </label>
                    <label className="flex items-center space-x-2 col-span-1">
                      <input
                        type="checkbox"
                        checked={enforceTls}
                        onChange={(e) => setEnforceTls(e.target.checked)}
                      />
                      <span>Enforce Production TLS</span>
                    </label>
                  </div>

                  <div className="flex flex-wrap gap-2 pt-2">
                    <button
                      type="button"
                      onClick={handleEvaluatePolicy}
                      disabled={isEvaluatingPolicy}
                      className="btn-emerald px-4 py-2 text-xs"
                    >
                      {isEvaluatingPolicy ? 'Evaluating...' : 'Evaluate Build Gate'}
                    </button>
                    {canAdmin && (
                      <button type="submit" className="btn-clay px-4 py-2 text-xs font-bold">
                        Persist Policy Definition
                      </button>
                    )}
                  </div>

                  {savedPolicies.length > 0 && (
                    <div className="pt-2 border-t border-[#EAE4D8] space-y-1 text-xs">
                      <div className="font-bold text-[#5C6670]">Saved Policies ({savedPolicies.length})</div>
                      {savedPolicies.map((p) => (
                        <div key={p.id} className="text-[11px] font-semibold">
                          • {p.name} (Max Crit: {p.max_critical_findings}, Max High: {p.max_high_findings})
                        </div>
                      ))}
                    </div>
                  )}
                </form>

                <div className="clay-card p-6 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="font-bold text-sm">CycloneDX 1.5 SBOM & Gate Output</h3>
                    <button
                      type="button"
                      onClick={handleLoadSbom}
                      disabled={isGeneratingSbom}
                      className="btn-clay px-3 py-1.5 text-xs font-bold flex items-center space-x-1"
                    >
                      <FileCode className="w-3.5 h-3.5" />
                      <span>{isGeneratingSbom ? 'Generating...' : 'Generate SBOM'}</span>
                    </button>
                  </div>

                  {policyResult && (
                    <div
                      className={`p-4 rounded-xl text-xs space-y-2 ${
                        policyResult.overall_status === 'PASSED'
                          ? 'bg-emerald-50 border border-emerald-200'
                          : 'bg-red-50 border border-red-200'
                      }`}
                    >
                      <div className="font-bold">
                        Gate Outcome: {policyResult.overall_status} — {policyResult.summary}
                      </div>
                      {policyResult.rule_results.map((r) => (
                        <div key={r.rule_id} className="text-[11px]">
                          [{r.status}] {r.title}: {r.message}
                        </div>
                      ))}
                    </div>
                  )}

                  {sbomData && (
                    <div className="space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-xs font-bold text-[#46583E]">
                          {sbomData.bomFormat} v{sbomData.specVersion} ({sbomData.components?.length || 0} components)
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            const blob = new Blob([JSON.stringify(sbomData, null, 2)], { type: 'application/json' });
                            const url = URL.createObjectURL(blob);
                            const a = document.createElement('a');
                            a.href = url;
                            a.download = `sbom-${selectedProject.id.slice(0, 8)}.cdx.json`;
                            a.click();
                            URL.revokeObjectURL(url);
                          }}
                          className="btn-clay px-3 py-1 text-[11px] font-bold"
                        >
                          Download .cdx.json
                        </button>
                      </div>
                      <div className="max-h-60 overflow-auto border border-[#EAE4D8] rounded-xl bg-[#F3EFE7]">
                        <table className="w-full text-left border-collapse text-[11px]">
                          <thead>
                            <tr className="border-b border-[#EAE4D8] bg-white font-bold text-[#5C6670]">
                              <th className="py-2 px-3">Component</th>
                              <th className="py-2 px-3">Version</th>
                              <th className="py-2 px-3">Type</th>
                              <th className="py-2 px-3">PURL</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#F0ECE2]">
                            {(sbomData.components || []).slice(0, 50).map((c, idx) => (
                              <tr key={`${c.name}-${idx}`}>
                                <td className="py-1.5 px-3 font-bold text-[#1E252B]">{c.name}</td>
                                <td className="py-1.5 px-3 font-mono">{c.version || '—'}</td>
                                <td className="py-1.5 px-3">{c.type || 'library'}</td>
                                <td className="py-1.5 px-3 font-mono text-[10px] text-[#5C6670] truncate max-w-[180px]">
                                  {c.purl || '—'}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 17 & 18: CONTINUOUS MONITORING & CI/CD */}
          {activeTab === 'monitoring' && selectedProject && (
            <ContinuousMonitoringView
              projectId={selectedProject.id}
              currentUser={currentUser}
              assets={assets}
              onToast={showToast}
            />
          )}

          {/* 2, 19, 20: ORG ADMIN & AUDIT LOGS */}
          {(activeTab === 'org-admin' || activeTab === 'audit') && (
            <EnterpriseAdminView
              key={activeTab}
              currentUser={currentUser}
              projects={projects}
              auditLogs={auditLogs}
              initialSubTab={activeTab === 'audit' ? 'audit' : 'org'}
              onRefreshProjects={() => loadProjectData()}
              onToast={showToast}
            />
          )}
          </div>
        </main>
      </div>

      {/* Add Asset Modal */}
      {showAddAssetModal && (
        <div className="fixed inset-0 z-50 bg-black/40 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={handleAddAsset} className="clay-card max-w-lg w-full p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-base">Register Security Asset</h3>
              <button type="button" onClick={() => setShowAddAssetModal(false)} aria-label="Close modal">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="sm:col-span-2">
                <label htmlFor="asset-name" className="block font-bold mb-1">
                  Asset Name
                </label>
                <input
                  id="asset-name"
                  required
                  value={newAssetName}
                  onChange={(e) => setNewAssetName(e.target.value)}
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div>
                <label htmlFor="asset-type" className="block font-bold mb-1">
                  Asset Type
                </label>
                <select
                  id="asset-type"
                  value={newAssetType}
                  onChange={(e) => setNewAssetType(e.target.value as AssetType)}
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                >
                  <option value="REPOSITORY">REPOSITORY</option>
                  <option value="WEB_APPLICATION">WEB_APPLICATION</option>
                  <option value="API_ENDPOINT">API_ENDPOINT</option>
                  <option value="CONTAINER_IMAGE">CONTAINER_IMAGE</option>
                  <option value="MOBILE_APP">MOBILE_APP</option>
                  <option value="CLOUD_INFRA">CLOUD_INFRA</option>
                  <option value="DATABASE">DATABASE</option>
                </select>
              </div>
              <div>
                <label htmlFor="asset-env" className="block font-bold mb-1">
                  Environment
                </label>
                <select
                  id="asset-env"
                  value={newAssetEnvironment}
                  onChange={(e) => setNewAssetEnvironment(e.target.value as 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT')}
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                >
                  <option value="PRODUCTION">PRODUCTION</option>
                  <option value="STAGING">STAGING</option>
                  <option value="DEVELOPMENT">DEVELOPMENT</option>
                </select>
              </div>
              <div>
                <label htmlFor="asset-crit" className="block font-bold mb-1">
                  Business Criticality
                </label>
                <select
                  id="asset-crit"
                  value={newAssetCriticality}
                  onChange={(e) => setNewAssetCriticality(e.target.value as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW')}
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>
              <div>
                <label htmlFor="asset-exp" className="block font-bold mb-1">
                  Network Exposure
                </label>
                <select
                  id="asset-exp"
                  value={newAssetExposure}
                  onChange={(e) => setNewAssetExposure(e.target.value as 'INTERNET_FACING' | 'INTERNAL' | 'RESTRICTED')}
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                >
                  <option value="INTERNET_FACING">INTERNET_FACING</option>
                  <option value="INTERNAL">INTERNAL</option>
                  <option value="RESTRICTED">RESTRICTED</option>
                </select>
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="asset-locator" className="block font-bold mb-1">
                  Target Locator (Repo URL, Domain, Path, or Image)
                </label>
                <input
                  id="asset-locator"
                  required
                  value={newAssetLocator}
                  onChange={(e) => setNewAssetLocator(e.target.value)}
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
            </div>
            <button type="submit" disabled={isSubmittingAsset} className="w-full btn-emerald py-2.5 text-xs">
              {isSubmittingAsset ? 'Registering...' : 'Register Asset'}
            </button>
          </form>
        </div>
      )}

      {/* Authorization Modal */}
      {authModalAsset && (
        <div className="fixed inset-0 z-50 bg-black/40 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={handleAuthorizeAsset} className="clay-card max-w-md w-full p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-base">Sign Assessment Authorization ({authModalAsset.name})</h3>
              <button type="button" onClick={() => setAuthModalAsset(null)} aria-label="Close authorization modal">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label htmlFor="auth-scope" className="block font-bold mb-1">
                  Scope Description
                </label>
                <input
                  id="auth-scope"
                  required
                  value={authScopeDesc}
                  onChange={(e) => setAuthScopeDesc(e.target.value)}
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
              <div>
                <label htmlFor="auth-domains" className="block font-bold mb-1">
                  Allowed Domains (comma-separated)
                </label>
                <input
                  id="auth-domains"
                  required
                  value={authAllowedDomains}
                  onChange={(e) => setAuthAllowedDomains(e.target.value)}
                  placeholder="app.example.com"
                  className="w-full bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                />
              </div>
            </div>
            <button type="submit" className="w-full btn-emerald py-2.5 text-xs">
              Approve Active Assessment Authorization (30 Days)
            </button>
          </form>
        </div>
      )}

      {/* 8: FINDING DETAIL & EVIDENCE DRAWER */}
      {selectedFinding && (
        <div className="fixed inset-0 z-50 bg-black/40 backdrop-blur-xs flex justify-end">
          <div className="bg-white w-full max-w-2xl h-full overflow-y-auto p-6 space-y-6 shadow-2xl">
            <div className="flex items-start justify-between gap-4 border-b border-[#EAE4D8] pb-4">
              <div>
                <div className="flex items-center space-x-2">
                  <span className="px-2.5 py-0.5 rounded-full bg-red-100 text-red-700 text-xs font-bold">
                    {selectedFinding.internal_risk_level} ({selectedFinding.internal_risk_score.toFixed(1)})
                  </span>
                  <span className="text-xs font-mono text-[#5C6670]">{selectedFinding.scanner_rule_id}</span>
                </div>
                <h2 className="font-serif-luxury text-xl font-bold mt-2">{selectedFinding.title}</h2>
              </div>
              <button type="button" onClick={() => setSelectedFinding(null)} aria-label="Close finding details">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-4 text-xs">
              <p className="text-[#3D4650] leading-relaxed">{selectedFinding.description}</p>
              {selectedFinding.risk_rationale && (
                <div className="clay-card-warm p-3 rounded-xl border border-[#E6E0D2]">
                  <strong>Risk Rationale:</strong> {selectedFinding.risk_rationale}
                </div>
              )}

              {selectedFinding.evidence.map((ev) => (
                <div key={ev.id} className="space-y-1">
                  <div className="font-bold text-[#5C6670]">
                    {ev.evidence_type} · {ev.file_path || 'Runtime'}
                    {ev.start_line ? `:${ev.start_line}` : ''}
                  </div>
                  <pre className="p-3 rounded-xl bg-[#1E252B] text-[#E6E0D2] font-mono text-[11px] overflow-x-auto">
                    {ev.sanitized_snippet}
                  </pre>
                </div>
              ))}

              {findingRelationships.length > 0 && (
                <div className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] space-y-1">
                  <div className="font-bold text-[#46583E]">Correlated Attack Chains</div>
                  {findingRelationships.map((r) => (
                    <div key={r.id}>
                      • {r.relationship_type}: {r.rationale}
                    </div>
                  ))}
                </div>
              )}

              {/* AI Guidance */}
              <div className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-bold flex items-center space-x-1.5">
                    <Sparkles className="w-4 h-4 text-[#8F3B2F]" />
                    <span>Bounded AI Security Advisory</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => handleExplainAi(selectedFinding)}
                    disabled={isAiLoading}
                    className="btn-clay px-3 py-1.5 font-bold"
                  >
                    {isAiLoading ? 'Analyzing...' : 'Generate AI Guidance'}
                  </button>
                </div>
                {aiExplanation && (
                  <div className="space-y-2 text-[#1E252B]">
                    <p>
                      <strong>Root Cause:</strong> {aiExplanation.technical_root_cause}
                    </p>
                    <p>
                      <strong>Remediation:</strong> {aiExplanation.remediation_guidance}
                    </p>
                    {aiExplanation.illustrative_patch_diff && (
                      <pre className="p-2.5 rounded-lg bg-[#1E252B] text-[#E6E0D2] font-mono text-[10px] overflow-x-auto">
                        {aiExplanation.illustrative_patch_diff}
                      </pre>
                    )}
                    <p className="text-[10px] text-[#8F3B2F] font-semibold">
                      <AlertTriangle className="w-3 h-3 inline mr-1" />
                      {aiExplanation.limitations_and_disclaimer}
                    </p>
                  </div>
                )}
              </div>

              {/* Fix Verification */}
              {canMutate && (
                <div className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-bold flex items-center space-x-1.5">
                      <CheckSquare className="w-4 h-4 text-[#46583E]" />
                      <span>Re-Scan Fix Verification</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => handleVerifyFix(selectedFinding)}
                      disabled={isVerifyingFix}
                      className="btn-emerald px-4 py-1.5 flex items-center space-x-1"
                    >
                      <Check className="w-3.5 h-3.5" />
                      <span>{isVerifyingFix ? 'Verifying...' : 'Verify Against Latest Scan'}</span>
                    </button>
                  </div>
                  {verificationOutcome && (
                    <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 font-semibold">
                      {verificationOutcome.outcome} — {verificationOutcome.comparison_notes}
                    </div>
                  )}
                </div>
              )}

              {/* Triage */}
              {canMutate && (
                <div className="space-y-2 pt-2 border-t border-[#EAE4D8]">
                  <div className="font-bold">Triage Transition & Audit Rationale</div>
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="text"
                      value={statusRationale}
                      onChange={(e) => setStatusRationale(e.target.value)}
                      placeholder="Mandatory rationale for audit trail..."
                      className="flex-1 bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2"
                    />
                    <button
                      type="button"
                      onClick={() => handleTriageFinding(selectedFinding.id, 'VERIFIED_RESOLVED')}
                      className="btn-emerald px-4 py-2 flex items-center space-x-1"
                    >
                      <CheckCircle className="w-3.5 h-3.5" />
                      <span>Resolve</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleTriageFinding(selectedFinding.id, 'FALSE_POSITIVE')}
                      className="btn-clay px-3 py-2 font-bold flex items-center space-x-1"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>False Positive</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
