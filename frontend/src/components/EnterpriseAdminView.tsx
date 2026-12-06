'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Building2, Users, UserPlus, FolderPlus, RefreshCw, Key } from 'lucide-react';
import { apiClient, AuditLog, Project, TenantOrg, User, UserRole } from '@/lib/api';

interface EnterpriseAdminViewProps {
  currentUser: User;
  projects: Project[];
  auditLogs: AuditLog[];
  initialSubTab?: 'org' | 'audit';
  onRefreshProjects: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function EnterpriseAdminView({
  currentUser,
  projects,
  auditLogs,
  initialSubTab = 'org',
  onRefreshProjects,
  onToast,
}: EnterpriseAdminViewProps) {
  const [subTab, setSubTab] = useState<'org' | 'audit'>(initialSubTab);
  const [org, setOrg] = useState<TenantOrg | null>(null);
  const [members, setMembers] = useState<User[]>([]);
  const [auditQuery, setAuditQuery] = useState('');

  // Project creation
  const [projName, setProjName] = useState('');
  const [projDesc, setProjDesc] = useState('');

  // Member provisioning
  const [newEmail, setNewEmail] = useState('');
  const [newName, setNewName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('ENGINEER');

  const isAdmin = currentUser.role === 'SECURITY_ADMIN' || currentUser.role === 'SUPERADMIN';

  const loadOrgAdmin = useCallback(async () => {
    try {
      const orgData = await apiClient.getCurrentOrg();
      setOrg(orgData);
      if (isAdmin) {
        const usersData = await apiClient.getOrgUsers();
        setMembers(usersData);
      }
    } catch {
      // ignore if restricted
    }
  }, [isAdmin]);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const orgData = await apiClient.getCurrentOrg();
        if (mounted) setOrg(orgData);
        if (isAdmin) {
          const usersData = await apiClient.getOrgUsers();
          if (mounted) setMembers(usersData);
        }
      } catch {
        // ignore if restricted
      }
    })();
    return () => {
      mounted = false;
    };
  }, [isAdmin]);

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!projName.trim()) return;
    try {
      await apiClient.createProject(projName.trim(), projDesc.trim() || undefined);
      setProjName('');
      setProjDesc('');
      await onRefreshProjects();
      onToast(`Project '${projName}' created.`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed creating project');
    }
  };

  const handleProvisionUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiClient.provisionUser({
        email: newEmail.trim(),
        password: newPassword,
        full_name: newName.trim(),
        role: newRole,
      });
      setNewEmail('');
      setNewName('');
      setNewPassword('');
      await loadOrgAdmin();
      onToast(`User ${newEmail} provisioned inside tenant.`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Failed provisioning user');
    }
  };

  const handleRoleChange = async (userId: string, role: UserRole) => {
    try {
      await apiClient.updateOrgUserRole(userId, role);
      await loadOrgAdmin();
      onToast(`Updated member role to ${role}.`);
    } catch (err: unknown) {
      onToast(err instanceof Error ? err.message : 'Role update failed');
    }
  };

  const filteredLogs = auditLogs.filter(
    (log) =>
      !auditQuery ||
      log.action.toLowerCase().includes(auditQuery.toLowerCase()) ||
      log.resource_type.toLowerCase().includes(auditQuery.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-serif-luxury text-2xl font-bold text-[#1E252B]">
            Enterprise Organization & Audit Governance
          </h2>
          <p className="text-xs text-[#5C6670] mt-1">
            Tenant administration, project portfolio, RBAC member controls, and immutable security audit trail.
          </p>
        </div>

        <div role="tablist" aria-label="Organization views" className="flex gap-1.5 bg-[#8D7D6E] p-1.5 rounded-full shadow-inner">
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'org'}
            onClick={() => setSubTab('org')}
            className={`px-4 py-1.5 rounded-full text-xs font-semibold flex items-center space-x-1.5 ${
              subTab === 'org' ? 'glass-tab-active' : 'glass-tab'
            }`}
          >
            <Building2 className="w-3.5 h-3.5" />
            <span>Org &amp; RBAC Admin</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'audit'}
            onClick={() => setSubTab('audit')}
            className={`px-4 py-1.5 rounded-full text-xs font-semibold flex items-center space-x-1.5 ${
              subTab === 'audit' ? 'glass-tab-active' : 'glass-tab'
            }`}
          >
            <Key className="w-3.5 h-3.5" />
            <span>Audit Trail</span>
          </button>
        </div>
      </div>

      {subTab === 'org' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="clay-card p-5">
              <div className="text-[10px] font-bold uppercase text-[#5C6670]">Organization</div>
              <div className="text-xl font-bold text-[#1E252B] mt-1">{org?.name || 'Active Tenant'}</div>
              <div className="text-xs font-mono text-[#46583E] mt-1">Slug: {org?.slug || currentUser.tenant_id.slice(0, 8)}</div>
            </div>
            <div className="clay-card p-5">
              <div className="text-[10px] font-bold uppercase text-[#5C6670]">Active Projects</div>
              <div className="text-3xl font-extrabold text-[#1E252B] mt-1">{projects.length}</div>
              <div className="text-[11px] text-[#5C6670] mt-1">Isolated by tenant_id & PostgreSQL RLS</div>
            </div>
            <div className="clay-card p-5">
              <div className="text-[10px] font-bold uppercase text-[#5C6670]">Your Security Role</div>
              <div className="text-xl font-extrabold text-[#8F3B2F] mt-1">{currentUser.role}</div>
              <div className="text-[11px] text-[#5C6670] mt-1">{currentUser.email}</div>
            </div>
          </div>

          {currentUser.role !== 'AUDITOR' && (
            <form onSubmit={handleCreateProject} className="clay-card p-6 space-y-3">
              <div className="flex items-center space-x-2">
                <FolderPlus className="w-4 h-4 text-[#46583E]" />
                <h3 className="font-bold text-sm text-[#1E252B]">Create Security Workspace / Project</h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <input
                  type="text"
                  required
                  value={projName}
                  onChange={(e) => setProjName(e.target.value)}
                  placeholder="Project name (e.g. Fintech Core API)"
                  aria-label="Project name"
                  className="bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
                <input
                  type="text"
                  value={projDesc}
                  onChange={(e) => setProjDesc(e.target.value)}
                  placeholder="Business scope / owner description"
                  aria-label="Project description"
                  className="bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
                <button type="submit" className="btn-emerald px-4 py-2 text-xs">
                  Create Project
                </button>
              </div>
            </form>
          )}

          {isAdmin && (
            <div className="clay-card p-6 space-y-5">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <Users className="w-4 h-4 text-[#46583E]" />
                  <h3 className="font-bold text-sm text-[#1E252B]">
                    Organization Members & RBAC ({members.length})
                  </h3>
                </div>
                <button type="button" onClick={loadOrgAdmin} className="btn-clay px-3 py-1.5 text-xs font-bold">
                  <RefreshCw className="w-3.5 h-3.5" />
                </button>
              </div>

              <form onSubmit={handleProvisionUser} className="clay-card-warm p-4 rounded-xl border border-[#E6E0D2] grid grid-cols-1 md:grid-cols-5 gap-2">
                <input
                  type="text"
                  required
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="Full name"
                  aria-label="New user full name"
                  className="bg-white border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
                <input
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="user@org.com"
                  aria-label="New user email"
                  className="bg-white border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
                <input
                  type="password"
                  required
                  minLength={10}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Min 10 chars"
                  aria-label="New user password"
                  className="bg-white border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                />
                <select
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as UserRole)}
                  aria-label="New user role"
                  className="bg-white border border-[#E0D9CB] rounded-xl px-3 py-2 text-xs"
                >
                  <option value="ENGINEER">ENGINEER</option>
                  <option value="AUDITOR">AUDITOR</option>
                  <option value="SECURITY_ADMIN">SECURITY_ADMIN</option>
                </select>
                <button type="submit" className="btn-emerald px-3 py-2 text-xs flex items-center justify-center space-x-1">
                  <UserPlus className="w-3.5 h-3.5" />
                  <span>Provision User</span>
                </button>
              </form>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#EAE4D8] text-[10px] font-bold uppercase text-[#5C6670]">
                      <th scope="col" className="py-2 pr-4">Name</th>
                      <th scope="col" className="py-2 pr-4">Email</th>
                      <th scope="col" className="py-2 pr-4">Role</th>
                      <th scope="col" className="py-2">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F0ECE2]">
                    {members.map((m) => (
                      <tr key={m.id}>
                        <td className="py-3 pr-4 font-bold text-[#1E252B]">{m.full_name}</td>
                        <td className="py-3 pr-4">{m.email}</td>
                        <td className="py-3 pr-4">
                          <select
                            value={m.role}
                            aria-label={`Role for ${m.email}`}
                            disabled={m.id === currentUser.id}
                            onChange={(e) => handleRoleChange(m.id, e.target.value as UserRole)}
                            className="bg-[#F3EFE7] border border-[#E0D9CB] rounded-lg px-2 py-1 text-xs font-semibold"
                          >
                            <option value="AUDITOR">AUDITOR</option>
                            <option value="ENGINEER">ENGINEER</option>
                            <option value="SECURITY_ADMIN">SECURITY_ADMIN</option>
                            {currentUser.role === 'SUPERADMIN' && <option value="SUPERADMIN">SUPERADMIN</option>}
                          </select>
                        </td>
                        <td className="py-3">
                          <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold">
                            {m.is_active === false ? 'INACTIVE' : 'ACTIVE'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {subTab === 'audit' && (
        <div className="clay-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="font-bold text-sm text-[#1E252B]">
              Immutable Security Audit Log ({filteredLogs.length})
            </h3>
            <input
              type="text"
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              placeholder="Filter by action or resource..."
              aria-label="Filter audit logs"
              className="bg-[#F3EFE7] border border-[#E0D9CB] rounded-xl px-3 py-1.5 text-xs w-64"
            />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#EAE4D8] text-[10px] font-bold uppercase text-[#5C6670]">
                  <th scope="col" className="py-2 pr-4">Timestamp</th>
                  <th scope="col" className="py-2 pr-4">Action</th>
                  <th scope="col" className="py-2 pr-4">Resource</th>
                  <th scope="col" className="py-2 pr-4">IP</th>
                  <th scope="col" className="py-2">Metadata</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0ECE2]">
                {filteredLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="py-2.5 pr-4 whitespace-nowrap">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-4 font-bold text-[#46583E]">{log.action}</td>
                    <td className="py-2.5 pr-4">
                      {log.resource_type} {log.resource_id ? `(${log.resource_id.slice(0, 8)})` : ''}
                    </td>
                    <td className="py-2.5 pr-4 font-mono">{log.client_ip || '—'}</td>
                    <td className="py-2.5 font-mono text-[10px] text-[#5C6670] max-w-md truncate">
                      {log.details_json ? JSON.stringify(log.details_json) : '—'}
                    </td>
                  </tr>
                ))}
                {filteredLogs.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-[#5C6670]">
                      No matching audit events available for your role.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
