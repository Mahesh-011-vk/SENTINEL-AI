'use client';

import React, { useState } from 'react';
import { Shield, Lock, ArrowUpRight, RefreshCw, Eye, EyeOff, UserCheck } from 'lucide-react';
import { IS_DEMO_MODE } from '@/lib/api';

interface AuthScreenProps {
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (payload: {
    email: string;
    password: string;
    full_name: string;
    tenant_name: string;
  }) => Promise<void>;
  apiError: string | null;
}

const DEMO_PERSONAS = [
  {
    label: 'Security Admin',
    hint: 'Full inspect, policy & patch approval',
    email: 'admin@sentinelai.io',
    pass: 'AdminPass123!',
    badge: 'Recommended',
  },
  {
    label: 'Lead Engineer',
    hint: 'Inspect targets & propose fixes',
    email: 'engineer@sentinelai.io',
    pass: 'DevPass123!',
    badge: 'Builder',
  },
  {
    label: 'Auditor',
    hint: 'Read-only findings & compliance view',
    email: 'auditor@sentinelai.io',
    pass: 'AuditPass123!',
    badge: 'Read-Only',
  },
];

export function AuthScreen({ onLogin, onRegister, apiError }: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [activePersona, setActivePersona] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setActivePersona(null);
    try {
      if (mode === 'login') {
        await onLogin(email.trim(), password);
      } else {
        await onRegister({
          email: email.trim(),
          password,
          full_name: fullName.trim(),
          tenant_name: orgName.trim(),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickLogin = async (personaEmail: string, personaPass: string, label: string) => {
    setEmail(personaEmail);
    setPassword(personaPass);
    setActivePersona(label);
    setSubmitting(true);
    try {
      await onLogin(personaEmail, personaPass);
    } finally {
      setSubmitting(false);
      setActivePersona(null);
    }
  };

  return (
    <div className="min-h-screen flex flex-col justify-center items-center px-4 py-10">
      <div className="w-full max-w-4xl bento-frame p-4 md:p-6 grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left Editorial Bento Showcase (Image 1 Palette & Layout) */}
        <div className="lg:col-span-5 flex flex-col justify-between gap-4">
          <div className="bento-sage p-6 flex flex-col justify-between min-h-[210px]">
            <div className="flex items-center justify-between">
              <div className="w-10 h-10 rounded-full border border-white/30 flex items-center justify-center">
                <Shield className="w-5 h-5 text-[#F7F3EB]" />
              </div>
              <span className="text-[10px] uppercase tracking-[0.18em] text-white/75 font-semibold">
                Enterprise Edition
              </span>
            </div>
            <div className="mt-8">
              <h1 className="font-serif-luxury text-4xl font-normal text-[#F7F3EB] leading-none">
                SentinelAI
              </h1>
              <p className="text-xs text-white/80 mt-2 leading-relaxed">
                Universal codebase, repository, and web security assessment workspace with deterministic verification.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="bento-crimson p-4 flex flex-col justify-between min-h-[128px]">
              <div className="flex items-center justify-between">
                <span className="text-2xl font-bold tracking-tight">09</span>
                <span className="editorial-circle-btn w-7 h-7 text-white/90">
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </span>
              </div>
              <div className="border-t border-white/25 pt-2 text-[11px] font-medium text-white/90">
                Security Engines Unified
              </div>
            </div>

            <div className="bento-espresso p-4 flex flex-col justify-between min-h-[128px]">
              <div className="text-[10px] uppercase tracking-[0.14em] text-white/60 font-semibold">
                Isolation
              </div>
              <div>
                <div className="text-sm font-semibold text-[#F4EFE7]">Tenant RBAC</div>
                <div className="text-[11px] text-white/65 mt-0.5">PostgreSQL RLS</div>
              </div>
            </div>
          </div>
        </div>

        {/* Right Sign-In Form + 1-Click Quick Sign-In + Frosted Segmented Tabs */}
        <div className="lg:col-span-7 clay-card p-6 md:p-8 flex flex-col justify-between space-y-5">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-[#5C544C]">
                  Console Access
                </div>
                <h2 className="font-serif-luxury text-2xl text-[#1F1D1A] mt-0.5">
                  {mode === 'login' ? 'Sign in to inspect your apps' : 'Create your private organization'}
                </h2>
              </div>
              {IS_DEMO_MODE && (
                <span className="px-3 py-1 rounded-full bg-[#EFE9DF] border border-[#DBD3C5] text-[#46583E] text-[10px] font-bold uppercase tracking-wider">
                  Demo Preview
                </span>
              )}
            </div>

            {/* Image-2 Translucent Taupe Frosted Segmented Tab Bar */}
            <div
              role="tablist"
              aria-label="Authentication mode"
              className="rounded-full bg-[#8D7D6E] p-1.5 shadow-inner flex gap-1.5"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'login'}
                onClick={() => setMode('login')}
                className={`flex-1 py-2 text-xs font-semibold rounded-full transition-all ${
                  mode === 'login' ? 'glass-tab-active' : 'glass-tab'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'register'}
                onClick={() => setMode('register')}
                className={`flex-1 py-2 text-xs font-semibold rounded-full transition-all ${
                  mode === 'register' ? 'glass-tab-active' : 'glass-tab'
                }`}
              >
                Create Organization
              </button>
            </div>
          </div>

          {apiError && (
            <div role="alert" className="p-3.5 rounded-xl bento-crimson text-xs font-medium">
              {apiError}
            </div>
          )}

          {/* 1-Click Instant Access for Everyone */}
          {mode === 'login' && (
            <div className="clay-card-warm p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-semibold uppercase tracking-[0.15em] text-[#46583E] flex items-center space-x-1.5">
                  <UserCheck className="w-3.5 h-3.5" />
                  <span>Instant 1-Click Access (No Typing Needed)</span>
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {DEMO_PERSONAS.map((persona) => (
                  <button
                    key={persona.email}
                    type="button"
                    disabled={submitting}
                    onClick={() => handleQuickLogin(persona.email, persona.pass, persona.label)}
                    className="btn-clay px-3 py-2 text-left rounded-2xl flex flex-col justify-between gap-0.5 hover:border-[#46583E] disabled:opacity-60"
                  >
                    <div className="flex items-center justify-between w-full">
                      <span className="text-xs font-bold text-[#1F1D1A]">
                        {activePersona === persona.label ? 'Signing in...' : persona.label}
                      </span>
                      <ArrowUpRight className="w-3 h-3 text-[#46583E]" />
                    </div>
                    <span className="text-[10px] text-[#5C544C] leading-tight">{persona.hint}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-3.5">
            {mode === 'register' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="auth-fullname" className="block text-xs font-semibold text-[#3B3630] mb-1">
                    Full Name
                  </label>
                  <input
                    id="auth-fullname"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="w-full bg-[#EFE9DF] border border-[#D4CBBF] rounded-xl px-3.5 py-2.5 text-sm text-[#1F1D1A] focus:outline-none focus:border-[#46583E]"
                  />
                </div>
                <div>
                  <label htmlFor="auth-org" className="block text-xs font-semibold text-[#3B3630] mb-1">
                    Organization Name
                  </label>
                  <input
                    id="auth-org"
                    type="text"
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="My Security Team"
                    className="w-full bg-[#EFE9DF] border border-[#D4CBBF] rounded-xl px-3.5 py-2.5 text-sm text-[#1F1D1A] focus:outline-none focus:border-[#46583E]"
                  />
                </div>
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-xs font-semibold text-[#3B3630] mb-1">
                Work Email
              </label>
              <input
                id="auth-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="w-full bg-[#EFE9DF] border border-[#D4CBBF] rounded-xl px-3.5 py-2.5 text-sm text-[#1F1D1A] focus:outline-none focus:border-[#46583E]"
              />
            </div>

            <div>
              <label htmlFor="auth-password" className="block text-xs font-semibold text-[#3B3630] mb-1">
                Password <span className="text-[11px] font-normal text-[#5C544C]">(minimum 10 characters)</span>
              </label>
              <div className="relative">
                <input
                  id="auth-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={10}
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  className="w-full bg-[#EFE9DF] border border-[#D4CBBF] rounded-xl px-3.5 py-2.5 pr-10 text-sm text-[#1F1D1A] focus:outline-none focus:border-[#46583E]"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-3 top-2.5 text-[#5C544C] hover:text-[#1F1D1A]"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full btn-emerald py-3 text-sm flex items-center justify-center space-x-2 disabled:opacity-60"
            >
              {submitting ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin" />
                  <span>{activePersona ? `Entering as ${activePersona}...` : 'Authenticating...'}</span>
                </>
              ) : (
                <>
                  <Lock className="w-4 h-4" />
                  <span>{mode === 'login' ? 'Sign In with Email' : 'Create Workspace & Sign In'}</span>
                  <ArrowUpRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>

          <div className="pt-2.5 border-t border-[#E0D8CB] flex items-center justify-between text-[11px] text-[#5C544C]">
            <span>Zero-trust inspection workspace</span>
            <span className="font-semibold text-[#46583E]">Live Cloud API Connected</span>
          </div>
        </div>
      </div>
    </div>
  );
}
