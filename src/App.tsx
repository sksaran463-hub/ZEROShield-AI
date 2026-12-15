/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */
import { ShieldCheck, Lock, Layers } from 'lucide-react';

export default function App() {
  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <section className="max-w-2xl w-full border border-slate-800 bg-slate-900/70 rounded-xl p-8 space-y-6">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-white">ZEROShield AI</h1>
            <p className="text-sm text-slate-400">
              Software Intelligence &amp; Cybersecurity Platform — Phase 01 Core Foundation
            </p>
          </div>
        </div>

        <div className="grid sm:grid-cols-2 gap-4 text-sm">
          <div className="p-4 rounded-lg border border-slate-800 bg-slate-950/60 space-y-1.5">
            <div className="flex items-center gap-2 font-medium text-slate-200">
              <Lock className="w-4 h-4 text-emerald-400" />
              <span>Multi-Tenant Isolation</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Workspace access is verified server-side and isolated per tenant at the database transaction boundary.
            </p>
          </div>

          <div className="p-4 rounded-lg border border-slate-800 bg-slate-950/60 space-y-1.5">
            <div className="flex items-center gap-2 font-medium text-slate-200">
              <Layers className="w-4 h-4 text-sky-400" />
              <span>API v1 Foundation</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Core identity, workspace, invitation, role governance, audit logging, and project APIs are active on{' '}
              <code className="text-slate-200">/api/v1</code>.
            </p>
          </div>
        </div>
      </section>
    </main>
  );
}
