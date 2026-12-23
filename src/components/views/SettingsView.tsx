import { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import type { AppSettings, CaptureStatus, NetworkInterfaceInfo } from '../../../shared/types';

interface SettingsViewProps {
  settings: AppSettings | null;
  interfaces: NetworkInterfaceInfo[];
  status: CaptureStatus | null;
  darkMode: boolean;
  onToggleTheme: () => void;
  onSaveSettings: (partial: Partial<AppSettings>) => Promise<void>;
}

export function SettingsView({
  settings,
  interfaces,
  status,
  darkMode,
  onToggleTheme,
  onSaveSettings,
}: SettingsViewProps) {
  const [form, setForm] = useState<AppSettings>({
    maxPacketsRetention: 10000,
    localSubnetPrefix: '192.168.1.',
    defaultInterface: '',
    resolveHostnamesFromDns: true,
    sanitizeSensitiveHeaders: true,
    packetBatchMs: 250,
    defaultPageSize: 50,
  });
  const [savedMsg, setSavedMsg] = useState('');

  useEffect(() => {
    if (settings) setForm(settings);
  }, [settings]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onSaveSettings(form);
    setSavedMsg('Settings saved.');
    setTimeout(() => setSavedMsg(''), 2500);
  };

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full max-w-3xl">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43]">
        <h1 className="text-[15px] font-semibold">Settings</h1>
        <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
          Configure retention limits, traffic direction rules, privacy redaction, and display preferences.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43] p-4 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label className="block space-y-1">
            <span className="text-[12px] font-medium">Maximum Packet Retention</span>
            <input
              type="number"
              min={200}
              max={50000}
              value={form.maxPacketsRetention}
              onChange={(e) =>
                setForm({ ...form, maxPacketsRetention: Number(e.target.value) })
              }
              className="w-full h-8 px-2 font-mono text-[12px] bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-[12px] font-medium">Local Subnet Prefix (Direction Detection)</span>
            <input
              type="text"
              value={form.localSubnetPrefix}
              onChange={(e) => setForm({ ...form, localSubnetPrefix: e.target.value })}
              placeholder="192.168.1."
              className="w-full h-8 px-2 font-mono text-[12px] bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-[12px] font-medium">Default Network Interface</span>
            <select
              value={form.defaultInterface}
              onChange={(e) => setForm({ ...form, defaultInterface: e.target.value })}
              className="w-full h-8 px-2 font-mono text-[12px] bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm"
            >
              {interfaces.map((i) => (
                <option key={i.name} value={i.name}>
                  {i.label}
                </option>
              ))}
            </select>
          </label>

          <label className="block space-y-1">
            <span className="text-[12px] font-medium">Packets per Table Page</span>
            <select
              value={form.defaultPageSize}
              onChange={(e) => setForm({ ...form, defaultPageSize: Number(e.target.value) })}
              className="w-full h-8 px-2 font-mono text-[12px] bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm"
            >
              <option value={25}>25</option>
              <option value={50}>50</option>
              <option value={100}>100</option>
              <option value={250}>250</option>
            </select>
          </label>

          <label className="block space-y-1">
            <span className="text-[12px] font-medium">WebSocket Batch Interval (ms)</span>
            <input
              type="number"
              min={100}
              max={2000}
              step={50}
              value={form.packetBatchMs}
              onChange={(e) => setForm({ ...form, packetBatchMs: Number(e.target.value) })}
              className="w-full h-8 px-2 font-mono text-[12px] bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm"
            />
          </label>

          <div className="space-y-1">
            <span className="text-[12px] font-medium block">Interface Theme</span>
            <button
              type="button"
              onClick={onToggleTheme}
              className="h-8 px-3 border border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#17191C] hover:bg-[#EAECEF] dark:hover:bg-[#2A2E35] rounded-sm text-[12px] cursor-pointer"
            >
              Active: {darkMode ? 'Dark Theme' : 'Light Theme'} (Toggle)
            </button>
          </div>
        </div>

        <div className="space-y-2 pt-2 border-t border-[#DADCE0] dark:border-[#383D43]">
          <label className="flex items-center gap-2 text-[12px] cursor-pointer">
            <input
              type="checkbox"
              checked={form.resolveHostnamesFromDns}
              onChange={(e) => setForm({ ...form, resolveHostnamesFromDns: e.target.checked })}
            />
            <span>Resolve endpoint hostnames passively from observed DNS responses</span>
          </label>

          <label className="flex items-center gap-2 text-[12px] cursor-pointer">
            <input
              type="checkbox"
              checked={form.sanitizeSensitiveHeaders}
              onChange={(e) => setForm({ ...form, sanitizeSensitiveHeaders: e.target.checked })}
            />
            <span>Redact sensitive HTTP headers (Authorization, Cookie, Set-Cookie, X-API-Key)</span>
          </label>
        </div>

        <div className="flex items-center gap-3 pt-2">
          <button
            type="submit"
            className="h-8 px-4 bg-[#1D5CA4] hover:bg-[#174C88] text-white text-[12px] font-medium rounded-sm cursor-pointer"
          >
            Save Preferences
          </button>
          {savedMsg && (
            <span className="text-[12px] text-[#1E6B3A] dark:text-[#74C690]">{savedMsg}</span>
          )}
        </div>
      </form>

      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43] p-4 flex items-start gap-2.5 text-[12px]">
        <ShieldCheck className="w-4 h-4 shrink-0 text-[#1D5CA4] dark:text-[#7AB3F0] mt-0.5" />
        <div className="space-y-1">
          <div className="font-semibold">Privacy &amp; Permission Notice</div>
          <p className="text-[#70757A] dark:text-[#9AA0A6] leading-relaxed">
            {status?.privacyNotice ||
              'NetClassify analyzes packet metadata and plaintext protocols only. Encrypted TLS/HTTPS payloads are never decrypted or forged.'}
          </p>
        </div>
      </section>
    </div>
  );
}
