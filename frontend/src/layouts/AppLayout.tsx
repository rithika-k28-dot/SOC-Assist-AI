import { useQuery } from "@tanstack/react-query";
import {
  Bell,
  BookOpen,
  Bot,
  BriefcaseBusiness,
  FileText,
  LayoutDashboard,
  LogOut,
  KeyRound,
  Menu,
  Radio,
  ScrollText,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { SimulatedBadge, Spinner } from "@/components/common";
import { Badge, Button, Dialog, DialogContent, Input, Label } from "@/components/ui";
import { useAuth } from "@/hooks/useAuth";
import { useLive } from "@/hooks/useLiveEvents";
import { cn, ROLE_LABELS } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/live", label: "Live Operations", icon: Radio },
  { to: "/alerts", label: "SIEM Alerts", icon: Bell },
  { to: "/cases", label: "Case Management", icon: BriefcaseBusiness },
  { to: "/assistant", label: "AI Assistant", icon: Bot },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/knowledge", label: "Knowledge Base", icon: BookOpen },
  { to: "/audit", label: "Audit Log", icon: ScrollText, roles: ["admin", "soc_manager", "security_engineer"] },
  { to: "/settings", label: "Settings", icon: Settings },
];

function Dot({ ok, label, title }: { ok: boolean | null; label: string; title?: string }) {
  return (
    <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground" title={title}>
      <span
        className={cn(
          "h-2 w-2 rounded-full",
          ok === null ? "bg-slate-500" : ok ? "bg-emerald-400 shadow-[0_0_6px] shadow-emerald-400/60" : "bg-red-500",
        )}
      />
      {label}
    </span>
  );
}

function PasswordDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.changePassword(current, next);
      toast.success("Password changed");
      setCurrent("");
      setNext("");
      onOpenChange(false);
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="Change password" description="Use at least 12 characters.">
        <form className="space-y-3" onSubmit={submit}>
          <div className="space-y-1">
            <Label htmlFor="pw-current">Current password</Label>
            <Input id="pw-current" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="pw-new">New password</Label>
            <Input id="pw-new" type="password" autoComplete="new-password" required minLength={12} value={next} onChange={(e) => setNext(e.target.value)} />
          </div>
          <div className="flex justify-end">
            <Button type="submit" disabled={busy}>
              {busy && <Spinner />} Change password
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function AppLayout() {
  const { user, logout, hasRole } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [changingPassword, setChangingPassword] = useState(false);
  const live = useLive();
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, refetchInterval: 30_000 });
  const h = health.data;

  const sidebar = (
    <nav className="flex h-full flex-col">
      <div className="flex items-center gap-2 px-4 py-4">
        <div className="rounded-md bg-primary/15 p-1.5 text-primary">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div>
          <p className="text-sm font-semibold leading-tight">SOCAssist AI</p>
          <p className="text-[10px] text-muted-foreground">Investigation Assistant</p>
        </div>
      </div>
      <div className="flex-1 space-y-0.5 px-2">
        {NAV.filter((n) => !n.roles || hasRole(...n.roles)).map((n) => (
          <NavLink
            key={n.to}
            to={n.to}
            end={n.end}
            onClick={() => setOpen(false)}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                isActive && "bg-primary/10 font-medium text-primary hover:bg-primary/15 hover:text-primary",
              )
            }
          >
            <n.icon className="h-4 w-4" />
            {n.label}
          </NavLink>
        ))}
      </div>
      <div className="border-t p-3">
        <p className="truncate text-sm font-medium">{user?.full_name}</p>
        <p className="truncate text-[11px] text-muted-foreground">{ROLE_LABELS[user?.role ?? ""] ?? user?.role}</p>
        <Button variant="ghost" size="sm" className="mt-2 w-full justify-start" onClick={() => setChangingPassword(true)}>
          <KeyRound /> Change password
        </Button>
        <Button
          variant="ghost"
          size="sm"
          className="w-full justify-start"
          onClick={() => {
            logout();
            navigate("/login");
          }}
        >
          <LogOut /> Sign out
        </Button>
      </div>
    </nav>
  );

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r bg-card/50 lg:block">{sidebar}</aside>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <aside className="absolute left-0 top-0 h-full w-64 border-r bg-card">{sidebar}</aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex min-h-12 items-center gap-3 border-b bg-background/85 px-4 py-2 backdrop-blur">
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setOpen(!open)} aria-label="Toggle menu">
            {open ? <X /> : <Menu />}
          </Button>
          <div className="flex flex-1 flex-wrap items-center gap-x-4 gap-y-1">
            <Dot ok={h ? h.database.status === "connected" : null} label="PostgreSQL" />
            <Dot ok={h ? h.cache.status === "connected" : null} label="Redis" title={h?.cache.backend} />
            <Dot
              ok={h ? h.ollama.status === "connected" && !!h.ollama.model_available : null}
              label={`Ollama${h?.ollama.model ? ` · ${h.ollama.model}` : ""}`}
              title={h?.ollama.error}
            />
            <Dot
              ok={h && h.wazuh.configured ? !!h.wazuh.last_check?.connected : null}
              label={h?.wazuh.configured ? (h.wazuh.last_check?.connected ? "Wazuh connected" : "Wazuh not verified") : "Wazuh not configured"}
            />
          </div>
          {h?.demo_mode ? (
            <SimulatedBadge label="Demo mode" />
          ) : (
            <Badge variant={live.connected ? "success" : "destructive"}>
              <span className={cn("h-2 w-2 rounded-full", live.connected ? "animate-pulse bg-emerald-400" : "bg-red-500")} />
              {live.connected ? "LIVE" : "Reconnecting"}
            </Badge>
          )}
        </header>
        <main className="flex-1 p-4 md:p-6">
          <Outlet />
        </main>
      </div>
      <PasswordDialog open={changingPassword} onOpenChange={setChangingPassword} />
    </div>
  );
}
