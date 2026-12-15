import { ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { Spinner } from "@/components/common";
import { Button, Card, Input, Label } from "@/components/ui";
import { useAuth } from "@/hooks/useAuth";
import { errorMessage } from "@/services/api";

const DEMO = [
  ["tier1@socassist.local", "Analyst@12345", "Tier 1 Analyst"],
  ["tier2@socassist.local", "Analyst@12345", "Tier 2 Analyst"],
  ["manager@socassist.local", "Manager@12345", "SOC Manager"],
  ["engineer@socassist.local", "Engineer@12345", "Security Engineer"],
  ["admin@socassist.local", "Admin@12345", "Administrator"],
];

export default function Login() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await login(email, password);
      navigate("/");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,_hsl(199_89%_56%/0.12),_transparent_60%)] p-4">
      <div className="w-full max-w-md">
        <div className="mb-6 flex flex-col items-center gap-2 text-center">
          <div className="rounded-xl bg-primary/15 p-3 text-primary">
            <ShieldCheck className="h-7 w-7" />
          </div>
          <h1 className="text-2xl font-semibold">SOCAssist AI</h1>
          <p className="text-sm text-muted-foreground">AI-powered context correlation & investigation assistant</p>
        </div>
        <Card className="p-6">
          <form className="space-y-4" onSubmit={submit}>
            <div className="space-y-1.5">
              <Label htmlFor="email">Email</Label>
              <Input id="email" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="password">Password</Label>
              <Input
                id="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
            {error && <p className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p>}
            <Button type="submit" className="w-full" disabled={busy}>
              {busy && <Spinner />} Sign in
            </Button>
          </form>
          <div className="mt-6 border-t pt-4">
            <p className="mb-2 text-xs font-medium text-muted-foreground">Demo accounts (seeded for local evaluation)</p>
            <div className="grid gap-1">
              {DEMO.map(([e, p, label]) => (
                <button
                  key={e}
                  type="button"
                  className="flex items-center justify-between rounded-md px-2 py-1.5 text-left text-xs hover:bg-accent"
                  onClick={() => {
                    setEmail(e);
                    setPassword(p);
                  }}
                >
                  <span>{label}</span>
                  <span className="font-mono text-muted-foreground">{e}</span>
                </button>
              ))}
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
