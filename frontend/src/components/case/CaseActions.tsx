import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpCircle, CheckCircle2, HelpCircle, Pencil, RotateCcw, UserPlus } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { toast } from "sonner";
import { Spinner } from "@/components/common";
import { Button, Dialog, DialogContent, Input, Label, Select, Textarea } from "@/components/ui";
import { DISPOSITIONS, humanize } from "@/lib/utils";
import { api, errorMessage } from "@/services/api";
import type { CaseDetail } from "@/types";

type Kind = "assign" | "escalate" | "info" | "close" | "reopen" | "status" | "edit" | null;

function FormDialog({
  open,
  onClose,
  title,
  description,
  onSubmit,
  pending,
  submitLabel,
  children,
  destructive,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  onSubmit: () => void;
  pending: boolean;
  submitLabel: string;
  children: ReactNode;
  destructive?: boolean;
}) {
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent title={title} description={description}>
        <form
          className="space-y-3"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            onSubmit();
          }}
        >
          {children}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant={destructive ? "destructive" : "default"} disabled={pending}>
              {pending && <Spinner />} {submitLabel}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function CaseActions({ c }: { c: CaseDetail }) {
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  const [kind, setKind] = useState<Kind>(null);
  const [text, setText] = useState("");
  const [assignee, setAssignee] = useState("");
  const [disposition, setDisposition] = useState("true_positive");
  const [status, setStatus] = useState("in_progress");
  const [rerun, setRerun] = useState(true);
  const [edit, setEdit] = useState({ title: c.title, severity: c.severity, description: c.description });

  const close = () => {
    setKind(null);
    setText("");
  };
  const done = (msg: string) => {
    toast.success(msg);
    qc.invalidateQueries({ queryKey: ["case", c.id] });
    qc.invalidateQueries({ queryKey: ["case-audit", c.id] });
    qc.invalidateQueries({ queryKey: ["cases"] });
    close();
  };
  const m = useMutation({
    mutationFn: async (): Promise<string> => {
      switch (kind) {
        case "assign":
          await api.assignCase(c.id, assignee || null);
          return "Case assigned";
        case "escalate":
          await api.escalate(c.id, text, assignee || null);
          return "Case escalated";
        case "info": {
          const r = await api.requestInfo(c.id, text, rerun);
          return r.investigation ? "Information requested – investigation re-running" : "Information requested";
        }
        case "close":
          await api.closeCase(c.id, disposition, text);
          return "Case closed";
        case "reopen":
          await api.reopenCase(c.id, text);
          return "Case reopened";
        case "status":
          await api.setStatus(c.id, status, text);
          return `Status set to ${humanize(status)}`;
        case "edit":
          await api.updateCase(c.id, edit);
          return "Case updated";
        default:
          return "";
      }
    },
    onSuccess: done,
    onError: (e) => toast.error(errorMessage(e)),
  });

  const isClosed = c.status === "closed";
  const userSelect = (
    <div className="space-y-1">
      <Label>Assignee</Label>
      <Select value={assignee} onChange={(e) => setAssignee(e.target.value)}>
        <option value="">{kind === "escalate" ? "Keep current assignee" : "Unassigned"}</option>
        {users.data?.map((u) => (
          <option key={u.id} value={u.id}>
            {u.full_name}
          </option>
        ))}
      </Select>
    </div>
  );

  return (
    <>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={() => (setAssignee(c.assignee?.id ?? ""), setKind("assign"))}>
          <UserPlus /> Assign
        </Button>
        <Button size="sm" variant="outline" onClick={() => setKind("edit")}>
          <Pencil /> Edit
        </Button>
        {!isClosed && (
          <>
            <Button size="sm" variant="outline" onClick={() => setKind("status")}>
              Status
            </Button>
            <Button size="sm" variant="outline" onClick={() => setKind("info")}>
              <HelpCircle /> Request info
            </Button>
            <Button size="sm" variant="outline" className="border-red-500/40 text-red-300" onClick={() => (setAssignee(""), setKind("escalate"))}>
              <ArrowUpCircle /> Escalate
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setKind("close")}>
              <CheckCircle2 /> Close
            </Button>
          </>
        )}
        {isClosed && (
          <Button size="sm" variant="outline" onClick={() => setKind("reopen")}>
            <RotateCcw /> Reopen
          </Button>
        )}
      </div>

      <FormDialog open={kind === "assign"} onClose={close} title="Assign case" onSubmit={() => m.mutate()} pending={m.isPending} submitLabel="Assign">
        {userSelect}
      </FormDialog>

      <FormDialog
        open={kind === "edit"}
        onClose={close}
        title="Edit case"
        onSubmit={() => m.mutate()}
        pending={m.isPending}
        submitLabel="Save"
      >
        <div className="space-y-1">
          <Label>Title</Label>
          <Input value={edit.title} onChange={(e) => setEdit({ ...edit, title: e.target.value })} minLength={3} required />
        </div>
        <div className="space-y-1">
          <Label>Severity</Label>
          <Select value={edit.severity} onChange={(e) => setEdit({ ...edit, severity: e.target.value as typeof edit.severity })}>
            {["low", "medium", "high", "critical"].map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </div>
        <div className="space-y-1">
          <Label>Description</Label>
          <Textarea rows={4} value={edit.description} onChange={(e) => setEdit({ ...edit, description: e.target.value })} />
        </div>
      </FormDialog>

      <FormDialog
        open={kind === "status"}
        onClose={close}
        title="Change status"
        onSubmit={() => m.mutate()}
        pending={m.isPending}
        submitLabel="Update"
      >
        <div className="space-y-1">
          <Label>New status</Label>
          <Select value={status} onChange={(e) => setStatus(e.target.value)}>
            {["open", "in_progress", "pending_review", "awaiting_info"]
              .filter((s) => s !== c.status)
              .map((s) => (
                <option key={s} value={s}>
                  {humanize(s)}
                </option>
              ))}
          </Select>
        </div>
        <div className="space-y-1">
          <Label>Comment (optional)</Label>
          <Textarea value={text} onChange={(e) => setText(e.target.value)} />
        </div>
      </FormDialog>

      <FormDialog
        open={kind === "escalate"}
        onClose={close}
        title="Escalate case"
        description={`Current tier: ${humanize(c.escalation_tier)}. Escalation moves the case to the next tier.`}
        onSubmit={() => m.mutate()}
        pending={m.isPending}
        submitLabel="Escalate"
        destructive
      >
        <div className="space-y-1">
          <Label>Reason</Label>
          <Textarea required minLength={3} value={text} onChange={(e) => setText(e.target.value)} placeholder="Why does this need escalation?" />
        </div>
        {userSelect}
      </FormDialog>

      <FormDialog
        open={kind === "info"}
        onClose={close}
        title="Request more information"
        description="Sets the case to Awaiting Info. Optionally re-run the investigation (loops back to IOC extraction and enrichment)."
        onSubmit={() => m.mutate()}
        pending={m.isPending}
        submitLabel="Submit request"
      >
        <div className="space-y-1">
          <Label>What information is needed?</Label>
          <Textarea required minLength={3} value={text} onChange={(e) => setText(e.target.value)} />
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={rerun} onChange={(e) => setRerun(e.target.checked)} /> Re-run investigation with latest data
        </label>
      </FormDialog>

      <FormDialog
        open={kind === "close"}
        onClose={close}
        title="Close case"
        description="Record the analyst disposition. Only an analyst can mark a compromise as confirmed."
        onSubmit={() => m.mutate()}
        pending={m.isPending}
        submitLabel="Close case"
      >
        <div className="space-y-1">
          <Label>Disposition</Label>
          <Select value={disposition} onChange={(e) => setDisposition(e.target.value)}>
            {DISPOSITIONS.map((d) => (
              <option key={d.value} value={d.value}>
                {d.label}
              </option>
            ))}
          </Select>
        </div>
        <div className="space-y-1">
          <Label>Closure summary</Label>
          <Textarea required minLength={3} value={text} onChange={(e) => setText(e.target.value)} placeholder="Verification performed, actions taken…" />
        </div>
      </FormDialog>

      <FormDialog open={kind === "reopen"} onClose={close} title="Reopen case" onSubmit={() => m.mutate()} pending={m.isPending} submitLabel="Reopen">
        <div className="space-y-1">
          <Label>Reason</Label>
          <Textarea required minLength={3} value={text} onChange={(e) => setText(e.target.value)} />
        </div>
      </FormDialog>
    </>
  );
}
