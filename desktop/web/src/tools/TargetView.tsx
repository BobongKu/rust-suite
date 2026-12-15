import { AttackSurfaceView } from "@/components/workbench/AttackSurfaceView";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import type { HttpEntry } from "@/bridge/types";

export interface TargetViewProps {
  entries: HttpEntry[];
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
}

export function TargetView({
  entries,
  makeContextActions,
}: TargetViewProps) {
  return (
    <div className="flex h-full flex-col overflow-hidden">
      <AttackSurfaceView
        entries={entries}
        makeContextActions={makeContextActions}
      />
    </div>
  );
}
