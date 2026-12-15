import { AttackSurfaceView } from "@/components/workbench/AttackSurfaceView";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import type { HttpEntry, ScopeRuleDto } from "@/bridge/types";

export interface TargetViewProps {
  surfaceTrafficSignal: string;
  getEntryById: (id: number) => HttpEntry | undefined;
  scopeRules: ScopeRuleDto[];
  onSaveScope: (rules: ScopeRuleDto[]) => void;
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
}

export function TargetView({
  surfaceTrafficSignal,
  getEntryById,
  scopeRules,
  onSaveScope,
  makeContextActions,
}: TargetViewProps) {
  return (
    <div className="flex h-full flex-col overflow-hidden">
      <AttackSurfaceView
        surfaceTrafficSignal={surfaceTrafficSignal}
        getEntryById={getEntryById}
        scopeRules={scopeRules}
        onSaveScope={onSaveScope}
        makeContextActions={makeContextActions}
      />
    </div>
  );
}
