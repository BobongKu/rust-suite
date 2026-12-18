import * as React from "react";
import { backend } from "@/bridge/client";
import type {
  ProjectOpenResultDto,
  ProjectSessionDto,
  ProjectStartupInfoDto,
  RecentProjectDto,
} from "@/bridge/types";

/** The active session owns its epoch. Late launcher replies must never replace a newly opened session. */
export function useProjectSession() {
  const [sessionReady, setSessionReady] = React.useState(false);
  const [projectSwitcherOpen, setProjectSwitcherOpen] = React.useState(false);
  const [startupInfo, setStartupInfo] = React.useState<ProjectStartupInfoDto | null>(null);
  const [startupError, setStartupError] = React.useState("");
  const [projectSession, setProjectSession] = React.useState<ProjectSessionDto | null>(null);
  const [projectEpoch, setProjectEpoch] = React.useState(0);
  const [recentProjects, setRecentProjects] = React.useState<RecentProjectDto[]>([]);

  React.useEffect(() => {
    if (sessionReady && !projectSwitcherOpen) return;
    let active = true;
    setStartupError("");
    void backend.projectStartupInfo().then(info => {
      if (!active) return;
      setStartupInfo(info);
      setStartupError(info.recentProjectsError ?? "");
      if (!sessionReady) setProjectSession(info.currentSession);
      setRecentProjects(info.recentProjects);
    }).catch(error => {
      if (active) setStartupError(error instanceof Error ? error.message : String(error));
    });
    return () => { active = false; };
  }, [sessionReady, projectSwitcherOpen]);

  const activate = React.useCallback((result: ProjectOpenResultDto) => {
    setProjectEpoch(n => n + 1);
    setProjectSession(result.session);
    setRecentProjects(result.recentProjects);
    setProjectSwitcherOpen(false);
    setSessionReady(true);
  }, []);

  return {
    sessionReady, projectEpoch, projectSession, setProjectSession, activate,
    startupInfo, startupError, recentProjects, setRecentProjects, projectSwitcherOpen, setProjectSwitcherOpen,
  };
}
