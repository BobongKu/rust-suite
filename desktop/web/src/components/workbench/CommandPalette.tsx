import * as React from "react";
import {
  Check,
  FolderOpen,
  Globe,
  HardDrive,
  Languages,
  LayoutPanelLeft,
  Moon,
  Palette,
  Save,
  ScrollText,
  Search,
  Settings,
  Sun,
  Type,
  Waypoints,
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import type { ToolId } from "@/bridge/types";
import { usePreferences, type ToolTabsMode } from "@/lib/preferences";
import { THEME_PRESETS } from "@/lib/themes";
import { formatShortcut } from "@/lib/platform";

interface CommandItem {
  id: string;
  label: string;
  group: string;
  keywords?: string;
  shortcut?: string;
  meta?: string;
  checked?: boolean;
  icon?: React.ReactNode;
  onRun: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelectTool: (tool: ToolId) => void;
  onLaunchBrowser: () => void;
  onOpenSettings: (page?: string) => void;
  onOpenEventLog?: () => void;
  onCycleToolTabsMode?: () => void;
  toolTabsMode?: ToolTabsMode;
  dark: boolean;
  onToggleTheme: () => void;
  onSaveProject?: () => void;
  onOpenSaveAs?: () => void;
  onOpenProjectSwitcher?: () => void;
}

const TOOL_TABS_LABEL_KEYS: Record<ToolTabsMode, TranslationKey> = {
  vertical: "settings.verticalTabs",
  "text-icon": "settings.textIconTabs",
  text: "settings.textTabs",
  icon: "settings.iconTabs",
};

export function CommandPalette({
  open,
  onOpenChange,
  onSelectTool,
  onLaunchBrowser,
  onOpenSettings,
  onOpenEventLog,
  onCycleToolTabsMode,
  toolTabsMode = "vertical",
  dark,
  onToggleTheme,
  onSaveProject,
  onOpenSaveAs,
  onOpenProjectSwitcher,
}: CommandPaletteProps) {
  const { locale, setLocale, t } = useI18n();
  const { prefs, updatePrefs } = usePreferences();
  const [query, setQuery] = React.useState("");
  const [activeIndex, setActiveIndex] = React.useState(0);
  const listboxRef = React.useRef<HTMLDivElement | null>(null);

  const groupThemes = t("palette.groupThemes");

  const items: CommandItem[] = React.useMemo(() => {
    const groupNavigate = t("palette.groupNavigate");
    const groupActions = t("palette.groupActions");
    const groupSettings = t("palette.groupSettings");

    const themeItems: CommandItem[] = THEME_PRESETS.map((preset) => {
      const selected = prefs.colorTheme === preset.id;
      const modeLabel = preset.mode === "light" ? t("settings.light") : t("settings.dark");
      return {
        id: `theme-${preset.id}`,
        group: groupThemes,
        label: locale === "ko" ? preset.koName : preset.name,
        keywords: `theme color palette ${preset.id} ${preset.name} ${preset.koName} ${preset.mode} ${preset.description} ${preset.koDescription} 테마 색상 팔레트 ${preset.mode === "light" ? "라이트" : "다크"}`,
        meta: modeLabel,
        checked: selected,
        icon: (
          <span
            aria-hidden="true"
            className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-xs border"
            style={{
              backgroundColor: preset.preview.canvas,
              borderColor: preset.preview.border,
            }}
          >
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{ backgroundColor: preset.preview.accent }}
            />
          </span>
        ),
        onRun: () => updatePrefs({ colorTheme: preset.id }),
      };
    });

    return [
      {
        id: "go-target",
        group: groupNavigate,
        label: t("palette.goTarget"),
        keywords: "target site map scope 타겟 사이트 맵 스코프",
        shortcut: "Ctrl+Shift+T",
        onRun: () => onSelectTool("target"),
      },
      {
        id: "go-intruder",
        group: groupNavigate,
        label: t("palette.goIntruder"),
        keywords: "intruder attack payload 인트루더 공격",
        shortcut: "Ctrl+Shift+I",
        onRun: () => onSelectTool("intruder"),
      },
      {
        id: "go-proxy",
        group: groupNavigate,
        label: t("palette.goProxy"),
        keywords: "proxy intercept history capture 프록시 인터셉트 히스토리 캡처",
        shortcut: "Ctrl+Shift+P",
        onRun: () => onSelectTool("proxy"),
      },
      {
        id: "go-tcp",
        group: groupNavigate,
        label: t("palette.goTcp"),
        keywords: "tcp tls socks5 mqtt grpc protobuf binary non-http capture port forward 프로토콜 바이너리 캡처 포트 포워딩 소켓",
        shortcut: "Ctrl+Shift+B",
        onRun: () => onSelectTool("tcp"),
      },
      {
        id: "go-repeater",
        group: groupNavigate,
        label: t("palette.goRepeater"),
        keywords: "repeater request send 리피터 요청",
        shortcut: "Ctrl+Shift+R",
        onRun: () => onSelectTool("repeater"),
      },
      {
        id: "go-collaborator",
        group: groupNavigate,
        label: t("palette.goCollaborator"),
        keywords: "collaborator oast dns 콜라보레이터",
        onRun: () => onSelectTool("collaborator"),
      },
      {
        id: "go-sequencer",
        group: groupNavigate,
        label: t("palette.goSequencer"),
        keywords: "sequencer entropy token 시퀀서 엔트로피",
        onRun: () => onSelectTool("sequencer"),
      },
      {
        id: "go-decoder",
        group: groupNavigate,
        label: t("palette.openDecoder"),
        keywords: "decoder recipe encode decode transform 디코더 레시피",
        onRun: () => onSelectTool("decoder"),
      },
      {
        id: "go-comparer",
        group: groupNavigate,
        label: t("palette.goComparer"),
        keywords: "comparer diff words bytes 비교기",
        onRun: () => onSelectTool("comparer"),
      },
      {
        id: "go-logger",
        group: groupNavigate,
        label: t("palette.goLogger"),
        keywords: "logger traffic log 로거 로그",
        shortcut: "Ctrl+Shift+L",
        onRun: () => onSelectTool("logger"),
      },
      {
        id: "go-organizer",
        group: groupNavigate,
        label: t("palette.goOrganizer"),
        keywords: "organizer collections inbox 오거나이저 컬렉션",
        shortcut: "Ctrl+Shift+O",
        onRun: () => onSelectTool("organizer"),
      },
      {
        id: "go-mcp",
        group: groupNavigate,
        label: t("palette.goMcp"),
        keywords: "mcp server ai agent capture routing plugin skills claude opencode dsh cursor antigravity codex bridge tools 서버 에이전트 캡처 자동 라우팅 플러그인 스킬 연동",
        shortcut: "Ctrl+Shift+M",
        onRun: () => onSelectTool("mcp"),
      },
      {
        id: "set-editor-font",
        group: groupSettings,
        label: t("palette.changeFont"),
        keywords: "font editor mono 글꼴 편집기",
        icon: <Type className="h-3.5 w-3.5" aria-hidden="true" />,
        onRun: () => onOpenSettings("ui.editor.font"),
      },
      {
        id: "set-charset",
        group: groupSettings,
        label: t("palette.characterSets"),
        keywords: "charset encoding utf-8 euc-kr cp949 문자 인코딩",
        icon: <Languages className="h-3.5 w-3.5" aria-hidden="true" />,
        onRun: () => onOpenSettings("ui.charset"),
      },
      {
        id: "set-proxy-listeners",
        group: groupSettings,
        label: t("palette.proxyListeners"),
        keywords: "proxy listener port 프록시 리스너",
        icon: <Waypoints className="h-3.5 w-3.5" aria-hidden="true" />,
        onRun: () => onOpenSettings("tools.proxy"),
      },
      ...(locale !== "ko"
        ? [
            {
              id: "act-lang-ko",
              group: groupActions,
              label: t("palette.switchLanguageKo"),
              keywords: "language locale korean ko 한국어 언어",
              icon: <Languages className="h-3.5 w-3.5" aria-hidden="true" />,
              onRun: () => setLocale("ko"),
            },
          ]
        : []),
      ...(onSaveProject
        ? [
            {
              id: "act-project-save",
              group: groupActions,
              label: t("palette.saveProject"),
              keywords: "project session save 저장 세션 프로젝트",
              shortcut: formatShortcut("Mod+S"),
              icon: <Save className="h-3.5 w-3.5" aria-hidden="true" />,
              onRun: onSaveProject,
            },
          ]
        : []),
      ...(onOpenSaveAs
        ? [
            {
              id: "act-project-save-as",
              group: groupActions,
              label: t("palette.saveProjectAs"),
              keywords: "project session save as copy 다른 이름으로 저장 세션",
              shortcut: formatShortcut("Mod+Shift+S"),
              icon: <HardDrive className="h-3.5 w-3.5" aria-hidden="true" />,
              onRun: onOpenSaveAs,
            },
          ]
        : []),
      ...(onOpenProjectSwitcher
        ? [
            {
              id: "act-project-switch",
              group: groupActions,
              label: t("palette.switchProject"),
              keywords: "project session open new recent 프로젝트 열기 전환 새 세션",
              icon: <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />,
              onRun: onOpenProjectSwitcher,
            },
          ]
        : []),
      ...(locale !== "en"
        ? [
            {
              id: "act-lang-en",
              group: groupActions,
              label: t("palette.switchLanguageEn"),
              keywords: "language locale english en 영어 언어",
              icon: <Languages className="h-3.5 w-3.5" aria-hidden="true" />,
              onRun: () => setLocale("en"),
            },
          ]
        : []),
      {
        id: "act-tool-tabs",
        group: groupActions,
        label: t("palette.toggleToolTabs", { mode: t(TOOL_TABS_LABEL_KEYS[toolTabsMode]) }),
        keywords: "tabs sidebar vertical tool 탭 사이드바",
        icon: <LayoutPanelLeft className="h-3.5 w-3.5" aria-hidden="true" />,
        onRun: () => onCycleToolTabsMode?.(),
      },
      {
        id: "act-event-log",
        group: groupActions,
        label: t("palette.openEventLog"),
        keywords: "event log alert 이벤트 로그",
        icon: <ScrollText className="h-3.5 w-3.5" aria-hidden="true" />,
        onRun: () => onOpenEventLog?.(),
      },
      {
        id: "act-browser",
        group: groupActions,
        label: t("palette.openBrowser"),
        keywords: "browser chromium 브라우저",
        icon: <Globe className="h-3.5 w-3.5" aria-hidden="true" />,
        onRun: onLaunchBrowser,
      },
      {
        id: "act-settings",
        group: groupActions,
        label: t("palette.openSettings"),
        keywords: "settings preferences 설정",
        shortcut: formatShortcut("Mod+,"),
        icon: <Settings className="h-3.5 w-3.5" aria-hidden="true" />,
        onRun: () => onOpenSettings("tools.proxy"),
      },
      {
        id: "act-theme",
        group: groupActions,
        label: dark ? t("shell.switchToLight") : t("shell.switchToDark"),
        keywords: "theme dark light 테마 다크 라이트",
        icon: dark ? (
          <Sun className="h-3.5 w-3.5" aria-hidden="true" />
        ) : (
          <Moon className="h-3.5 w-3.5" aria-hidden="true" />
        ),
        onRun: onToggleTheme,
      },
      ...themeItems,
    ];
  }, [
    dark,
    groupThemes,
    locale,
    onCycleToolTabsMode,
    onLaunchBrowser,
    onOpenEventLog,
    onOpenSettings,
    onSelectTool,
    onToggleTheme,
    prefs.colorTheme,
    setLocale,
    t,
    toolTabsMode,
    updatePrefs,
  ]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((i) =>
      `${i.group} ${i.label} ${i.keywords ?? ""}`.toLowerCase().includes(q),
    );
  }, [items, query]);

  const groupedSections = React.useMemo(() => {
    const sections: { group: string; entries: { item: CommandItem; flatIndex: number }[] }[] = [];
    const sectionMap = new Map<string, { item: CommandItem; flatIndex: number }[]>();
    filtered.forEach((item, flatIndex) => {
      let bucket = sectionMap.get(item.group);
      if (!bucket) {
        bucket = [];
        sectionMap.set(item.group, bucket);
        sections.push({ group: item.group, entries: bucket });
      }
      bucket.push({ item, flatIndex });
    });
    return sections;
  }, [filtered]);

  React.useEffect(() => {
    setActiveIndex(0);
  }, [query, open]);

  React.useEffect(() => {
    const container = listboxRef.current;
    if (!container) return;
    const activeEl = container.querySelector<HTMLElement>(`[data-palette-index="${activeIndex}"]`);
    activeEl?.scrollIntoView({ block: "nearest" });
  }, [activeIndex, open]);

  const executeItem = React.useCallback(
    (item: CommandItem) => {
      item.onRun();
      onOpenChange(false);
      setQuery("");
    },
    [onOpenChange],
  );

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing || e.keyCode === 229 || filtered.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((idx) => (idx + 1) % filtered.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((idx) => (idx - 1 + filtered.length) % filtered.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      const chosen = filtered[activeIndex] ?? filtered[0];
      if (chosen) executeItem(chosen);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg p-0 overflow-hidden" hideClose>
        <DialogTitle className="sr-only">{t("shell.commandPalette")}</DialogTitle>
        <DialogDescription className="sr-only">
          {t("palette.placeholder")}
        </DialogDescription>
        <div className="flex items-center gap-2 border-b border-border px-3 py-2 focus-within:ring-2 focus-within:ring-inset focus-within:ring-ring">
          <Search className="h-4 w-4 text-muted-foreground shrink-0" aria-hidden="true" />
          <Input
            autoFocus
            role="combobox"
            aria-expanded={true}
            aria-controls="rs-cmd-list"
            aria-activedescendant={
              filtered[activeIndex] ? `rs-cmd-${filtered[activeIndex].id}` : undefined
            }
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={t("palette.placeholder")}
            aria-label={t("palette.placeholder")}
            className="h-7 flex-1 border-0 bg-transparent px-1 shadow-none focus-visible:ring-0 focus-visible:ring-offset-0"
          />
          <button
            type="button"
            onClick={() => onOpenChange(false)}
            aria-label={t("common.close")}
            className="inline-flex items-center rounded-sm border border-border bg-secondary px-1.5 py-0.5 font-mono text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            ESC
          </button>
        </div>
        <div
          id="rs-cmd-list"
          ref={listboxRef}
          role="listbox"
          aria-label={t("shell.commandPalette")}
          className="max-h-80 overflow-y-auto overscroll-contain p-1.5 pb-2 flex flex-col gap-1"
        >
          {filtered.length === 0 ? (
            <div className="flex flex-col items-center gap-2 py-8 text-center text-xs text-muted-foreground">
              <span>{t("palette.noResults")}</span>
              {query && (
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => setQuery("")}
                >
                  {t("shell.clearFilter")}
                </Button>
              )}
            </div>
          ) : (
            groupedSections.map((section, sectionIdx) => (
              <div
                key={section.group}
                role="group"
                aria-label={section.group}
                className={cn(
                  "flex flex-col gap-0.5",
                  sectionIdx > 0 && "border-t border-border pt-1.5",
                )}
              >
                <div className="flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-muted-foreground">
                  {section.group === groupThemes && (
                    <Palette className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                  )}
                  <span>{section.group}</span>
                </div>
                {section.entries.map(({ item, flatIndex }) => {
                  const active = flatIndex === activeIndex;
                  return (
                    <Button
                      key={item.id}
                      id={`rs-cmd-${item.id}`}
                      tabIndex={-1}
                      data-palette-index={flatIndex}
                      type="button"
                      role="option"
                      aria-selected={active}
                      variant="ghost"
                      size="default"
                      onMouseEnter={() => setActiveIndex(flatIndex)}
                      onClick={() => executeItem(item)}
                      className={cn(
                        "w-full justify-between px-2.5 text-left font-normal text-foreground",
                        active &&
                          "bg-[var(--selection-bg)] text-[var(--selection-fg)] hover:bg-[var(--selection-bg)] hover:text-[var(--selection-fg)]",
                      )}
                    >
                      <span className="inline-flex min-w-0 items-center gap-2">
                        {item.icon && (
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center",
                              active ? "text-[var(--selection-fg)]" : "text-muted-foreground",
                            )}
                          >
                            {item.icon}
                          </span>
                        )}
                        <span className="truncate">{item.label}</span>
                      </span>
                      <span className="inline-flex shrink-0 items-center gap-2">
                        {item.meta && (
                          <span
                            className={cn(
                              "text-xs",
                              active ? "text-[var(--selection-fg)]/85" : "text-muted-foreground",
                            )}
                          >
                            {item.meta}
                          </span>
                        )}
                        {item.checked && (
                          <Check
                            aria-hidden="true"
                            className={cn(
                              "h-3.5 w-3.5 shrink-0",
                              active ? "text-[var(--selection-fg)]" : "text-[var(--selection-solid)]",
                            )}
                          />
                        )}
                        {item.shortcut && (
                          <Badge
                            variant="secondary"
                            className={cn(
                              "font-mono text-xs",
                              active
                                ? "border-[var(--selection-border)] bg-[var(--selection-fg)]/12 text-[var(--selection-fg)]"
                                : "text-muted-foreground",
                            )}
                          >
                            {item.shortcut}
                          </Badge>
                        )}
                      </span>
                    </Button>
                  );
                })}
              </div>
            ))
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
