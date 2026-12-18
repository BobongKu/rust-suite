import * as React from "react";
import { Keyboard, Search } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { filterHotkeys, HOTKEY_CATEGORIES, HOTKEYS } from "./hotkeys";

interface HotkeySettingsProps {
  hotkeyQuery: string;
  setHotkeyQuery: (query: string) => void;
}

export function HotkeySettings({ hotkeyQuery, setHotkeyQuery }: HotkeySettingsProps) {
  const { t } = useI18n();
  const filteredHotkeys = React.useMemo(() => filterHotkeys(hotkeyQuery, t), [hotkeyQuery, t]);

  return (
    <div className="flex flex-col gap-4 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <Keyboard className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          <h2 className="text-xs font-semibold text-foreground">
            {t("settings.hotkeys")}
          </h2>
        </div>
        <Badge variant="outline" className="text-xs tabular-nums">
          {t("hotkeys.count", { count: filteredHotkeys.length, total: HOTKEYS.length })}
        </Badge>
      </div>

      <p className="text-xs text-muted-foreground">
        {t("hotkeys.help")}
      </p>

      <div className="relative max-w-sm">
        <Input
          type="search"
          value={hotkeyQuery}
          onChange={(e) => setHotkeyQuery(e.target.value)}
          placeholder={t("hotkeys.filter")}
          aria-label={t("hotkeys.filter")}
          className="pr-8"
        />
        <Search className="pointer-events-none absolute right-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
      </div>

      {filteredHotkeys.length === 0 ? (
        <div className="flex flex-col items-center gap-2.5 rounded-md border border-border bg-background/50 p-6 text-center text-xs text-muted-foreground">
          <span>{t("hotkeys.empty", { query: hotkeyQuery })}</span>
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => setHotkeyQuery("")}
          >
            {t("shell.clearFilter")}
          </Button>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {HOTKEY_CATEGORIES.map((category) => {
            const rows = filteredHotkeys.filter((h) => h.category === category);
            if (rows.length === 0) return null;
            return (
              <div key={category} className="flex flex-col gap-1.5">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  {t(category)}
                </h3>
                <div
                  tabIndex={0}
                  role="region"
                  aria-label={t(category)}
                  className="overflow-auto overscroll-contain rounded-md border border-border bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                      <tr>
                        <th className="w-36 px-3 py-1.5 font-medium">{t("hotkeys.shortcut")}</th>
                        <th className="w-44 px-3 py-1.5 font-medium">{t("hotkeys.scope")}</th>
                        <th className="px-3 py-1.5 font-medium">{t("hotkeys.action")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((hk) => (
                        <tr
                          key={`${hk.category}-${hk.shortcut}-${hk.action}`}
                          className="border-b border-border/60 last:border-b-0"
                        >
                          <td className="px-3 py-2">
                            <Badge
                              variant="secondary"
                              className="font-mono text-xs font-medium text-foreground"
                            >
                              {hk.shortcut}
                            </Badge>
                          </td>
                          <td className="px-3 py-2 text-muted-foreground">
                            {t(hk.context)}
                          </td>
                          <td className="px-3 py-2 text-foreground">{t(hk.action)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
