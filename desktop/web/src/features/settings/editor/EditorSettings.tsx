import { Type } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import {
  DEFAULT_HIDDEN_REQUEST_HEADERS,
  DEFAULT_REQUEST_VIEWS,
  DEFAULT_RESPONSE_VIEWS,
  usePreferences,
} from "@/lib/preferences";
import { Button } from "@/components/ui/button";
import { SwitchRow } from "../controls";
import { EditorPreview } from "./EditorPreview";
import { EditorViewsTable } from "./EditorViewsTable";
import { HeaderHideCard } from "./HeaderHideCard";
import { CharsetSettings } from "./CharsetSettings";

interface EditorSettingsProps {
  onChooseFont: () => void;
  onCharsetChanged?: () => void;
}

export function EditorSettings({ onChooseFont, onCharsetChanged }: EditorSettingsProps) {
  const { t } = useI18n();
  const { prefs, updatePrefs } = usePreferences();
  return (
    <div className="flex flex-col">
      {/* Message editor request views */}
      <EditorViewsTable
        title="Message editor request views"
        description="Adjust which views are available from the toolbar above each request and in which order they appear."
        views={prefs.requestViews}
        defaults={DEFAULT_REQUEST_VIEWS}
        onChange={(next) => updatePrefs({ requestViews: next })}
      />

      {/* Message editor response views */}
      <EditorViewsTable
        title="Message editor response views"
        description="Adjust which views are available from the toolbar above each response and in which order they appear."
        views={prefs.responseViews}
        defaults={DEFAULT_RESPONSE_VIEWS}
        onChange={(next) => updatePrefs({ responseViews: next })}
      />

      {/* HTTP message display */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div className="flex items-center gap-1.5">
          <Type className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          <h2 className="text-xs font-semibold text-foreground">
            HTTP message display
          </h2>
        </div>
        <p className="text-xs text-muted-foreground max-w-[78ch]">
          Use these settings to control how HTTP messages are displayed across
          Proxy, Repeater, Intruder, and Logger editors.
        </p>

        <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
          {/* Font summary + Change font ... button */}
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-xs font-medium text-foreground">Font:</span>
            <div
              className="min-w-[260px] flex-1 rounded-sm border border-input bg-card px-2.5 py-1.5 font-mono text-xs tabular-nums text-foreground"
              aria-label="Current HTTP message editor font"
            >
              {prefs.editorFontFamily} {prefs.editorFontSize}pt
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onChooseFont}
            >
              {t("settings.changeFont")}
            </Button>
          </div>

          {/* Core HTTP message display switches */}
          <div className="flex flex-col gap-3.5 border-t border-border pt-3">
            <SwitchRow
              label="Highlight request syntax"
              checked={prefs.editorHighlightRequest}
              onCheckedChange={(checked) =>
                updatePrefs({ editorHighlightRequest: checked })
              }
            />
            <SwitchRow
              label="Highlight response syntax"
              checked={prefs.editorHighlightResponse}
              onCheckedChange={(checked) =>
                updatePrefs({ editorHighlightResponse: checked })
              }
            />
            <SwitchRow
              label="Pretty print by default"
              checked={prefs.editorPrettyByDefault}
              onCheckedChange={(checked) =>
                updatePrefs({ editorPrettyByDefault: checked })
              }
            />
            <SwitchRow
              label="Show decoded text on hover"
              description="Displays an automatic URL, Base64, or HTML decoded tooltip when hovering over encoded values."
              checked={!prefs.hideDecodedOnHover}
              onCheckedChange={(checked) =>
                updatePrefs({ hideDecodedOnHover: !checked })
              }
            />
          </div>

          {/* Additional editor formatting preferences */}
          <div className="flex flex-col gap-3.5 border-t border-border pt-3">
            <SwitchRow
              label="Auto-beautify JSON and XML in Pretty view"
              checked={prefs.editorPrettyJsonXml}
              onCheckedChange={(checked) =>
                updatePrefs({ editorPrettyJsonXml: checked })
              }
            />
            <SwitchRow
              label="Show line numbers"
              checked={prefs.editorShowLineNumbers}
              onCheckedChange={(checked) =>
                updatePrefs({ editorShowLineNumbers: checked })
              }
            />
            <SwitchRow
              label="Word wrap by default"
              checked={prefs.editorWordWrap}
              onCheckedChange={(checked) =>
                updatePrefs({
                  editorWordWrap: checked,
                  requestViews: prefs.requestViews.map((v) =>
                    v.id === "hex" ? v : { ...v, wrap: checked },
                  ),
                  responseViews: prefs.responseViews.map((v) =>
                    v.id === "hex" ? v : { ...v, wrap: checked },
                  ),
                })
              }
            />
            <SwitchRow
              label="Show non-printable CRLF markers by default"
              checked={prefs.editorShowInvisibles}
              onCheckedChange={(checked) =>
                updatePrefs({ editorShowInvisibles: checked })
              }
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-foreground">
                Tab width
              </span>
              <div className="inline-flex gap-1 rounded-sm border border-border bg-secondary p-0.5">
                {([2, 4, 8] as const).map((tw) => (
                  <Button
                    key={tw}
                    type="button"
                    variant={prefs.editorTabSize === tw ? "default" : "ghost"}
                    size="xs"
                    aria-pressed={prefs.editorTabSize === tw}
                    onClick={() => updatePrefs({ editorTabSize: tw })}
                    className="h-6 rounded-xs px-2.5 font-mono text-xs"
                  >
                    {tw} spaces
                  </Button>
                ))}
              </div>
            </div>
          </div>
        </div>

        <EditorPreview />
      </section>

      <CharsetSettings onCharsetChanged={onCharsetChanged} />

      {/* HTTP message search */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div>
          <h2 className="text-xs font-semibold text-foreground">
            HTTP message search
          </h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Default search options used when opening the inline message viewer
            search bar.
          </p>
        </div>
        <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
          <SwitchRow
            label={t("filter.caseSensitive")}
            checked={prefs.searchCaseSensitiveDefault}
            onCheckedChange={(checked) =>
              updatePrefs({ searchCaseSensitiveDefault: checked })
            }
          />
          <SwitchRow
            label={t("filter.regex")}
            checked={prefs.searchRegexDefault}
            onCheckedChange={(checked) =>
              updatePrefs({ searchRegexDefault: checked })
            }
          />
          <SwitchRow
            label={t("editor.autoScroll")}
            checked={prefs.searchAutoScroll}
            onCheckedChange={(checked) =>
              updatePrefs({ searchAutoScroll: checked })
            }
          />
        </div>
      </section>

      {/* Hide request headers & Hide response headers */}
      <section className="flex flex-col gap-3 px-5 py-4">
        <div>
          <h2 className="text-xs font-semibold text-foreground">
            {t("settings.hideRequestHeaders")}
          </h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Configure noisy headers collapsed by the Message Editor eye-slash
            button. Raw bytes transmitted over the wire are never modified.
          </p>
        </div>

        <div className="flex flex-col gap-3">
          <HeaderHideCard
            idPrefix="req"
            title={t("settings.hideRequestHeaders")}
            toggleLabel="Hide listed headers by default in request viewer"
            enabled={prefs.hideRequestHeadersEnabled}
            headers={prefs.hiddenRequestHeaders}
            defaultHeaders={DEFAULT_HIDDEN_REQUEST_HEADERS}
            placeholder="Header name (e.g. Sec-Fetch-Site)"
            onToggle={(enabled) =>
              updatePrefs({ hideRequestHeadersEnabled: enabled })
            }
            onChangeHeaders={(next) =>
              updatePrefs({ hiddenRequestHeaders: next })
            }
          />

          <HeaderHideCard
            idPrefix="resp"
            title="Hide response headers"
            toggleLabel="Hide listed headers by default in response viewer"
            enabled={prefs.hideResponseHeadersEnabled}
            headers={prefs.hiddenResponseHeaders}
            placeholder="Header name (e.g. Report-To-Powered-By)"
            onToggle={(enabled) =>
              updatePrefs({ hideResponseHeadersEnabled: enabled })
            }
            onChangeHeaders={(next) =>
              updatePrefs({ hiddenResponseHeaders: next })
            }
          />
        </div>
      </section>
    </div>
  );
}
