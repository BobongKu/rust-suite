import * as React from "react";
import { Columns2, Rows2, Square } from "lucide-react";
import { cn } from "@/lib/utils";
import { backend } from "@/bridge/client";
import { useI18n } from "@/lib/i18n";
import { usePreferences } from "@/lib/preferences";
import {
  publishLiveByteSelection,
  registerLiveEditableRequest,
  unregisterLiveEditableRequest,
} from "@/lib/liveSelection";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { MessageViewer, type MessageContextActions } from "./MessageViewer";
import { InspectorPanel } from "./InspectorPanel";

export type PairLayoutMode = "side" | "stack" | "tabs";

export interface MessagePairProps {
  requestTitle?: string;
  responseTitle?: string;
  requestRaw: string;
  responseRaw: string;
  editableRequest?: boolean;
  onChangeRequest?: (next: string) => void;
  defaultMode?: PairLayoutMode;
  allowRender?: boolean;
  requestHeaderExtra?: React.ReactNode;
  responseHeaderExtra?: React.ReactNode;
  contextActions?: MessageContextActions;
  entryId?: number;
  detectedCharset?: string;
  rawResponseBase64?: string;
  onSelectionChange?: (selected: string) => void;
  onSelectionBytesChange?: (bytes: Uint8Array | null, offset: number) => void;
  originalRequestRaw?: string;
  originalResponseRaw?: string;
  onSendToTool?: (tool: string, text: string) => void;
  onTargetExtracted?: (target: string) => void;
  showInspector?: boolean;
  requestTruncated?: boolean;
  responseTruncated?: boolean;
  requestTotalBytes?: number;
  responseTotalBytes?: number;
}

/**
 * Rust Suite MessagePair:
 * Request + Response (or Decoder Input + Output) with the 3-mode layout switch
 * (Side-by-side | Stacked | Tabbed) mounted on the Response header bar,
 * forwarding byte selections and editable request handlers to InspectorPanel.
 */
export function MessagePair({
  requestTitle,
  responseTitle,
  requestRaw,
  responseRaw,
  editableRequest = false,
  onChangeRequest,
  defaultMode = "side",
  allowRender = true,
  requestHeaderExtra,
  responseHeaderExtra,
  contextActions,
  entryId,
  detectedCharset,
  rawResponseBase64,
  onSelectionChange,
  onSelectionBytesChange,
  originalRequestRaw,
  originalResponseRaw,
  onSendToTool,
  onTargetExtracted,
  showInspector = false,
  requestTruncated = false,
  responseTruncated = false,
  requestTotalBytes,
  responseTotalBytes,
}: MessagePairProps) {
  const { t } = useI18n();
  const { prefs } = usePreferences();
  const resolvedRequestTitle = requestTitle ?? t("editor.request");
  const resolvedResponseTitle = responseTitle ?? t("editor.response");
  const pairId = React.useId();
  const [mode, setMode] = React.useState<PairLayoutMode>(defaultMode);
  const [activeTab, setActiveTab] = React.useState<"req" | "resp">("req");
  const reqTabRef = React.useRef<HTMLButtonElement | null>(null);
  const respTabRef = React.useRef<HTMLButtonElement | null>(null);

  const globalDefaultCharset = React.useMemo(() => {
    if (prefs.charsetMode === "specific" && prefs.charsetSpecific) {
      return prefs.charsetSpecific;
    }
    if (prefs.charsetMode === "utf8") return "UTF-8";
    if (prefs.charsetMode === "raw") return "raw";
    return "auto";
  }, [prefs.charsetMode, prefs.charsetSpecific]);

  const [reqCharset, setReqCharset] = React.useState(globalDefaultCharset);
  const [reqOverrideText, setReqOverrideText] = React.useState<string | null>(null);
  const [reqDetectedCharset, setReqDetectedCharset] = React.useState<string | undefined>(
    undefined,
  );
  const [reqTruncatedOverride, setReqTruncatedOverride] = React.useState<boolean | null>(null);
  const [reqLoadedBytes, setReqLoadedBytes] = React.useState<number>(256 * 1024);

  const [respCharset, setRespCharset] = React.useState(globalDefaultCharset);
  const [respOverrideText, setRespOverrideText] = React.useState<string | null>(null);
  const [respDetectedCharset, setRespDetectedCharset] = React.useState<string | undefined>(
    detectedCharset,
  );
  const [respTruncatedOverride, setRespTruncatedOverride] = React.useState<boolean | null>(null);
  const [respLoadedBytes, setRespLoadedBytes] = React.useState<number>(256 * 1024);

  const [selectedText, setSelectedText] = React.useState("");
  const [selectedBytes, setSelectedBytes] = React.useState<Uint8Array | null>(null);
  const [selectedBytesOffset, setSelectedBytesOffset] = React.useState(0);

  const reqSeqRef = React.useRef(0);
  const respSeqRef = React.useRef(0);

  React.useEffect(() => {
    reqSeqRef.current += 1;
    setReqCharset(globalDefaultCharset);
    setReqOverrideText(null);
    setReqDetectedCharset(undefined);
    setReqTruncatedOverride(null);
    setReqLoadedBytes(256 * 1024);
    if (entryId != null && globalDefaultCharset !== "auto") {
      const seq = reqSeqRef.current;
      void backend
        .decodeEntryBytes(entryId, "request", globalDefaultCharset, 256 * 1024)
        .then((decoded) => {
          if (reqSeqRef.current !== seq) return;
          if (decoded.text) setReqOverrideText(decoded.text);
          if (decoded.charset) setReqDetectedCharset(decoded.charset);
          if (typeof decoded.truncated === "boolean") setReqTruncatedOverride(decoded.truncated);
        })
        .catch(() => {});
    }
  }, [entryId, globalDefaultCharset]);

  React.useEffect(() => {
    respSeqRef.current += 1;
    setRespCharset(globalDefaultCharset);
    setRespOverrideText(null);
    setRespDetectedCharset(detectedCharset);
    setRespTruncatedOverride(null);
    setRespLoadedBytes(256 * 1024);
    if (globalDefaultCharset !== "auto") {
      const seq = respSeqRef.current;
      if (entryId != null) {
        void backend
          .decodeEntryBytes(entryId, "response", globalDefaultCharset, 256 * 1024)
          .then((decoded) => {
            if (respSeqRef.current !== seq) return;
            if (decoded.text) setRespOverrideText(decoded.text);
            if (decoded.charset) setRespDetectedCharset(decoded.charset);
            if (typeof decoded.truncated === "boolean") setRespTruncatedOverride(decoded.truncated);
          })
          .catch(() => {});
      } else if (rawResponseBase64) {
        void backend
          .decodeBase64WithCharset(rawResponseBase64, globalDefaultCharset, 256 * 1024)
          .then((decoded) => {
            if (respSeqRef.current !== seq) return;
            if (decoded.text) setRespOverrideText(decoded.text);
            if (decoded.charset) setRespDetectedCharset(decoded.charset);
            if (typeof decoded.truncated === "boolean") setRespTruncatedOverride(decoded.truncated);
          })
          .catch(() => {});
      }
    }
  }, [entryId, responseRaw, rawResponseBase64, detectedCharset, globalDefaultCharset]);

  const handleRequestCharsetChange = React.useCallback(
    async (cs: string) => {
      const seq = ++reqSeqRef.current;
      setReqCharset(cs);
      if (entryId != null) {
        try {
          const cap = reqLoadedBytes >= Number.MAX_SAFE_INTEGER / 2 ? null : reqLoadedBytes;
          const decoded = await backend.decodeEntryBytes(entryId, "request", cs, cap);
          if (reqSeqRef.current !== seq) return;
          if (decoded.text || !requestRaw) {
            setReqOverrideText(cs === "auto" && decoded.text === requestRaw ? null : decoded.text);
          } else {
            setReqOverrideText(null);
          }
          if (decoded.charset) {
            setReqDetectedCharset(decoded.charset);
          }
          if (typeof decoded.truncated === "boolean") {
            setReqTruncatedOverride(decoded.truncated);
          }
          return;
        } catch {
          if (reqSeqRef.current !== seq) return;
        }
      }
      setReqOverrideText(null);
      setReqDetectedCharset(cs === "auto" ? undefined : cs);
    },
    [entryId, requestRaw, reqLoadedBytes],
  );

  const handleResponseCharsetChange = React.useCallback(
    async (cs: string) => {
      const seq = ++respSeqRef.current;
      setRespCharset(cs);
      if (entryId != null) {
        try {
          const cap = respLoadedBytes >= Number.MAX_SAFE_INTEGER / 2 ? null : respLoadedBytes;
          const decoded = await backend.decodeEntryBytes(entryId, "response", cs, cap);
          if (respSeqRef.current !== seq) return;
          if (decoded.text || !responseRaw) {
            setRespOverrideText(
              cs === "auto" && decoded.text === responseRaw ? null : decoded.text,
            );
          } else {
            setRespOverrideText(null);
          }
          if (decoded.charset) {
            setRespDetectedCharset(decoded.charset);
          }
          if (typeof decoded.truncated === "boolean") {
            setRespTruncatedOverride(decoded.truncated);
          }
          return;
        } catch {
          if (respSeqRef.current !== seq) return;
        }
      } else if (rawResponseBase64) {
        try {
          const cap = respLoadedBytes >= Number.MAX_SAFE_INTEGER / 2 ? null : respLoadedBytes;
          const decoded = await backend.decodeBase64WithCharset(rawResponseBase64, cs, cap);
          if (respSeqRef.current !== seq) return;
          if (decoded.text || !responseRaw) {
            setRespOverrideText(decoded.text);
          } else {
            setRespOverrideText(null);
          }
          if (decoded.charset) {
            setRespDetectedCharset(decoded.charset);
          }
          if (typeof decoded.truncated === "boolean") {
            setRespTruncatedOverride(decoded.truncated);
          }
          return;
        } catch {
          if (respSeqRef.current !== seq) return;
        }
      }
      setRespOverrideText(null);
      setRespDetectedCharset(cs === "auto" ? detectedCharset : cs);
    },
    [entryId, responseRaw, rawResponseBase64, detectedCharset, respLoadedBytes],
  );

  const handleRequestMorePart = React.useCallback(
    async (part: "request" | "response", nextMaxBytes: number | null) => {
      if (entryId == null) return;
      const cs = part === "request" ? reqCharset : respCharset;
      const seqRef = part === "request" ? reqSeqRef : respSeqRef;
      const seq = ++seqRef.current;
      try {
        const decoded = await backend.decodeEntryBytes(entryId, part, cs, nextMaxBytes);
        if (seqRef.current !== seq) return;
        if (part === "request") {
          setReqLoadedBytes(nextMaxBytes ?? Number.MAX_SAFE_INTEGER);
          setReqOverrideText(decoded.text);
          setReqTruncatedOverride(Boolean(decoded.truncated));
          if (decoded.charset) setReqDetectedCharset(decoded.charset);
        } else {
          setRespLoadedBytes(nextMaxBytes ?? Number.MAX_SAFE_INTEGER);
          setRespOverrideText(decoded.text);
          setRespTruncatedOverride(Boolean(decoded.truncated));
          if (decoded.charset) setRespDetectedCharset(decoded.charset);
        }
      } catch {
        /* ignore decode errors */
      }
    },
    [entryId, reqCharset, respCharset],
  );

  const handleSaveFullPart = React.useCallback(
    async (part: "request" | "response") => {
      const titleSlug = part === "request" ? "request" : "response";
      let content = part === "request" ? reqOverrideText ?? requestRaw : respOverrideText ?? responseRaw;
      const isTrunc =
        part === "request"
          ? (reqTruncatedOverride ?? requestTruncated)
          : (respTruncatedOverride ?? responseTruncated);
      if (isTrunc && entryId != null) {
        try {
          const cs = part === "request" ? reqCharset : respCharset;
          const decoded = await backend.decodeEntryBytes(entryId, part, cs, null);
          if (decoded.text) content = decoded.text;
        } catch {
          /* fall back to current content */
        }
      }
      if (!content) return;
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${titleSlug}${entryId != null ? `-${entryId}` : ""}.txt`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
    [
      entryId,
      reqCharset,
      respCharset,
      reqOverrideText,
      respOverrideText,
      requestRaw,
      responseRaw,
      reqTruncatedOverride,
      respTruncatedOverride,
      requestTruncated,
      responseTruncated,
    ],
  );

  const effectiveReqTruncated = reqTruncatedOverride ?? requestTruncated;
  const effectiveRespTruncated = respTruncatedOverride ?? responseTruncated;

  const handleChangeRequest = React.useCallback(
    (next: string) => {
      setReqOverrideText(null);
      onChangeRequest?.(next);
    },
    [onChangeRequest],
  );

  const effectiveRequestRaw = reqOverrideText ?? requestRaw;
  const effectiveResponseRaw = respOverrideText ?? responseRaw;

  // Keep editable request registered across side/stack/tabs mode switches so sibling InspectorPanel stays read-write
  React.useEffect(() => {
    if (editableRequest && onChangeRequest) {
      registerLiveEditableRequest(pairId, effectiveRequestRaw, handleChangeRequest);
      return () => {
        unregisterLiveEditableRequest(pairId);
      };
    }
    unregisterLiveEditableRequest(pairId);
  }, [pairId, editableRequest, onChangeRequest, effectiveRequestRaw, handleChangeRequest]);

  React.useEffect(() => {
    return () => {
      publishLiveByteSelection(pairId, null, 0);
    };
  }, [pairId]);

  const handleSelectionText = React.useCallback(
    (selected: string) => {
      setSelectedText(selected);
      onSelectionChange?.(selected);
    },
    [onSelectionChange],
  );

  const handleSelectionBytes = React.useCallback(
    (bytes: Uint8Array | null, offset: number) => {
      setSelectedBytes(bytes);
      setSelectedBytesOffset(offset);
      publishLiveByteSelection(pairId, bytes, offset);
      onSelectionBytesChange?.(bytes, offset);
    },
    [pairId, onSelectionBytesChange],
  );

  const handleTabListKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const next = activeTab === "req" ? "resp" : "req";
        setActiveTab(next);
        (next === "req" ? reqTabRef.current : respTabRef.current)?.focus();
      } else if (e.key === "Home") {
        e.preventDefault();
        setActiveTab("req");
        reqTabRef.current?.focus();
      } else if (e.key === "End") {
        e.preventDefault();
        setActiveTab("resp");
        respTabRef.current?.focus();
      }
    },
    [activeTab],
  );

  const layoutSwitch = (
    <div
      className="inline-flex items-center rounded-md border border-border/70 bg-secondary/80 p-0.5"
      role="group"
      aria-label={t("editor.messageViews")}
    >
      <button
        type="button"
        onClick={() => setMode("side")}
        aria-pressed={mode === "side"}
        aria-label={`${resolvedRequestTitle} | ${resolvedResponseTitle}`}
        title={`${resolvedRequestTitle} | ${resolvedResponseTitle}`}
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          mode === "side"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Columns2 className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      <button
        type="button"
        onClick={() => setMode("stack")}
        aria-pressed={mode === "stack"}
        aria-label={`${resolvedRequestTitle} / ${resolvedResponseTitle}`}
        title={`${resolvedRequestTitle} / ${resolvedResponseTitle}`}
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          mode === "stack"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Rows2 className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      <button
        type="button"
        onClick={() => setMode("tabs")}
        aria-pressed={mode === "tabs"}
        aria-label={t("editor.messageViews")}
        title={t("editor.messageViews")}
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          mode === "tabs"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Square className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </div>
  );

  const pairContent =
    mode === "tabs" ? (
      <div className="flex h-full min-h-0 flex-col bg-card">
        <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-2">
          <div
            className="flex h-full items-center gap-1"
            role="tablist"
            aria-label={t("editor.messageViews")}
            onKeyDown={handleTabListKeyDown}
          >
            <button
              ref={reqTabRef}
              type="button"
              role="tab"
              tabIndex={activeTab === "req" ? 0 : -1}
              aria-selected={activeTab === "req"}
              onClick={() => setActiveTab("req")}
              className={cn(
                "relative inline-flex h-full items-center px-3 text-xs font-semibold cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                activeTab === "req"
                  ? "text-foreground"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {resolvedRequestTitle}
              {activeTab === "req" && (
                <span className="absolute inset-x-1.5 bottom-0 h-0.5 rounded-full bg-[var(--tab-indicator)]" />
              )}
            </button>
            <button
              ref={respTabRef}
              type="button"
              role="tab"
              tabIndex={activeTab === "resp" ? 0 : -1}
              aria-selected={activeTab === "resp"}
              onClick={() => setActiveTab("resp")}
              className={cn(
                "relative inline-flex h-full items-center px-3 text-xs font-semibold cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                activeTab === "resp"
                  ? "text-foreground"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {resolvedResponseTitle}
              {activeTab === "resp" && (
                <span className="absolute inset-x-1.5 bottom-0 h-0.5 rounded-full bg-[var(--tab-indicator)]" />
              )}
            </button>
          </div>
          <div className="flex items-center gap-2">
            {responseHeaderExtra}
            {layoutSwitch}
          </div>
        </div>
        <div className="flex-1 min-h-0">
          {activeTab === "req" ? (
            <MessageViewer
              title={resolvedRequestTitle}
              value={effectiveRequestRaw}
              originalValue={originalRequestRaw}
              editable={editableRequest}
              onChange={onChangeRequest ? handleChangeRequest : undefined}
              hideTitleBar
              contextActions={contextActions}
              charset={reqCharset}
              detectedCharset={reqDetectedCharset}
              onCharsetChange={(cs) => void handleRequestCharsetChange(cs)}
              onSelectionChange={handleSelectionText}
              onSelectionBytesChange={handleSelectionBytes}
              onSendToTool={onSendToTool}
              onTargetExtracted={onTargetExtracted}
              messageKey={entryId}
              totalBytes={requestTotalBytes}
              backendTruncated={effectiveReqTruncated}
              onRequestMoreBytes={
                entryId != null ? (next) => handleRequestMorePart("request", next) : undefined
              }
              onSaveFull={entryId != null ? () => handleSaveFullPart("request") : undefined}
            />
          ) : (
            <MessageViewer
              title={resolvedResponseTitle}
              value={effectiveResponseRaw}
              originalValue={originalResponseRaw}
              allowRender={allowRender}
              hideTitleBar
              contextActions={contextActions}
              charset={respCharset}
              detectedCharset={respDetectedCharset}
              onCharsetChange={(cs) => void handleResponseCharsetChange(cs)}
              onSelectionChange={handleSelectionText}
              onSelectionBytesChange={handleSelectionBytes}
              onSendToTool={onSendToTool}
              messageKey={entryId}
              totalBytes={responseTotalBytes}
              backendTruncated={effectiveRespTruncated}
              onRequestMoreBytes={
                entryId != null ? (next) => handleRequestMorePart("response", next) : undefined
              }
              onSaveFull={entryId != null ? () => handleSaveFullPart("response") : undefined}
            />
          )}
        </div>
      </div>
    ) : (
      <ResizablePanelGroup
        direction={mode === "side" ? "horizontal" : "vertical"}
        className="h-full min-h-0"
      >
        <ResizablePanel defaultSize={50} minSize={20}>
          <MessageViewer
            title={resolvedRequestTitle}
            value={effectiveRequestRaw}
            originalValue={originalRequestRaw}
            editable={editableRequest}
            onChange={onChangeRequest ? handleChangeRequest : undefined}
            headerRight={requestHeaderExtra}
            contextActions={contextActions}
            charset={reqCharset}
            detectedCharset={reqDetectedCharset}
            onCharsetChange={(cs) => void handleRequestCharsetChange(cs)}
            onSelectionChange={handleSelectionText}
            onSelectionBytesChange={handleSelectionBytes}
            onSendToTool={onSendToTool}
            onTargetExtracted={onTargetExtracted}
            messageKey={entryId}
            totalBytes={requestTotalBytes}
            backendTruncated={effectiveReqTruncated}
            onRequestMoreBytes={
              entryId != null ? (next) => handleRequestMorePart("request", next) : undefined
            }
            onSaveFull={entryId != null ? () => handleSaveFullPart("request") : undefined}
          />
        </ResizablePanel>
        <ResizableHandle />
        <ResizablePanel defaultSize={50} minSize={20}>
          <MessageViewer
            title={resolvedResponseTitle}
            value={effectiveResponseRaw}
            originalValue={originalResponseRaw}
            allowRender={allowRender}
            headerRight={
              <>
                {responseHeaderExtra}
                {layoutSwitch}
              </>
            }
            contextActions={contextActions}
            charset={respCharset}
            detectedCharset={respDetectedCharset}
            onCharsetChange={(cs) => void handleResponseCharsetChange(cs)}
            onSelectionChange={handleSelectionText}
            onSelectionBytesChange={handleSelectionBytes}
            onSendToTool={onSendToTool}
            messageKey={entryId}
            totalBytes={responseTotalBytes}
            backendTruncated={effectiveRespTruncated}
            onRequestMoreBytes={
              entryId != null ? (next) => handleRequestMorePart("response", next) : undefined
            }
            onSaveFull={entryId != null ? () => handleSaveFullPart("response") : undefined}
          />
        </ResizablePanel>
      </ResizablePanelGroup>
    );

  if (!showInspector) {
    return pairContent;
  }

  return (
    <div className="flex h-full min-h-0">
      <div className="flex-1 min-w-0">{pairContent}</div>
      <aside
        aria-label={t("inspector.title")}
        className="h-full w-[320px] shrink-0 overflow-y-auto overscroll-contain border-l border-border bg-card"
      >
        <InspectorPanel
          requestRaw={effectiveRequestRaw}
          responseRaw={effectiveResponseRaw}
          editable={editableRequest}
          onRequestChange={onChangeRequest ? handleChangeRequest : undefined}
          selectedText={selectedText}
          selectedBytes={selectedBytes}
          selectedBytesOffset={selectedBytesOffset}
          onSendToDecoder={contextActions?.onSendToDecoder}
        />
      </aside>
    </div>
  );
}
