import * as React from "react";
import { Columns2, Rows2, Square } from "lucide-react";
import { cn } from "@/lib/utils";
import { backend } from "@/bridge/client";
import {
  publishLiveByteSelection,
  registerLiveEditableRequest,
  unregisterLiveEditableRequest,
} from "@/lib/preferences";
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
}

/**
 * Rust Suite MessagePair:
 * Request + Response (or Decoder Input + Output) with the 3-mode layout switch
 * (Side-by-side | Stacked | Tabbed) mounted on the Response header bar,
 * forwarding byte selections and editable request handlers to InspectorPanel.
 */
export function MessagePair({
  requestTitle = "Request",
  responseTitle = "Response",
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
}: MessagePairProps) {
  const pairId = React.useId();
  const [mode, setMode] = React.useState<PairLayoutMode>(defaultMode);
  const [activeTab, setActiveTab] = React.useState<"req" | "resp">("req");

  const [reqCharset, setReqCharset] = React.useState("auto");
  const [reqOverrideText, setReqOverrideText] = React.useState<string | null>(null);
  const [reqDetectedCharset, setReqDetectedCharset] = React.useState<string | undefined>(
    undefined,
  );

  const [respCharset, setRespCharset] = React.useState("auto");
  const [respOverrideText, setRespOverrideText] = React.useState<string | null>(null);
  const [respDetectedCharset, setRespDetectedCharset] = React.useState<string | undefined>(
    detectedCharset,
  );

  const [selectedText, setSelectedText] = React.useState("");
  const [selectedBytes, setSelectedBytes] = React.useState<Uint8Array | null>(null);
  const [selectedBytesOffset, setSelectedBytesOffset] = React.useState(0);

  const reqSeqRef = React.useRef(0);
  const respSeqRef = React.useRef(0);

  React.useEffect(() => {
    reqSeqRef.current += 1;
    setReqCharset("auto");
    setReqOverrideText(null);
    setReqDetectedCharset(undefined);
  }, [entryId, requestRaw]);

  React.useEffect(() => {
    respSeqRef.current += 1;
    setRespCharset("auto");
    setRespOverrideText(null);
    setRespDetectedCharset(detectedCharset);
  }, [entryId, responseRaw, rawResponseBase64, detectedCharset]);

  const handleRequestCharsetChange = React.useCallback(
    async (cs: string) => {
      const seq = ++reqSeqRef.current;
      setReqCharset(cs);
      if (entryId != null) {
        try {
          const decoded = await backend.decodeEntryBytes(entryId, "request", cs);
          if (reqSeqRef.current !== seq) return;
          if (decoded.text || !requestRaw) {
            setReqOverrideText(cs === "auto" && decoded.text === requestRaw ? null : decoded.text);
          } else {
            setReqOverrideText(null);
          }
          if (decoded.charset) {
            setReqDetectedCharset(decoded.charset);
          }
          return;
        } catch {
          if (reqSeqRef.current !== seq) return;
        }
      }
      setReqOverrideText(null);
      setReqDetectedCharset(cs === "auto" ? undefined : cs);
    },
    [entryId, requestRaw],
  );

  const handleResponseCharsetChange = React.useCallback(
    async (cs: string) => {
      const seq = ++respSeqRef.current;
      setRespCharset(cs);
      if (entryId != null) {
        try {
          const decoded = await backend.decodeEntryBytes(entryId, "response", cs);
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
          return;
        } catch {
          if (respSeqRef.current !== seq) return;
        }
      } else if (rawResponseBase64) {
        try {
          const decoded = await backend.decodeBase64WithCharset(rawResponseBase64, cs);
          if (respSeqRef.current !== seq) return;
          if (decoded.text || !responseRaw) {
            setRespOverrideText(decoded.text);
          } else {
            setRespOverrideText(null);
          }
          if (decoded.charset) {
            setRespDetectedCharset(decoded.charset);
          }
          return;
        } catch {
          if (respSeqRef.current !== seq) return;
        }
      }
      setRespOverrideText(null);
      setRespDetectedCharset(cs === "auto" ? detectedCharset : cs);
    },
    [entryId, responseRaw, rawResponseBase64, detectedCharset],
  );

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

  const layoutSwitch = (
    <div
      className="inline-flex items-center rounded-md border border-border/70 bg-secondary/80 p-0.5"
      role="group"
      aria-label="Message layout"
    >
      <button
        type="button"
        onClick={() => setMode("side")}
        aria-pressed={mode === "side"}
        aria-label="Side by side"
        title="Side by side"
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          mode === "side"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Columns2 className="h-3.5 w-3.5" />
      </button>
      <button
        type="button"
        onClick={() => setMode("stack")}
        aria-pressed={mode === "stack"}
        aria-label="Top and bottom"
        title="Stacked"
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          mode === "stack"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Rows2 className="h-3.5 w-3.5" />
      </button>
      <button
        type="button"
        onClick={() => setMode("tabs")}
        aria-pressed={mode === "tabs"}
        aria-label="Combined tabs"
        title="Tabs"
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-sm cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          mode === "tabs"
            ? "bg-background text-foreground shadow-2xs ring-1 ring-border/70"
            : "text-muted-foreground hover:text-foreground",
        )}
      >
        <Square className="h-3.5 w-3.5" />
      </button>
    </div>
  );

  const pairContent =
    mode === "tabs" ? (
      <div className="flex h-full min-h-0 flex-col bg-card">
        <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-2">
          <div className="flex h-full items-center gap-1" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "req"}
              onClick={() => setActiveTab("req")}
              className={cn(
                "relative inline-flex h-full items-center px-3 text-xs font-semibold cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                activeTab === "req"
                  ? "text-foreground"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {requestTitle}
              {activeTab === "req" && (
                <span className="absolute inset-x-1.5 bottom-0 h-0.5 rounded-full bg-[var(--tab-indicator)]" />
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "resp"}
              onClick={() => setActiveTab("resp")}
              className={cn(
                "relative inline-flex h-full items-center px-3 text-xs font-semibold cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                activeTab === "resp"
                  ? "text-foreground"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {responseTitle}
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
              title={requestTitle}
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
            />
          ) : (
            <MessageViewer
              title={responseTitle}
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
            title={requestTitle}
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
          />
        </ResizablePanel>
        <ResizableHandle />
        <ResizablePanel defaultSize={50} minSize={20}>
          <MessageViewer
            title={responseTitle}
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
        aria-label="Inspector"
        className="h-full w-[320px] shrink-0 overflow-y-auto border-l border-border bg-card"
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
