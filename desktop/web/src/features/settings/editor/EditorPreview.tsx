import * as React from "react";
import { cn } from "@/lib/utils";
import { usePreferences } from "@/lib/preferences";

export function EditorPreview() {
  const { prefs } = usePreferences();
  const editorPreviewRows = React.useMemo(() => {
    const crlf = prefs.editorShowInvisibles ? "\\r\\n" : "";
    const indent = " ".repeat(prefs.editorTabSize);
    const reqRows: { key: string; node: React.ReactNode }[] = [
      {
        key: "req-1",
        node: prefs.editorHighlightRequest ? (
          <>
            <span className="syn-m">GET</span> /shopping/block?tab=쇼핑블록 HTTP/2
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `GET /shopping/block?tab=쇼핑블록 HTTP/2${crlf}`
        ),
      },
      {
        key: "req-2",
        node: prefs.editorHighlightRequest ? (
          <>
            <span className="syn-h">Host</span>: shopping.naver.com
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `Host: shopping.naver.com${crlf}`
        ),
      },
      {
        key: "req-3",
        node: prefs.editorHighlightRequest ? (
          <>
            <span className="syn-h">Content-Type</span>: application/json; charset=utf-8
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `Content-Type: application/json; charset=utf-8${crlf}`
        ),
      },
      {
        key: "sep-1",
        node: <span className="syn-d">{crlf || " "}</span>,
      },
      {
        key: "resp-1",
        node: prefs.editorHighlightResponse ? (
          <>
            <span className="syn-m">HTTP/2 200 OK</span>
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `HTTP/2 200 OK${crlf}`
        ),
      },
      {
        key: "resp-2",
        node: prefs.editorHighlightResponse ? (
          <>
            <span className="syn-h">content-type</span>: application/json; charset=utf-8
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `content-type: application/json; charset=utf-8${crlf}`
        ),
      },
      {
        key: "sep-2",
        node: <span className="syn-d">{crlf || " "}</span>,
      },
    ];

    const bodyRows: { key: string; node: React.ReactNode }[] = prefs.editorPrettyJsonXml
      ? [
          {
            key: "json-open",
            node: prefs.editorHighlightResponse ? <span className="syn-p">{"{"}</span> : "{",
          },
          {
            key: "json-title",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"title"</span>
                <span className="syn-p">:</span> <span className="syn-s">"쇼핑블록"</span>
                <span className="syn-p">,</span>
              </>
            ) : (
              `${indent}"title": "쇼핑블록",`
            ),
          },
          {
            key: "json-items",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"count"</span>
                <span className="syn-p">:</span> <span className="syn-n">42</span>
                <span className="syn-p">,</span>
              </>
            ) : (
              `${indent}"count": 42,`
            ),
          },
          {
            key: "json-active",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"active"</span>
                <span className="syn-p">:</span> <span className="syn-b">true</span>
                <span className="syn-p">,</span>
              </>
            ) : (
              `${indent}"active": true,`
            ),
          },
          {
            key: "json-error",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"error"</span>
                <span className="syn-p">:</span> <span className="syn-z">null</span>
              </>
            ) : (
              `${indent}"error": null`
            ),
          },
          {
            key: "json-close",
            node: prefs.editorHighlightResponse ? <span className="syn-p">{"}"}</span> : "}",
          },
        ]
      : [
          {
            key: "json-min",
            node: prefs.editorHighlightResponse ? (
              <>
                <span className="syn-p">{"{"}</span>
                <span className="syn-k">"title"</span>
                <span className="syn-p">:</span>
                <span className="syn-s">"쇼핑블록"</span>
                <span className="syn-p">,</span>
                <span className="syn-k">"count"</span>
                <span className="syn-p">:</span>
                <span className="syn-n">42</span>
                <span className="syn-p">,</span>
                <span className="syn-k">"active"</span>
                <span className="syn-p">:</span>
                <span className="syn-b">true</span>
                <span className="syn-p">,</span>
                <span className="syn-k">"error"</span>
                <span className="syn-p">:</span>
                <span className="syn-z">null</span>
                <span className="syn-p">{"}"}</span>
              </>
            ) : (
              '{"title":"쇼핑블록","count":42,"active":true,"error":null}'
            ),
          },
        ];

    return [...reqRows, ...bodyRows].map((row, index) => ({
      ...row,
      num: index + 1,
    }));
  }, [
    prefs.editorShowInvisibles,
    prefs.editorPrettyJsonXml,
    prefs.editorTabSize,
    prefs.editorHighlightRequest,
    prefs.editorHighlightResponse,
  ]);

  return (
    <div className="flex flex-col gap-1.5 pt-1">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-foreground">
          Live HTTP + Korean preview
        </span>
        <span className="font-mono text-xs tabular-nums text-muted-foreground">
          {prefs.editorFontFamily} {prefs.editorFontSize}pt / lh{" "}
          {prefs.editorLineHeight}
        </span>
      </div>
      <div
        tabIndex={0}
        role="region"
        aria-label="Live HTTP and Korean editor preview"
        className="overflow-auto overscroll-contain rounded-md border border-border bg-card p-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        style={{ tabSize: prefs.editorTabSize }}
      >
        <div
          className={cn(
            "http-editor-text",
            prefs.editorWordWrap
              ? "whitespace-pre-wrap break-all"
              : "whitespace-pre",
          )}
        >
          {editorPreviewRows.map((row) => (
            <div key={row.key} className="flex gap-3">
              {prefs.editorShowLineNumbers && (
                <span className="w-6 shrink-0 select-none text-right tabular-nums text-muted-foreground">
                  {row.num}
                </span>
              )}
              <span className="min-w-0 flex-1 text-foreground">
                {row.node}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
