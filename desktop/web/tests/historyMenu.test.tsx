// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import type { HttpEntry } from "@/bridge/types";
import { ContextMenu, ContextMenuContent, ContextMenuTrigger } from "@/components/ui/context-menu";
import { HistoryMenuItems } from "@/components/workbench/HistoryMenuItems";
import { I18nProvider, en, ko } from "@/lib/i18n";

const entry: HttpEntry = {
  id: 1, tool: "Proxy", host: "localhost", port: 80, secure: false,
  method: "GET", url: "/", path: "/", query: "", hasParams: false, paramCount: 0,
  edited: false, statusCode: 204, length: 0, mimeType: "", extension: "", title: "",
  notes: "", tls: "", ip: "", time: "", listenerPort: 8080, responseTimeMs: 2,
  protocol: "HTTP/1.1", inScope: true, requestRaw: "GET / HTTP/1.1", responseRaw: "HTTP/1.1 204 No Content",
};

it.each(["ko", "en"] as const)("routes request and response separately in the %s history menu", async locale => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  const compare = vi.fn();
  const dict = locale === "ko" ? ko : en;
  const open = async (row: HttpEntry) => {
    await act(async () => root.render(
      <I18nProvider locale={locale}>
        <ContextMenu>
          <ContextMenuTrigger>History</ContextMenuTrigger>
          <ContextMenuContent>
            <HistoryMenuItems entry={row} actions={{ onSendToComparer: compare }}
              onOpenResponse={vi.fn()} onRequest={vi.fn()} onEditNote={vi.fn()} onHighlight={vi.fn()} />
          </ContextMenuContent>
        </ContextMenu>
      </I18nProvider>,
    ));
    await act(async () => {
      container.firstElementChild!.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true }));
    });
  };
  const item = (label: string) => [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')]
    .find(el => el.textContent?.trim() === label)!;
  const request = dict["common.sendToComparer"] + " (" + dict["editor.request"] + ")";
  const response = dict["common.sendToComparer"] + " (" + dict["editor.response"] + ")";
  try {
    await open(entry);
    await act(async () => item(request).click());
    await open(entry);
    await act(async () => item(response).click());
    expect(compare.mock.calls).toEqual([[entry.requestRaw], [entry.responseRaw]]);
    await open({ ...entry, statusCode: 0, responseRaw: "" });
    expect(item(request).getAttribute("aria-disabled")).toBeNull();
    expect(item(response).getAttribute("aria-disabled")).toBe("true");
    expect(item(dict["history.openResponse"]).getAttribute("aria-disabled")).toBe("true");
  } finally {
    await act(async () => root.unmount());
    container.remove();
    vi.unstubAllGlobals();
  }
});
