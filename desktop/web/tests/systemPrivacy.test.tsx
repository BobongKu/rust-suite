// @vitest-environment jsdom
import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import type { McpStatusDto, TunStatusDto } from "@/bridge/types";
import { CaptureControl, TunInstallFlowDialogs } from "@/components/workbench/CaptureControl";
import { CertificateTrust } from "@/components/workbench/SystemPrivacy";
import { ko } from "@/lib/i18n";

vi.mock("@/bridge/client", () => ({
  backend: {
    mcpStatus: vi.fn(async () => ({})),
    mcpSetOsCaTrust: vi.fn(),
    tunStatus: vi.fn(),
    tunInstall: vi.fn(),
    tunStart: vi.fn(),
  },
}));

let root: Root;
const button = (label: string) => [...document.querySelectorAll("button")]
  .find(el => el.textContent?.startsWith(label))!;
const click = async (el: HTMLElement) => act(async () => { el.click(); });

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const mount = document.createElement("div");
  document.body.appendChild(mount);
  root = createRoot(mount);
});

afterEach(async () => {
  await act(async () => root.unmount());
  document.body.replaceChildren();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

it("shows the certificate button without a text challenge and lets users review and cancel", async () => {
  const change = vi.fn(async () => {});
  await act(async () => root.render(<CertificateTrust trusted={false} busy={false} onChange={change} />));
  const review = button(ko["mcp.caTrustBtn"]);
  expect(review.closest("[hidden]")).toBeNull();
  expect(review.getAttribute("aria-expanded")).toBe("false");
  await click(review);
  expect(document.querySelector("input")).toBeNull();
  expect(button(ko["privacy.confirmTrust"]).closest("[hidden]")).toBeNull();
  expect(document.activeElement).toBe(button(ko["common.cancel"]));
  await click(button(ko["common.cancel"]));
  expect(document.activeElement).toBe(review);
  expect(review.getAttribute("aria-expanded")).toBe("false");
  expect(change).not.toHaveBeenCalled();
});

it.each([
  [false, "capture.caMissingShort"],
  [true, "capture.caReadyShort"],
  [undefined, "capture.caUnknown"],
] as const)("displays post-install certificate trust (%s) without changing the system", async (trusted, label) => {
  vi.mocked(backend.tunInstall).mockResolvedValueOnce({ installed: true } as TunStatusDto);
  function Dialogs() {
    const [open, setOpen] = useState(true);
    return <TunInstallFlowDialogs installOpen={open} onInstallOpenChange={setOpen} certificateTrusted={trusted} />;
  }
  await act(async () => root.render(<Dialogs />));
  await click(button(ko["tun.installConfirmBtn"]));
  const dialog = document.querySelector('[role="dialog"]')!;
  expect(dialog.textContent).toContain(ko[label]);
  expect(dialog.textContent?.includes(ko["privacy.certificateWarning"])).toBe(trusted === false);
  expect(dialog.textContent).not.toContain(ko["mcp.caTrustBtn"]);
  await click(button(ko["tun.runLaterBtn"]));
  expect(backend.tunStart).not.toHaveBeenCalled();
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});

it("restores the prior panel and keyboard focus on Cancel and Escape without installing anything", async () => {
  const status = { autoBypassedHosts: [], config: {} } as unknown as McpStatusDto;
  const tunStatus = { platform: "macos", installed: false, supported: true } as TunStatusDto;
  await act(async () => root.render(
    <CaptureControl status={status} onStatusChange={vi.fn()} tunStatus={tunStatus}
      onLaunchBrowser={vi.fn()} onOpenTcpTab={vi.fn()} />,
  ));
  await click(document.querySelector("button")!);
  await click(button(ko["capture.optionsToggle"]));
  for (const escape of [false, true]) {
    await click(button(ko["tun.installPromptBtn"]));
    expect(document.activeElement).toBe(button(ko["common.cancel"]));
    if (escape) {
      await act(async () => {
        document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
      });
    } else {
      await click(button(ko["common.cancel"]));
    }
    // Radix defers the previous focus scope’s unmount until the next task.
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); });
    expect(button(ko["capture.optionsToggle"]).getAttribute("aria-expanded")).toBe("true");
    expect(document.activeElement).toBe(button(ko["tun.installPromptBtn"]));
  }
  expect(backend.tunInstall).not.toHaveBeenCalled();
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});

const savedStatus = {
  autoBypassedHosts: [], config: {}, osCaTrustSupported: true, caTrustedInOs: true,
} as unknown as McpStatusDto;

async function openStatusPanel(onStatusChange = vi.fn()) {
  await act(async () => root.render(
    <CaptureControl status={savedStatus} onStatusChange={onStatusChange}
      onLaunchBrowser={vi.fn()} onOpenTcpTab={vi.fn()} />,
  ));
  const trigger = document.querySelector<HTMLButtonElement>('button[aria-haspopup="dialog"]')!;
  await click(trigger);
  return trigger;
}

it("never offers to change system trust after a failed status read", async () => {
  vi.mocked(backend.mcpStatus).mockRejectedValueOnce(new Error("read unavailable"));
  await openStatusPanel();
  expect(document.body.textContent).toContain(ko["capture.caUnknown"]);
  expect(document.body.textContent).not.toContain(ko["capture.caReadyShort"]);
  expect(button(ko["mcp.caUntrustBtn"])).toBeUndefined();
  expect(button(ko["mcp.caTrustBtn"])).toBeUndefined();
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});

it("does not treat a missing trust value as an explicit rejection", async () => {
  vi.mocked(backend.mcpStatus).mockResolvedValueOnce({ ...savedStatus, caTrustedInOs: undefined } as unknown as McpStatusDto);
  await openStatusPanel();
  expect(document.body.textContent).toContain(ko["capture.caUnknown"]);
  expect(document.body.textContent).not.toContain(ko["capture.caMissingShort"]);
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});

it("drops an older panel's response after closing and reopening", async () => {
  let resolve!: (value: McpStatusDto) => void;
  vi.mocked(backend.mcpStatus)
    .mockReturnValueOnce(new Promise(done => { resolve = done; }))
    .mockResolvedValueOnce(savedStatus);
  const update = vi.fn();
  const trigger = await openStatusPanel(update);
  expect(button(ko["mcp.caUntrustBtn"])).toBeUndefined();
  await click(trigger);
  await click(trigger);
  await act(async () => { resolve({ ...savedStatus, caTrustedInOs: false }); });
  expect(update).toHaveBeenCalledExactlyOnceWith(savedStatus);
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});

it("Escape cancels the active review before closing its parent panel", async () => {
  vi.mocked(backend.mcpStatus).mockResolvedValueOnce(savedStatus);
  const trigger = await openStatusPanel();
  const review = button(ko["mcp.caUntrustBtn"]);
  await click(review);
  expect(document.activeElement).toBe(button(ko["common.cancel"]));
  await act(async () => {
    document.activeElement!.dispatchEvent(new KeyboardEvent("keydown", {
      key: "Escape", bubbles: true, cancelable: true,
    }));
  });
  expect(trigger.getAttribute("aria-expanded")).toBe("true");
  expect(document.activeElement).toBe(review);
  expect(review.getAttribute("aria-expanded")).toBe("false");
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});

it("rejects stale review context when the displayed status changes", async () => {
  const change = vi.fn(async () => {});
  const show = (trusted: boolean) => act(async () => root.render(
    <CertificateTrust trusted={trusted} busy={false} onChange={change} />,
  ));
  await show(true);
  await click(button(ko["mcp.caUntrustBtn"]));
  await show(false);
  expect(button(ko["mcp.caTrustBtn"]).getAttribute("aria-expanded")).toBe("false");
  expect(change).not.toHaveBeenCalled();
});

it("does not offer setup based on a stale inactive status when the system read fails", async () => {
  vi.mocked(backend.mcpStatus).mockResolvedValueOnce(savedStatus);
  vi.mocked(backend.tunStatus).mockRejectedValueOnce(new Error("unavailable"));
  const status = { platform: "macos", installed: false, running: false, supported: true } as TunStatusDto;
  await act(async () => root.render(
    <CaptureControl status={savedStatus} onStatusChange={vi.fn()} tunStatus={status}
      onTunStatusChange={vi.fn()} onLaunchBrowser={vi.fn()} onOpenTcpTab={vi.fn()} />,
  ));
  await click(document.querySelector("button")!);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(ko["privacy.statusReadFailed"]);
  expect(document.body.textContent).not.toContain(ko["privacy.notInstalled"]);
  expect(button(ko["tun.installPromptBtn"])).toBeUndefined();
  expect(backend.tunInstall).not.toHaveBeenCalled();
  expect(backend.tunStart).not.toHaveBeenCalled();
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});

it("keeps pending system changes unavailable when the panel closes mid-read", async () => {
  let resolve!: (value: McpStatusDto) => void;
  vi.mocked(backend.mcpStatus).mockReturnValueOnce(new Promise(done => { resolve = done; }));
  const update = vi.fn();
  const trigger = await openStatusPanel(update);
  expect(document.body.textContent).toContain(ko["privacy.checkingTrust"]);
  await click(trigger);
  await act(async () => { resolve(savedStatus); });
  expect(update).not.toHaveBeenCalled();
  expect(backend.mcpSetOsCaTrust).not.toHaveBeenCalled();
});
