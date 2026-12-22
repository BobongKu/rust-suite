// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { HeaderCaptureStrip } from "@/components/workbench/HeaderCaptureStrip";

it("previews only targets and read-only protocols on TUN hover or keyboard focus", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  try {
    await act(async () => root.render(
      <HeaderCaptureStrip
        proxyStatus={{
          listening: true, address: "127.0.0.1:8080", port: 8080, interceptEnabled: false,
          caFingerprint: "", browserAvailable: true,
        }}
        tcpRunning={false}
        udpRunning={false}
        onSelectTool={vi.fn()}
        onTrackProcess={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onToggleTrackChildren={vi.fn()}
      />,
    ));
    const tun = container.querySelector<HTMLButtonElement>('button[role="switch"]')!;
    const preview = container.querySelector("#tun-bloom")!;
    expect(preview.hasAttribute("inert")).toBe(true);
    const assertPreview = () => {
      expect(tun.getAttribute("aria-checked")).toBe("false");
      expect(preview.getAttribute("data-open")).toBe("true");
      expect(preview.hasAttribute("inert")).toBe(false);
      expect(preview.querySelectorAll("button")).toHaveLength(3);
      const status = preview.querySelector('[role="status"]')!;
      expect(status.querySelector("button")).toBeNull();
      expect([...status.children].map(el => el.textContent)).toEqual(["HTTP", "TCP", "UDP"]);
      for (const id of ["app-filter-bloom", "device-bloom"]) {
        const pill = container.querySelector("#" + id)!;
        expect(pill.hasAttribute("inert")).toBe(true);
        expect(pill.getAttribute("data-open")).toBe("false");
      }
    };
    await act(async () => { tun.dispatchEvent(new MouseEvent("mouseover", { bubbles: true })); });
    assertPreview();
    vi.useFakeTimers();
    await act(async () => { tun.dispatchEvent(new MouseEvent("mouseout", { bubbles: true })); });
    await act(async () => { vi.advanceTimersByTime(300); });
    expect(preview.hasAttribute("inert")).toBe(true);
    await act(async () => tun.focus());
    assertPreview();
    const target = preview.querySelector("button")!;
    await act(async () => target.focus());
    await act(async () => { target.dispatchEvent(new MouseEvent("mouseout", { bubbles: true })); });
    await act(async () => { vi.advanceTimersByTime(300); });
    assertPreview();
    await act(async () => target.blur());
    await act(async () => { vi.advanceTimersByTime(300); });
    expect(preview.hasAttribute("inert")).toBe(true);
  } finally {
    await act(async () => root.unmount());
    container.remove();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  }
});
