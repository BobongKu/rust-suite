// @vitest-environment jsdom
import * as React from "react";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import type { UdpListenerDto } from "@/bridge/types";
import { ko } from "@/lib/i18n";
import { Listeners } from "@/tools/udp/Listeners";

vi.mock("@/bridge/client", () => ({
  backend: { udpListenersList: vi.fn(), udpListenerAdd: vi.fn(), udpListenerSetActive: vi.fn(), udpListenerRemove: vi.fn() },
}));

it("opens the UDP forward preset and toggles its named listener before removal", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const listener: UdpListenerDto = {
    id: 4, name: "DNS", active: true, bindAddr: "127.0.0.1:10053", targetAddr: "127.0.0.1:53",
    relayErrors: 1, lastError: "Forward to target: socket closed",
  };
  vi.mocked(backend.udpListenerAdd).mockResolvedValue(listener);
  vi.mocked(backend.udpListenersList).mockResolvedValue([listener]);
  vi.mocked(backend.udpListenerSetActive).mockImplementation(async (_, active) => ({ ...listener, active }));
  vi.mocked(backend.udpListenerRemove).mockResolvedValue();
  function Tool() {
    const [listeners, setListeners] = React.useState<UdpListenerDto[]>([]);
    return <Listeners listeners={listeners} onChange={setListeners} />;
  }
  const root = createRoot(document.body.appendChild(document.createElement("div")));
  const button = (label: string) =>
    [...document.querySelectorAll("button")].find((el) => el.textContent === label)!;
  try {
    await act(async () => root.render(<Tool />));
    await act(async () => button(ko["common.cancel"]).click());
    expect(document.querySelector("form")).toBeNull();
    await act(async () => button("DNS :10053").click());
    expect(document.querySelector<HTMLInputElement>('input[name="name"]')?.value).toBe("DNS");
    expect(document.querySelector<HTMLInputElement>('input[name="listenPort"]')?.value).toBe("10053");
    await act(async () => button(ko["tcp.addListener"]).click());
    expect(backend.udpListenerAdd).toHaveBeenCalledWith("127.0.0.1", 10053, "127.0.0.1", 53, "DNS");
    expect(document.querySelector("tbody")?.textContent).toContain(listener.lastError);
    expect(document.querySelector("tbody")?.textContent).toContain("DNS");
    const toggle = document.querySelector<HTMLButtonElement>('tbody [role="switch"]')!;
    await act(async () => toggle.click());
    expect(backend.udpListenerSetActive).toHaveBeenCalledWith(listener.id, false);
    expect(toggle.getAttribute("aria-checked")).toBe("false");
    await act(async () => toggle.click());
    expect(backend.udpListenerSetActive).toHaveBeenCalledWith(listener.id, true);
    expect(toggle.getAttribute("aria-checked")).toBe("true");
    await act(async () => document.querySelector<HTMLButtonElement>("tbody td:last-child button")!.click());
    expect(backend.udpListenerRemove).not.toHaveBeenCalled();
    await act(async () => button(ko["udp.removeListener"]).click());
    expect(backend.udpListenerRemove).toHaveBeenCalledWith(listener.id);
    expect(document.body.textContent).toContain(ko["udp.noListeners"]);
  } finally {
    await act(async () => root.unmount());
    document.body.replaceChildren();
    vi.unstubAllGlobals();
  }
});
