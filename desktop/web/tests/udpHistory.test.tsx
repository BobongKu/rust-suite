// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import type { TunStatusDto, UdpEvent } from "@/bridge/types";
import { ko } from "@/lib/i18n";
import { UdpView } from "@/tools/UdpView";

vi.mock("@/bridge/client", () => ({ backend: { tunUdpHistory: vi.fn(), udpListenersList: vi.fn().mockResolvedValue([]) } }));

beforeEach(() => { vi.mocked(backend.udpListenersList).mockResolvedValue([]); });

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

it("displays completed history while newer notifications are queued", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const root = createRoot(document.body.appendChild(document.createElement("div")));
  const pending: Array<(rows: UdpEvent[]) => void> = [];
  const history = vi.mocked(backend.tunUdpHistory);
  history.mockImplementation(() => new Promise(resolve => pending.push(resolve)));
  const render = (udpLatest: number) => act(async () => {
    root.render(<UdpView status={{ running: true, installed: true, udpLatest } as TunStatusDto} onStatusChange={vi.fn()} />);
  });
  const row: UdpEvent = { id: 1, timeMs: 100, inbound: false, localPort: 5000, remotePort: 53, bytes: 1, outcome: "sent" };
  try {
    await render(1);
    await render(2);
    await render(3);
    expect(history).toHaveBeenCalledTimes(1);
    await act(async () => pending[0]([row]));
    expect(document.body.textContent).toContain("UDP #1");
    expect(history).toHaveBeenCalledTimes(2);
    expect(history).toHaveBeenLastCalledWith(row);
    await act(async () => pending[1]([{ ...row, id: 3 }, row]));
    expect(document.body.textContent).toContain("(2)");
  } finally {
    await act(async () => root.unmount());
  }
});

it("shows the final UDP error count when a paused session stops and clears it on restart", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const root = createRoot(document.body.appendChild(document.createElement("div")));
  const history = vi.mocked(backend.tunUdpHistory);
  const render = async (running: boolean, udpLatest: number) => {
    const status = { installed: true, supported: true, running, udpLatest } as TunStatusDto;
    await act(async () => root.render(<UdpView status={status} onStatusChange={vi.fn()} />));
  };
  const sent: UdpEvent = {
    id: 1, timeMs: 0, inbound: false, localPort: 50000, remotePort: 53, bytes: 12, outcome: "sent",
  };
  const button = (label: string) =>
    [...document.querySelectorAll("button")].find(el => el.textContent?.startsWith(label))!;
  try {
    history.mockResolvedValue([sent]);
    await render(true, 1);
    await act(async () => button(ko["udp.pause"]).click());
    history.mockResolvedValue([{ ...sent, id: 2, inbound: true, outcome: "writeError" }, sent]);
    await render(true, 2);
    expect(history).toHaveBeenCalledTimes(1);
    await render(false, 2);
    expect(button(ko["udp.errors"]).textContent).toContain("(1)");
    expect(button(ko["udp.drop"]).textContent).toContain("(0)");
    expect(button(ko["udp.pause"]).disabled).toBe(true);
    history.mockResolvedValue([]);
    await render(true, 0);
    expect(button(ko["udp.errors"]).textContent).toContain("(0)");
    expect(document.body.textContent).toContain(ko["udp.empty"]);
  } finally {
    await act(async () => root.unmount());
  }
});
