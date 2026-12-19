// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import type { TunStatusDto, UdpEvent } from "@/bridge/types";
import { ko } from "@/lib/i18n";
import { UdpView } from "@/tools/UdpView";

vi.mock("@/bridge/client", () => ({
  backend: { tunUdpHistory: vi.fn(), tunUdpHistoryClear: vi.fn(), udpSendDemoPacket: vi.fn(), udpListenersList: vi.fn() },
}));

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
    root.render(<UdpView status={{ platform: "macos", running: true, installed: true, udpLatest } as TunStatusDto} onStatusChange={vi.fn()} />);
  });
  const row: UdpEvent = { id: 1, timeMs: 100, inbound: false, localPort: 5000, remotePort: 53, bytes: 1, outcome: "sent" };
  try {
    await render(1);
    await render(2);
    await render(3);
    expect(history).toHaveBeenCalledTimes(1);
    await act(async () => pending[0]([row]));
    expect(document.body.textContent).toContain("UDP #1");
    expect(document.body.textContent).toContain(ko["udp.unknownProcess"]);
    expect(history).toHaveBeenCalledTimes(2);
    expect(history).toHaveBeenLastCalledWith(row);
    await act(async () => pending[1]([{ ...row, id: 3, process: { pid: 321, name: "dig" } }, row]));
    expect(document.body.textContent).toContain("dig (321)");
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
    expect(button(ko["udp.errors"])).toBeUndefined();
    expect(document.body.textContent).toContain(ko["udp.empty"]);
  } finally {
    await act(async () => root.unmount());
  }
});

it.each(["macos", "windows", "linux"])("%s filters UDP endpoints and processes and inspects both directions without replaying a truncated datagram", async (platform) => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const root = createRoot(document.body.appendChild(document.createElement("div")));
  const outgoing: UdpEvent = {
    id: 1, timeMs: 1000, inbound: false, localPort: 50001, remoteIp: "127.0.0.1", remotePort: 8053,
    process: { name: "dig", pid: 123 }, bytes: 2, payloadBase64: "sKE=", outcome: "sent",
  };
  const reply: UdpEvent = { ...outgoing, id: 2, timeMs: 2000, inbound: true, bytes: 128, payloadBase64: btoa("a".repeat(96)), outcome: "received" };
  const otherProcess: UdpEvent = { ...outgoing, id: 3, timeMs: 3000, process: { name: "other", pid: 456 }, payloadBase64: btoa("xy") };
  vi.mocked(backend.tunUdpHistory).mockResolvedValue([otherProcess, reply, outgoing]);
  const button = (label: string) => [...document.querySelectorAll("button")].find(el => el.textContent === label)!;
  async function search(value: string) {
    const input = document.querySelector<HTMLInputElement>('input[type="search"]')!;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
  }
  try {
    await act(async () => root.render(<UdpView status={{ running: true, platform, udpLatest: 3 } as TunStatusDto} onStatusChange={vi.fn()} />));
    await search("dig");
    expect(document.body.textContent).toContain("dig (123)");
    expect(button(ko["udp.sendToRepeater"]).disabled).toBe(true);
    const flowButton = button(`${ko["tcp.viewStream"]} (2)`);
    await act(async () => flowButton.click());
    const flow = document.querySelector(`[aria-label='${ko["tcp.viewStream"]}']`)!;
    expect(flow.textContent).toContain("#1");
    expect(flow.textContent).toContain("#2");
    expect(flow.textContent).not.toContain("#3");
    expect(flow.textContent).toContain("96");
    await act(async () => button("C->S").click());
    await act(async () => button(ko["tcp.viewEuckr"]).click());
    expect(document.querySelector("pre[aria-label='EUC-KR payload']")?.textContent).toBe("가");
    expect(button(ko["udp.sendToRepeater"]).disabled).toBe(false);
    await search("127.0.0.1:9999");
    expect(document.body.textContent).toContain(ko["udp.none"]);
    await act(async () => button(ko["common.reset"]).click());
    await search("xy");
    await act(async () => button(ko["tcp.viewHex"]).click());
    expect(document.querySelector("pre[aria-label='Hex dump']")?.textContent).toContain("78 79");
    await act(async () => button(ko["udp.sendToRepeater"]).click());
    const editor = document.querySelector<HTMLTextAreaElement>("textarea");
    expect(editor?.value).toBe("78 79");
  } finally {
    await act(async () => root.unmount());
  }
});

it("populates empty history with the demo and clears it only after confirmation", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const root = createRoot(document.body.appendChild(document.createElement("div")));
  const status = { platform: "macos", running: false, udpLatest: 0 } as TunStatusDto;
  const row: UdpEvent = {
    id: 1, timeMs: 1, inbound: false, localPort: 5000, remoteIp: "127.0.0.1", remotePort: 5300,
    bytes: 0, payloadBase64: "", outcome: "sent",
  };
  const history = vi.mocked(backend.tunUdpHistory);
  history.mockResolvedValue([]);
  vi.mocked(backend.udpSendDemoPacket).mockImplementation(async () => {
    history.mockResolvedValue([row]);
    return { ...status, udpLatest: 1 };
  });
  vi.mocked(backend.tunUdpHistoryClear).mockImplementation(async () => {
    history.mockResolvedValue([]);
    return status;
  });
  function button(text: string, parent: ParentNode = document) {
    return [...parent.querySelectorAll("button")].find(el => el.textContent === text)!;
  }
  try {
    await act(async () => root.render(<UdpView status={status} onStatusChange={vi.fn()} />));
    await act(async () => button(ko["tcp.quickDemoBtn"]).click());
    expect(backend.udpSendDemoPacket).toHaveBeenCalledTimes(1);
    expect(button(ko["udp.sendToRepeater"]).disabled).toBe(false);
    await act(async () => button(ko["tcp.clearHistory"]).click());
    expect(backend.tunUdpHistoryClear).not.toHaveBeenCalled();
    await act(async () => button(ko["common.cancel"], document.querySelector("[role=dialog]")!).click());
    expect(backend.tunUdpHistoryClear).not.toHaveBeenCalled();
    await act(async () => button(ko["tcp.clearHistory"]).click());
    await act(async () => button(ko["tcp.clearHistory"], document.querySelector("[role=dialog]")!).click());
    expect(backend.tunUdpHistoryClear).toHaveBeenCalledTimes(1);
    expect(button(ko["tcp.quickDemoBtn"])).toBeTruthy();
  } finally {
    await act(async () => root.unmount());
  }
});
