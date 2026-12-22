// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import type { HttpEntry, ProxyStatusDto, TcpPacketDto, TunStatusDto, UdpEvent } from "@/bridge/types";
import { HeaderCaptureStrip, type MobileHeaderState } from "@/components/workbench/HeaderCaptureStrip";
import { en } from "@/lib/i18n/en";
import { ko } from "@/lib/i18n/ko";
import {
  formatMobileProcessLabel,
  isMobileHttpEntry,
  isMobileTcpPacket,
  isMobileUdpEvent,
} from "@/lib/mobileTraffic";

vi.mock("@/bridge/client", () => ({
  backend: {
    tunStart: vi.fn(),
    tunSetCaptureScope: vi.fn(),
    tunStop: vi.fn(),
    tunInstall: vi.fn(),
    processListRunning: vi.fn(),
    processResolveTree: vi.fn(),
    mobileListProcesses: vi.fn(),
    mobileResolveProcessTree: vi.fn(),
    mobileSetQuicFallback: vi.fn(),
  },
}));

const proxyOn: ProxyStatusDto = {
  listening: true,
  address: "127.0.0.1:8080",
  port: 8080,
  interceptEnabled: false,
  caFingerprint: "",
  browserAvailable: true,
};

const tunStopped: TunStatusDto = {
  supported: true,
  platform: "macos",
  installSummary: "",
  installed: true,
  running: false,
  captureScope: "all",
  interfaceName: null,
  outboundInterface: null,
  activeFlows: 0,
  totalTcpFlows: 0,
  droppedQuicPackets: 0,
  dnsCachedHosts: 0,
  bypassedLlmFlows: 0,
  lastError: null,
};

const tunRunningAll: TunStatusDto = {
  ...tunStopped,
  running: true,
  captureScope: "all",
  interfaceName: "utun9",
};

const tunRunningHost: TunStatusDto = {
  ...tunRunningAll,
  captureScope: "host",
};

const tunRunningMobile: TunStatusDto = {
  ...tunRunningAll,
  captureScope: "mobile",
};

const mobileIdle: MobileHeaderState = {
  runningDeviceId: "adb:emulator-5554",
  runningDeviceName: "rustsuite_api35_arm64",
  runningDeviceApiLevel: 35,
  runningDeviceSerial: "emulator-5554",
  proxyWired: false,
  caInstalled: true,
  ebpfRunning: false,
  captureActive: false,
  quicFallback: true,
  busy: false,
};

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  vi.mocked(backend.tunStart).mockResolvedValue(tunRunningAll);
  vi.mocked(backend.tunSetCaptureScope).mockImplementation(async (scope) => ({
    ...tunRunningAll,
    captureScope: scope,
  }));
  vi.mocked(backend.tunStop).mockResolvedValue(tunStopped);
  vi.mocked(backend.processListRunning).mockResolvedValue([
    { pid: 1000, ppid: 1, name: "Google Chrome", childCount: 3 },
    { pid: 22141, ppid: 1, name: "qemu-system-aarch64", childCount: 2 },
  ]);
  vi.mocked(backend.mobileListProcesses).mockResolvedValue([
    { pid: 20527, ppid: 374, name: "com.android.chrome", childCount: 4 },
    { pid: 16357, ppid: 374, name: "com.android.youtube", childCount: 0 },
  ]);
});

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

it("maintains 1:1 EN/KO parity for all header capture keys", () => {
  const enKeys = Object.keys(en).filter((k) => k.startsWith("header.")).sort();
  const koKeys = Object.keys(ko).filter((k) => k.startsWith("header.")).sort();
  expect(enKeys.length).toBeGreaterThanOrEqual(45);
  expect(koKeys).toEqual(enKeys);
});

it("classifies emulator TUN, Proxy/adb, and eBPF traffic as mobile across HTTP/TCP/UDP", () => {
  const qemuHttp = { tool: "proxy", clientProcess: "qemu-system-aarch64" } as HttpEntry;
  const adbHttp = { tool: "proxy", clientProcess: "adb" } as HttpEntry;
  const ebpfHttp = { tool: "Mobile-eBPF", clientProcess: "Android · main" } as HttpEntry;
  const desktopHttp = { tool: "proxy", clientProcess: "curl" } as HttpEntry;

  expect(isMobileHttpEntry(qemuHttp)).toBe(true);
  expect(formatMobileProcessLabel(qemuHttp)).toBe("Android (TUN · qemu)");
  expect(isMobileHttpEntry(adbHttp)).toBe(true);
  expect(formatMobileProcessLabel(adbHttp)).toBe("Android (Proxy · adb)");
  expect(isMobileHttpEntry(ebpfHttp)).toBe(true);
  expect(isMobileHttpEntry(desktopHttp)).toBe(false);

  expect(isMobileTcpPacket({ clientProcess: "qemu-system-aarch64" } as TcpPacketDto)).toBe(true);
  expect(isMobileTcpPacket({ clientProcess: "redis-cli" } as TcpPacketDto)).toBe(false);
  expect(isMobileUdpEvent({ process: { pid: 22141, name: "qemu-system-aarch64" } } as UdpEvent)).toBe(true);
  expect(isMobileUdpEvent({ process: { pid: 99, name: "Discord" } } as UdpEvent)).toBe(false);
});

it("enforces strict progressive disclosure across Proxy, TUN PC, TUN Mobile, and TUN All", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  const onTunChange = vi.fn();

  // 1. Proxy mode: ONLY Capture Island is open; app filter & device pill collapsed.
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunStopped}
        onTunStatusChange={onTunChange}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        onTrackProcess={vi.fn()}
        onToggleTrackChildren={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onSelectTool={vi.fn()}
      />,
    );
  });

  expect(document.getElementById("capture-island")?.getAttribute("data-live")).toBe("false");
  expect(document.getElementById("tun-bloom")?.getAttribute("data-open")).toBe("false");
  expect(document.getElementById("app-filter-bloom")?.getAttribute("data-open")).toBe("false");
  expect(document.getElementById("device-bloom")?.getAttribute("data-open")).toBe("false");

  // 2. TUN · PC: island green, app filter open, device pill stays collapsed.
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningHost}
        onTunStatusChange={onTunChange}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        onTrackProcess={vi.fn()}
        onToggleTrackChildren={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onSelectTool={vi.fn()}
      />,
    );
  });

  expect(document.getElementById("capture-island")?.getAttribute("data-live")).toBe("true");
  expect(document.getElementById("capture-island")?.getAttribute("data-tone")).toBe("host");
  expect(document.getElementById("app-filter-bloom")?.getAttribute("data-open")).toBe("true");
  expect(document.getElementById("device-bloom")?.getAttribute("data-open")).toBe("false");

  // 3. TUN · Mobile: island blue, both app filter and device pill open.
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningMobile}
        onTunStatusChange={onTunChange}
        tcpRunning={false}
        udpRunning={false}
        mobileState={{ ...mobileIdle, captureActive: true, ebpfRunning: true }}
        onTrackProcess={vi.fn()}
        onToggleTrackChildren={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onSelectTool={vi.fn()}
      />,
    );
  });

  expect(document.getElementById("capture-island")?.getAttribute("data-tone")).toBe("mobile");
  expect(document.getElementById("app-filter-bloom")?.getAttribute("data-open")).toBe("true");
  expect(document.getElementById("device-bloom")?.getAttribute("data-open")).toBe("true");
  expect(document.querySelector('[data-testid="btn-hdr-device"]')?.textContent).toContain("API 35");

  // 4. TUN · All: island teal, both app filter and device pill open.
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningAll}
        onTunStatusChange={onTunChange}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        onTrackProcess={vi.fn()}
        onToggleTrackChildren={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onSelectTool={vi.fn()}
      />,
    );
  });

  expect(document.getElementById("capture-island")?.getAttribute("data-tone")).toBe("all");
  expect(document.getElementById("app-filter-bloom")?.getAttribute("data-open")).toBe("true");
  expect(document.getElementById("device-bloom")?.getAttribute("data-open")).toBe("true");

  await act(async () => {
    root.unmount();
  });
});

it("starts TUN with selected scope, switches scope live, and stops TUN on Proxy click", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  const onTunChange = vi.fn();

  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunStopped}
        onTunStatusChange={onTunChange}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        onSelectTool={vi.fn()}
      />,
    );
  });

  const tunSwitch = document.querySelector<HTMLButtonElement>('button[role="switch"]')!;
  expect(tunSwitch.getAttribute("aria-checked")).toBe("false");

  await act(async () => {
    tunSwitch.click();
  });
  expect(backend.tunStart).toHaveBeenCalledWith("all");
  expect(onTunChange).toHaveBeenCalledWith(tunRunningAll);

  // Switch live to PC and Mobile targets
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningAll}
        onTunStatusChange={onTunChange}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        onSelectTool={vi.fn()}
      />,
    );
  });

  await act(async () => {
    document.querySelector<HTMLButtonElement>('[data-testid="tun-target-host"]')!.click();
  });
  expect(backend.tunSetCaptureScope).toHaveBeenCalledWith("host");

  await act(async () => {
    document.querySelector<HTMLButtonElement>('[data-testid="tun-target-mobile"]')!.click();
  });
  expect(backend.tunSetCaptureScope).toHaveBeenCalledWith("mobile");

  await act(async () => {
    Array.from(document.querySelectorAll("button"))
      .find((b) => b.textContent?.startsWith("Proxy"))!
      .click();
  });
  expect(backend.tunStop).toHaveBeenCalledTimes(1);
  expect(onTunChange).toHaveBeenCalledWith(tunStopped);

  // When onSelectTunTarget is provided, clicking the TUN switch delegates with the remembered target.
  const onSelectTarget = vi.fn();
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunStopped}
        onTunStatusChange={onTunChange}
        onSelectTunTarget={onSelectTarget}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        onSelectTool={vi.fn()}
      />,
    );
  });
  await act(async () => {
    document.querySelector<HTMLButtonElement>('button[role="switch"]')!.click();
  });
  expect(onSelectTarget).toHaveBeenCalledWith("mobile");

  await act(async () => {
    root.unmount();
  });
});

it("scopes App Filter tabs strictly by TUN target and removes the Mobile-only quick row", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  const onTrack = vi.fn();

  // PC mode: ONLY host tab rendered, NO mobile tab, NO mobile-only quick row
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningHost}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        trafficFilter={null}
        trafficProcesses={[]}
        onTrackProcess={onTrack}
        onToggleTrackChildren={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onSelectTool={vi.fn()}
      />,
    );
  });

  await act(async () => {
    document.querySelector<HTMLButtonElement>('[data-testid="pid-filter-trigger"]')!.click();
  });
  expect(document.querySelector('[data-testid="pid-scope-host"]')).not.toBeNull();
  expect(document.querySelector('[data-testid="pid-scope-mobile"]')).toBeNull();
  expect(document.body.textContent).not.toContain(ko["header.pidMobileOnly"]);
  expect(document.body.textContent).not.toContain(en["header.pidMobileOnly"]);
  expect(backend.processListRunning).toHaveBeenCalled();

  const chromeHostBtn = Array.from(document.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("Google Chrome"),
  )!;
  await act(async () => {
    chromeHostBtn.click();
  });
  expect(onTrack).toHaveBeenCalledWith(1000, "Google Chrome", true, "host", null);

  // Mobile mode: ONLY mobile tab rendered, NO host tab
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningMobile}
        tcpRunning={false}
        udpRunning={false}
        mobileState={{ ...mobileIdle, captureActive: true, ebpfRunning: true }}
        trafficFilter={null}
        trafficProcesses={[
          { pid: 20527, name: "Android · com.android.chrome", count: 8 },
          { pid: 999, name: "curl", count: 2 },
        ]}
        onTrackProcess={onTrack}
        onToggleTrackChildren={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onSelectTool={vi.fn()}
      />,
    );
  });

  await act(async () => {
    document.querySelector<HTMLButtonElement>('[data-testid="pid-filter-trigger"]')!.click();
  });
  expect(document.querySelector('[data-testid="pid-scope-mobile"]')).not.toBeNull();
  expect(document.querySelector('[data-testid="pid-scope-host"]')).toBeNull();
  expect(backend.mobileListProcesses).toHaveBeenCalledWith("adb:emulator-5554");

  const chromeMobBtn = Array.from(document.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("com.android.chrome"),
  )!;
  await act(async () => {
    chromeMobBtn.click();
  });
  expect(onTrack).toHaveBeenCalledWith(20527, "com.android.chrome", true, "mobile", "adb:emulator-5554");

  // All mode with running device: BOTH tabs rendered
  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningAll}
        tcpRunning={false}
        udpRunning={false}
        mobileState={mobileIdle}
        trafficFilter={null}
        trafficProcesses={[]}
        onTrackProcess={onTrack}
        onToggleTrackChildren={vi.fn()}
        onClearTrafficFilter={vi.fn()}
        onSelectTool={vi.fn()}
      />,
    );
  });

  await act(async () => {
    document.querySelector<HTMLButtonElement>('[data-testid="pid-filter-trigger"]')!.click();
  });
  expect(document.querySelector('[data-testid="pid-scope-mobile"]')).not.toBeNull();
  expect(document.querySelector('[data-testid="pid-scope-host"]')).not.toBeNull();

  await act(async () => {
    root.unmount();
  });
});

it("opens the TUN install dialog when TUN is not yet installed", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);

  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={{ ...tunStopped, installed: false }}
        tcpRunning={false}
        udpRunning={false}
        onSelectTool={vi.fn()}
      />,
    );
  });

  await act(async () => {
    document.querySelector<HTMLButtonElement>('button[role="switch"]')!.click();
  });
  expect(backend.tunStart).not.toHaveBeenCalled();
  expect(document.querySelector('[role="dialog"]')).not.toBeNull();

  await act(async () => {
    root.unmount();
  });
});

it("renders the Trust CA pill only when certificateTrusted is false and invokes onTrustOsCa", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  const onTrustOsCa = vi.fn().mockResolvedValue(undefined);

  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningHost}
        certificateTrusted={true}
        onTrustOsCa={onTrustOsCa}
        tcpRunning={false}
        udpRunning={false}
        onSelectTool={vi.fn()}
      />,
    );
  });
  expect(document.querySelector('[data-testid="btn-hdr-ca-untrusted"]')).toBeNull();

  await act(async () => {
    root.render(
      <HeaderCaptureStrip
        proxyStatus={proxyOn}
        tunStatus={tunRunningHost}
        certificateTrusted={false}
        onTrustOsCa={onTrustOsCa}
        tcpRunning={false}
        udpRunning={false}
        onSelectTool={vi.fn()}
      />,
    );
  });
  const trustBtn = document.querySelector<HTMLButtonElement>('[data-testid="btn-hdr-ca-untrusted"]');
  expect(trustBtn).not.toBeNull();

  await act(async () => {
    trustBtn!.click();
  });
  expect(onTrustOsCa).toHaveBeenCalledTimes(1);

  await act(async () => {
    root.unmount();
  });
});
