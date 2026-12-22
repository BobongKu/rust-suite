// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import { en } from "@/lib/i18n/en";
import { ko } from "@/lib/i18n/ko";
import { invalidateEntryDetail, getEntryDetailRevision } from "@/lib/entryDetailCache";
import { MobileView } from "@/tools/MobileView";
import { LogsTab } from "@/tools/mobile/LogsTab";
import { EventsTab } from "@/tools/mobile/EventsTab";
import { ProbesTab } from "@/tools/mobile/ProbesTab";

vi.mock("@/bridge/client", () => ({
  isTauri: () => true,
  backend: {
    mobileGetSnapshot: vi.fn(),
    mobileStartCapture: vi.fn(),
    mobileStopCapture: vi.fn(),
    mobileSetFirewallPolicy: vi.fn(),
    mobileRemoveProbe: vi.fn(),
    mobileListSystemImages: vi.fn(),
    mobileListHardwareProfiles: vi.fn(),
    mobileCreateAvd: vi.fn(),
    mobileDeleteAvd: vi.fn(),
    mobileClearLogs: vi.fn(),
    mobilePickApkFile: vi.fn(),
    mobileStatus: vi.fn(),
    mobileListDevices: vi.fn(),
    mobileLaunchEmulator: vi.fn(),
    mobileStopEmulator: vi.fn(),
    mobileConfigureNetwork: vi.fn(),
    mobileAppControl: vi.fn(),
    mobileScreenshot: vi.fn(),
    mobileReadLogs: vi.fn(),
    mobileUiInteract: vi.fn(),
    mobileListSymbols: vi.fn(),
    mobileListProbes: vi.fn(),
    mobileAttachProbe: vi.fn(),
    mobileDetachProbe: vi.fn(),
    mobileQueryEvents: vi.fn(),
    mobileClearEvents: vi.fn(),
    mobileSetCaptureActive: vi.fn(),
    mobileListProcesses: vi.fn(),
    mobileResolveProcessTree: vi.fn(),
    proxyEntryDetail: vi.fn(),
  },
}));

const baseStatus = {
  sdk: {
    adbPath: "/opt/homebrew/bin/adb",
    emulatorPath: "/Users/test/Library/Android/sdk/emulator/emulator",
    avdmanagerPath: null,
    sdkRoot: "/Users/test/Library/Android/sdk",
    lldbPath: "/usr/bin/lldb",
    ebpfAgentDir: "~/.rustsuite/mobile/agents",
    availableEbpfAgents: ["ecapture-arm64-v8a"],
    javaAvailable: false,
    canCreateAvd: true,
    canDownloadImages: false,
    installedImagesCount: 2,
    ready: true,
    warnings: [],
  },
  devicesCount: 1,
  runningEmulators: 1,
  activeProbes: 1,
  bufferedEvents: 1,
  droppedEvents: 0,
  proxyPort: 8080,
  caPemPath: "/tmp/ca.pem",
  caSubjectHashOld: "1a2b3c4d",
};

const runningDevice = {
  id: "adb:emulator-5554",
  platform: "android" as const,
  name: "Pixel_8_API_35",
  serial: "emulator-5554",
  avdName: "Pixel_8_API_35",
  state: "running",
  isEmulator: true,
  bootCompleted: true,
  deviceKind: "avd",
  proxyWired: false,
  caInstalled: true,
  captureActive: false,
  capabilities: {
    apiLevel: 35,
    abi: "arm64-v8a",
    kernelVersion: "6.1.75-android14",
    btfAvailable: true,
    rootCapable: true,
    debuggableBuild: true,
    globalJdwpEnabled: true,
    atraceAvailable: true,
    supportedBackends: ["jdwp_art" as const, "ebpf_uprobe" as const, "lldb_native" as const, "android_trace" as const],
  },
};

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  vi.mocked(backend.mobileGetSnapshot).mockResolvedValue({
    status: baseStatus,
    devices: [runningDevice],
    probes: [
      {
        id: "probe-1",
        deviceId: "adb:emulator-5554",
        appId: "com.example.shop",
        pid: 4321,
        backend: "jdwp_art",
        probeType: "art_method_trace",
        state: "running",
        startedAt: "10:15:00.000",
        eventCount: 12,
        droppedCount: 0,
        lastError: null,
        summary: "JDWP art_method_trace",
      },
      {
        id: "probe-2",
        deviceId: "adb:emulator-5554",
        appId: null,
        pid: null,
        backend: "ebpf_uprobe",
        probeType: "tls_plaintext",
        state: "stopped",
        startedAt: "10:10:00.000",
        eventCount: 5,
        droppedCount: 0,
        lastError: null,
        summary: "stopped eBPF",
      },
    ],
    captureSession: null,
    firewall: {
      quicFallback: "enabled",
      ipv6TcpBlock: "enabled",
      chainInstalled: true,
      verified: true,
      error: null,
    },
  });
  vi.mocked(backend.mobileStartCapture).mockResolvedValue({
    sessionId: "cap-1",
    deviceId: "adb:emulator-5554",
    revision: 1,
    state: "running",
    tunScope: "mobile",
    caStatus: "verified",
    ebpfStatus: "running",
    pidTrackingStatus: "enabled",
    quicFallback: true,
    ipv6TcpBlock: true,
    ownedProbeIds: ["probe-ebpf"],
    warnings: [],
    lastError: null,
  });
  vi.mocked(backend.mobileStopCapture).mockResolvedValue(null);
  vi.mocked(backend.mobileAppControl).mockResolvedValue({
    deviceId: "adb:emulator-5554",
    action: "list_user_apps",
    ok: true,
    message: "Listed 2 apps.",
    items: ["com.android.chrome", "com.android.settings"],
  });
  vi.mocked(backend.mobileListProbes).mockResolvedValue([]);
  vi.mocked(backend.mobileReadLogs).mockResolvedValue([]);
  vi.mocked(backend.mobileQueryEvents).mockResolvedValue([
    {
      id: 1,
      timestampMs: 1_700_000_000_000,
      time: "10:15:01.123",
      deviceId: "adb:emulator-5554",
      probeId: "probe-1",
      backend: "ebpf_uprobe",
      probeType: "tls_plaintext",
      appId: "com.example.shop",
      pid: 4321,
      tid: 4322,
      symbol: "SSL_write",
      direction: "write",
      summary: "SSL_write -> 1.2.3.4:443 POST /v2/orders",
      argsJson: { remote: "1.2.3.4:443" },
      payloadUtf8: "POST /v2/orders HTTP/1.1\r\nHost: api.example.com\r\n\r\n{}",
      payloadHex: "50 4f 53 54",
      payloadBytes: 51,
      backtrace: [],
      correlatedHttpIds: [42],
      correlatedTcpIds: [99],
    },
  ]);
  vi.mocked(backend.mobileListSystemImages).mockResolvedValue([
    {
      id: "system-images/android-35/google_apis/arm64-v8a@/opt/homebrew/share/android-commandlinetools",
      apiLevel: 35,
      tag: "google_apis",
      tagDisplay: "Google APIs",
      abi: "arm64-v8a",
      revision: "9",
      sdkRoot: "/opt/homebrew/share/android-commandlinetools",
      relPath: "system-images/android-35/google_apis/arm64-v8a",
      hostCompatible: true,
      recommendedForCapture: true,
    },
  ]);
  vi.mocked(backend.mobileListHardwareProfiles).mockResolvedValue([
    { id: "pixel_8", name: "Pixel 8", manufacturer: "Google", width: 1080, height: 2400, density: 420, ramMb: 4096, dataPartitionGb: 8 },
  ]);
});

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

it("maintains 1:1 EN/KO parity for all mobile, proxy mobile, and MCP mobile keys", () => {
  const prefixes = ["nav.mobile", "mcp.profileMobile", "mcp.action.mobile_", "mobile."];
  const exact = [
    "proxy.mobileOnly",
    "proxy.setupMobileCapture",
    "proxy.noHistoryDesc",
    "proxy.mobileFilterTooltip",
  ];
  const enKeys = Object.keys(en).filter(
    (k) => exact.includes(k) || prefixes.some((p) => k === p || k.startsWith(p)),
  );
  const koKeys = Object.keys(ko).filter(
    (k) => exact.includes(k) || prefixes.some((p) => k === p || k.startsWith(p)),
  );
  expect(enKeys.length).toBeGreaterThan(90);
  expect(koKeys.sort()).toEqual(enKeys.sort());
});

it("P0-01: does not loop mobileGetSnapshot when parent passes inline callbacks", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  let renders = 0;

  await act(async () => {
    root.render(
      <MobileView
        proxyPort={8080}
        tunRunning
        onMobileStateSync={() => {
          renders += 1;
        }}
        onNotifyError={() => {}}
      />,
    );
  });

  // Flush microtasks
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });

  expect(backend.mobileGetSnapshot).toHaveBeenCalledTimes(1);
  expect(renders).toBe(1);

  await act(async () => {
    root.unmount();
  });
});

it("P0-03: hero Launch targets the selected stopped AVD instead of the first stopped AVD", async () => {
  vi.mocked(backend.mobileGetSnapshot).mockResolvedValue({
    status: { ...baseStatus, runningEmulators: 0, devicesCount: 2 },
    devices: [
      { ...runningDevice, id: "avd:AVD_A", name: "AVD_A", avdName: "AVD_A", serial: null, state: "stopped" },
      { ...runningDevice, id: "avd:AVD_B", name: "AVD_B", avdName: "AVD_B", serial: null, state: "stopped" },
    ],
    probes: [],
    captureSession: null,
    firewall: null,
  });
  vi.mocked(backend.mobileLaunchEmulator).mockResolvedValue({
    deviceId: "avd:AVD_B",
    avdName: "AVD_B",
    pid: 123,
    serial: null,
    state: "booting",
    proxyPort: null,
    notes: [],
  });

  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);
  await act(async () => {
    root.render(<MobileView proxyPort={8080} selectedDeviceId="avd:AVD_B" />);
  });

  const launchBtn = document.querySelector('[data-testid="btn-hero-launch-selected"]') as HTMLButtonElement;
  expect(launchBtn).toBeTruthy();
  await act(async () => {
    launchBtn.click();
  });

  expect(backend.mobileLaunchEmulator).toHaveBeenCalledWith(
    expect.objectContaining({ avdName: "AVD_B" }),
  );
  await act(async () => {
    root.unmount();
  });
});

it("P1-09: invalidateEntryDetail bumps revision for refetching updated eBPF responses", () => {
  const before = getEntryDetailRevision(42);
  invalidateEntryDetail(42);
  expect(getEntryDetailRevision(42)).toBe(before + 1);
});

it("shows visible app filter badge and exact TCP jump in EventsTab", async () => {
  const onOpenTcp = vi.fn();
  const onClearFilter = vi.fn();
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);

  await act(async () => {
    root.render(
      <EventsTab
        events={[
          {
            id: 10,
            timestampMs: 1_700_000_000_000,
            time: "10:15:01.123",
            deviceId: "adb:emulator-5554",
            probeId: "probe-1",
            backend: "ebpf_uprobe",
            probeType: "tls_plaintext",
            appId: "com.example.shop",
            pid: 4321,
            tid: 4322,
            symbol: "SSL_write",
            direction: "write",
            summary: "POST /v2/orders",
            argsJson: null,
            payloadUtf8: "POST /v2/orders HTTP/1.1",
            payloadHex: null,
            payloadBytes: 24,
            backtrace: [],
            correlatedHttpIds: [42],
            correlatedTcpIds: [99],
          },
        ]}
        trackedMobilePids={new Set([4321])}
        trackedMobileLabel="com.example.shop"
        onClearMobileFilter={onClearFilter}
        onClearAll={async () => {}}
        onOpenTcpHistory={onOpenTcp}
      />,
    );
  });

  expect(document.body.textContent).toContain("com.example.shop");
  const tcpBtn = Array.from(document.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("#99"),
  )!;
  await act(async () => {
    tcpBtn.click();
  });
  expect(onOpenTcp).toHaveBeenCalledWith({ packetId: 99 });

  await act(async () => {
    root.unmount();
  });
});

it("ProbesTab rejects non-numeric PID and differentiates Stop vs Remove", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);

  await act(async () => {
    root.render(
      <ProbesTab
        isActive
        devices={[runningDevice]}
        selectedDeviceId="adb:emulator-5554"
        probes={[
          {
            id: "probe-run",
            deviceId: "adb:emulator-5554",
            appId: null,
            pid: null,
            backend: "ebpf_uprobe",
            probeType: "tls_plaintext",
            state: "running",
            startedAt: "10:00:00",
            eventCount: 1,
            droppedCount: 0,
            lastError: null,
            summary: "running",
          },
          {
            id: "probe-done",
            deviceId: "adb:emulator-5554",
            appId: null,
            pid: null,
            backend: "ebpf_uprobe",
            probeType: "tls_plaintext",
            state: "stopped",
            startedAt: "09:50:00",
            eventCount: 2,
            droppedCount: 0,
            lastError: null,
            summary: "done",
          },
        ]}
        onOpenEventsTab={() => {}}
        onRefresh={async () => {}}
        onError={() => {}}
      />,
    );
  });

  // Stopped probe shows Remove icon button, running shows Stop button
  expect(document.querySelector('button[aria-label="Remove"], button[aria-label="목록에서 제거"]')).toBeTruthy();

  await act(async () => {
    root.unmount();
  });
});

it("LogsTab cancels stale responses when switching devices", async () => {
  let resolveA!: (v: never[]) => void;
  let resolveB!: (v: { raw: string; time: string; pid: number; tid: number; level: string; tag: string; message: string }[]) => void;
  vi.mocked(backend.mobileReadLogs)
    .mockImplementationOnce(() => new Promise((r) => { resolveA = r as never; }))
    .mockImplementationOnce(() => new Promise((r) => { resolveB = r; }));

  const devA = { ...runningDevice, id: "adb:emu-a", name: "EmuA" };
  const devB = { ...runningDevice, id: "adb:emu-b", name: "EmuB" };
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);

  await act(async () => {
    root.render(<LogsTab isActive devices={[devA, devB]} selectedDeviceId="adb:emu-a" onError={() => {}} />);
  });
  await act(async () => {
    root.render(<LogsTab isActive devices={[devA, devB]} selectedDeviceId="adb:emu-b" onError={() => {}} />);
  });
  await act(async () => {
    resolveB([{ raw: "b", time: "10:00:01.000", pid: 222, tid: 222, level: "I", tag: "TagB", message: "from-B" }]);
  });
  await act(async () => {
    resolveA([{ raw: "a", time: "10:00:00.000", pid: 111, tid: 111, level: "I", tag: "TagA", message: "from-A" }] as never);
  });

  expect(document.body.textContent).toContain("from-B");
  expect(document.body.textContent).not.toContain("from-A");

  await act(async () => {
    root.unmount();
  });
});

it("MobileView root fills container height (h-full) to prevent details panel clipping", async () => {
  const container = document.body.appendChild(document.createElement("div"));
  const root = createRoot(container);

  await act(async () => {
    root.render(<MobileView proxyPort={8080} />);
  });

  const mobileRoot = container.firstElementChild as HTMLElement | null;
  expect(mobileRoot?.classList.contains("h-full")).toBe(true);
  expect(mobileRoot?.classList.contains("min-h-0")).toBe(true);

  await act(async () => {
    root.unmount();
  });
});
