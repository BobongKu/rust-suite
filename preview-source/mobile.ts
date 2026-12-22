// Per-tab sample data. The preview has no device bridge, SDK or network access.
import type { backend as desktop } from "./desktopContract";
import type { MobileDeviceDto, MobileStatusDto, MobileSystemImageDto } from "./types";

const sdkRoot = "~/Android/Sdk";
const abi = "x86_64";
const catalog: MobileSystemImageDto[] = [36, 35, 34].map(apiLevel => {
  const relPath = `system-images/android-${apiLevel}/google_apis/${abi}`;
  return {
    id: relPath, relPath, sdkRoot, apiLevel, abi, tag: "google_apis",
    tagDisplay: "Google APIs", hostCompatible: true, recommendedForCapture: true,
  };
});
const installed = [catalog[1]];
let port = 5554;
const devices: MobileDeviceDto[] = [avd("Pixel_7_API_35", 35, false)];

function avd(name: string, apiLevel: number, running: boolean): MobileDeviceDto {
  const serial = running ? `emulator-${port}` : null;
  if (running) port += 2;
  return {
    id: "avd:" + name, platform: "android", name, serial, avdName: name,
    state: running ? "running" : "stopped", isEmulator: true, bootCompleted: running,
    deviceKind: "avd", proxyWired: false, caInstalled: false, captureActive: false,
    capabilities: {apiLevel, abi, kernelVersion: null, btfAvailable: false, rootCapable: false,
      debuggableBuild: false, atraceAvailable: false, supportedBackends: []},
  };
}

function status(): MobileStatusDto {
  return {
    sdk: {
      sdkRoot, adbPath: sdkRoot + "/platform-tools/adb", emulatorPath: sdkRoot + "/emulator/emulator",
      avdmanagerPath: null, lldbPath: null, ebpfAgentDir: "", availableEbpfAgents: [],
      javaAvailable: true, canCreateAvd: true, canDownloadImages: true,
      installedImagesCount: installed.length, ready: true, warnings: [],
    },
    devicesCount: devices.length, runningEmulators: devices.filter(d => d.bootCompleted).length,
    activeProbes: 0, bufferedEvents: 0, droppedEvents: 0, proxyPort: 8080, caPemPath: "", caSubjectHashOld: null,
  };
}

export const mobile: Partial<typeof desktop> = {
  async mobileStatus() { return status(); },
  async mobileGetSnapshot() {
    return {status: status(), devices: devices.slice(), probes: [], captureSession: null, firewall: null};
  },
  async mobileListDevices() { return devices.slice(); },
  async mobileListSystemImages() { return installed.slice(); },
  async mobileListDownloadableImages() {
    return {sdkRoot, images: catalog.filter(i => !installed.includes(i)).map(i => ({
      packageId: i.id, api: String(i.apiLevel), tag: i.tag, abi, description: "Google APIs Intel x86_64",
    }))};
  },
  async mobileInstallSystemImage(_requestId, packageId) {
    const image = catalog.find(i => i.id === packageId);
    if (!image) return null;
    if (!installed.includes(image)) installed.unshift(image);
    return image;
  },
  async mobileCreateAvd(req) {
    const image = installed.find(i => i.id === req.imageId)!;
    const device = avd(req.name, image.apiLevel, req.launchAfterCreate);
    devices.unshift(device);
    return {avdName: req.name, deviceId: device.id, sdkRoot, imageRelPath: image.relPath,
      avdDir: "~/.android/avd/" + req.name + ".avd", launched: req.launchAfterCreate};
  },
  async mobileLaunchEmulator({avdName}) {
    const index = devices.findIndex(d => d.avdName === avdName);
    const device = avd(avdName, devices[index].capabilities.apiLevel!, true);
    devices[index] = device;
    return {deviceId: device.id, avdName, pid: null, serial: device.serial, state: device.state,
      proxyPort: null, notes: []};
  },
  async mobileStopEmulator(id) {
    const index = devices.findIndex(d => d.id === id);
    const device = devices[index];
    if (device) devices[index] = avd(device.name, device.capabilities.apiLevel!, false);
  },
  async mobileDeleteAvd(name) {
    const index = devices.findIndex(d => d.avdName === name);
    if (index >= 0) devices.splice(index, 1);
  },
  async mobileAppControl({deviceId, action}) {
    const list = action === "list_user_apps" || action === "list_packages";
    return {deviceId, action, ok: list, items: list ? ["com.example.shop"] : [],
      message: list ? "" : document.documentElement.lang === "ko" ? "데스크톱 앱에서 사용할 수 있습니다." : "Available in the desktop app."};
  },
  async mobileListProbes() { return []; },
  async mobileQueryEvents() { return []; },
  async mobileReadLogs() { return []; },
  async mobileListProcesses() { return []; },
};
