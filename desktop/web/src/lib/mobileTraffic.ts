import type { HttpEntry, TcpPacketDto, UdpEvent } from "@/bridge/types";

/**
 * Returns true when an OS process name belongs to an Android emulator, ADB forwarder,
 * or mobile runtime plaintext capture source.
 */
export function isMobileProcessName(name: string | null | undefined): boolean {
  const proc = (name ?? "").trim().toLowerCase();
  if (!proc) return false;
  if (proc.startsWith("android")) return true;
  if (proc === "adb" || proc === "emulator") return true;
  if (proc.includes("qemu-system") || proc.includes("netsimd")) return true;
  return false;
}

/**
 * Returns true when an HTTP History entry originated from an Android device
 * via Proxy/adb, transparent TUN/qemu-system, or mobile eBPF plaintext capture.
 */
export function isMobileHttpEntry(entry: HttpEntry): boolean {
  if (entry.tool.toLowerCase().includes("mobile")) return true;
  return isMobileProcessName(entry.clientProcess);
}

/**
 * Returns true when a TCP History packet originated from an Android emulator or ADB.
 */
export function isMobileTcpPacket(pkt: TcpPacketDto): boolean {
  return isMobileProcessName(pkt.clientProcess);
}

/**
 * Returns true when a UDP History event originated from an Android emulator or ADB.
 */
export function isMobileUdpEvent(ev: UdpEvent): boolean {
  return isMobileProcessName(ev.process?.name);
}

/**
 * Returns a human-friendly Process column label for mobile HTTP entries.
 * Returns "" for non-mobile entries so the caller keeps default rendering.
 */
export function formatMobileProcessLabel(entry: HttpEntry): string {
  const toolLower = entry.tool.toLowerCase();
  const proc = (entry.clientProcess ?? "").trim();
  const procLower = proc.toLowerCase();

  if (toolLower.includes("mobile")) {
    return proc || "Android (eBPF)";
  }
  if (procLower === "adb") {
    return "Android (Proxy · adb)";
  }
  if (procLower.includes("qemu-system") || procLower.includes("netsimd") || procLower === "emulator") {
    return "Android (TUN · qemu)";
  }
  if (procLower.startsWith("android")) {
    return proc;
  }
  return "";
}
