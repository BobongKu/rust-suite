// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import type { UdpEvent, UdpSendResult } from "@/bridge/types";
import { ko } from "@/lib/i18n";
import { Repeater } from "@/tools/udp/Repeater";

vi.mock("@/bridge/client", () => ({
  backend: { udpSend: vi.fn(), protocolEncodeProtobuf: vi.fn() },
}));

const source: UdpEvent = {
  id: 1, timeMs: 1, localPort: 50505, remoteIp: "127.0.0.1", remotePort: 54321,
  bytes: 2, inbound: false, outcome: "sent", payloadBase64: "AP8=",
};
const reply: UdpSendResult = {
  sentBytes: 2, responseBytes: 2, responseBase64: "sKE=", responseFrom: "127.0.0.1:54321",
};
let root: Root;
let container: HTMLDivElement;
const send = () => act(async () => container.querySelector<HTMLButtonElement>("button[type=submit]")!.click());
const button = (label: string) => [...container.querySelectorAll("button")].find(el => el.textContent === label)!;

async function edit(element: HTMLInputElement | HTMLTextAreaElement, value: string) {
  await act(async () => {
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(element), "value")!.set!.call(element, value);
    element.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  container = document.body.appendChild(document.createElement("div"));
  root = createRoot(container);
  vi.mocked(backend.udpSend).mockResolvedValue(reply);
  await act(async () => root.render(<Repeater source={source} />));
});

afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

it("sends transferred binary bytes with the chosen timeout and inspects the complete reply", async () => {
  expect(container.querySelector("textarea")?.value).toBe("00 ff");
  await edit(container.querySelector<HTMLInputElement>("input[max='10000']")!, "450");
  await send();
  expect(backend.udpSend).toHaveBeenCalledWith("127.0.0.1", 54321, "AP8=", 450);
  expect(container.textContent).toContain(reply.responseFrom);
  expect(container.querySelector("[aria-label='Structured protocol view']")).toBeTruthy();
  await act(async () => button(ko["tcp.viewEuckr"]).click());
  expect(container.querySelector("pre")?.textContent).toBe("가");

  vi.mocked(backend.udpSend).mockResolvedValue({
    ...reply, responseBytes: 4097, responseBase64: btoa("a".repeat(4096) + "z"),
  });
  await send();
  await act(async () => button(ko["tcp.viewHex"]).click());
  expect(container.querySelector("pre")?.textContent).toContain("00001000  7a");
});

it("preserves UTF-8 and hex drafts and prevents sending malformed hex", async () => {
  const hex = container.querySelector("textarea")!;
  await edit(hex, "xz");
  await send();
  expect(backend.udpSend).not.toHaveBeenCalled();
  expect(hex.getAttribute("aria-invalid")).toBe("true");
  expect(document.activeElement).toBe(hex);
  await act(async () => button(ko["tcp.builderRawUtf8"]).click());
  await edit(container.querySelector("textarea")!, "가");
  await send();
  expect(backend.udpSend).toHaveBeenCalledWith("127.0.0.1", 54321, "6rCA", 1000);
  await act(async () => button(ko["tcp.builderRawHex"]).click());
  expect(container.querySelector("textarea")?.value).toBe("xz");
});

it("sends bare Protobuf and distinguishes a timeout, an empty reply, and an error", async () => {
  await act(async () => button(ko["udp.builderProtobuf"]).click());
  const field = container.querySelector<HTMLInputElement>(`[aria-label='${ko["tcp.pbValue"]} 1']`)!;
  await edit(field, "A");
  vi.mocked(backend.protocolEncodeProtobuf).mockResolvedValue("CgFB");
  vi.mocked(backend.udpSend).mockResolvedValueOnce({
    ...reply, sentBytes: 3, responseBase64: null, responseFrom: null, responseBytes: 0,
  }).mockResolvedValueOnce({ ...reply, responseBase64: "", responseBytes: 0 })
    .mockRejectedValueOnce(new Error("UDP socket error"));
  await send();
  expect(backend.protocolEncodeProtobuf).toHaveBeenCalledWith([
    { fieldNumber: 1, wireType: "length_delimited", value: "A", valueEncoding: "utf8" },
  ], false, false);
  expect(backend.udpSend).toHaveBeenCalledWith("127.0.0.1", 54321, "CgFB", 1000);
  expect(container.textContent).toContain(ko["udp.noResponse"]);
  await send();
  await act(async () => button(ko["tcp.viewHex"]).click());
  expect(container.querySelector("pre")?.textContent).toBe("(0 bytes)");
  expect(container.textContent).not.toContain(ko["udp.noResponse"]);
  await send();
  expect(container.querySelector("[role=alert]")?.textContent).toContain("UDP socket error");
});
