// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { ko } from "@/lib/i18n";
import { createDefaultTcpCodec } from "@/lib/tcpCodecHelpers";
import { TcpCodecModal } from "@/tools/TcpCodecModal";

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
});

it("keeps the selected mode and draft across settings tabs and failed saves", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  const mount = document.body.appendChild(document.createElement("div"));
  const root = createRoot(mount);
  const onSaved = vi.fn().mockRejectedValueOnce(new Error("save failed")).mockResolvedValue(undefined);
  const onOpenChange = vi.fn();
  const draft = { ...createDefaultTcpCodec(), rhaiScript: "// a local draft" };
  const click = async (label: string) => {
    const button = [...document.querySelectorAll("button")].find(el => el.textContent === label);
    expect(button, label).toBeDefined();
    await act(async () => button!.click());
  };
  try {
    await act(async () => root.render(
      <TcpCodecModal open onOpenChange={onOpenChange} titleContext="Test" listenerId={1}
        initialCodec={draft} packets={[]} profiles={[]} onProfilesChange={vi.fn()} onSaved={onSaved} />,
    ));
    await click(ko["tcp.codecTabScript"]);
    await click(ko["tcp.codecTabFraming"]);
    await click(ko["tcp.codecTabScope"]);
    await click(ko["tcp.codecApply"]);
    expect(onSaved).toHaveBeenCalledWith(expect.objectContaining({ mode: "script" }), 1, true);
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(document.querySelector('[role="alert"]')?.textContent).toContain("save failed");
    await click(ko["tcp.codecTabScript"]);
    expect(document.querySelector("textarea")?.value).toBe(draft.rhaiScript);
    await click(ko["tcp.codecApply"]);
    expect(onOpenChange).toHaveBeenCalledWith(false);
  } finally {
    await act(async () => root.unmount());
  }
});
