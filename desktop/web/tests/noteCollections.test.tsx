// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { OrganizerView } from "@/tools/OrganizerView";
import { backend } from "@/bridge/client";

vi.mock("@/lib/i18n", () => ({ useI18n: () => ({ locale: "ko", t: (key: string) => key }) }));
vi.mock("@/bridge/client", () => ({ backend: {
  listOrganizerCollections: vi.fn(async () => ["Inbox", "Reading"]),
  createOrganizerCollection: vi.fn(),
  deleteOrganizerCollection: vi.fn(),
} }));

let root: Root;
const changed = vi.fn();
const buttons = () => Array.from(document.querySelectorAll("button"));
const click = async (button: HTMLButtonElement) => act(async () => button.click());

beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  root = createRoot(document.body.appendChild(document.createElement("div")));
  await act(async () => root.render(
    <OrganizerView items={[]} highlights={{}} onImportColors={vi.fn()} setItemHighlight={vi.fn()}
      onCollectionsChanged={changed} onUpdateItem={vi.fn()} onOpenSettings={vi.fn()} />,
  ));
});
afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

it("preserves the draft when a collection cannot be created and lets the user retry", async () => {
  vi.mocked(backend.createOrganizerCollection).mockRejectedValueOnce("write failed")
    .mockResolvedValueOnce(["Inbox", "Reading", "산책"]);
  await click(buttons().find(b => b.textContent?.trim() === "common.add")!);
  const input = document.querySelector<HTMLInputElement>('input[aria-label="organizer.newCollection"]')!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, "산책");
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  const submit = input.closest("form")!.querySelector<HTMLButtonElement>('button[type="submit"]')!;
  await click(submit);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain("write failed");
  expect(input.value).toBe("산책");
  expect(input.isConnected).toBe(true);
  expect(changed).not.toHaveBeenCalled();
  await click(submit);
  expect(changed).toHaveBeenCalledTimes(1);
  expect(document.querySelector('[role="alert"]')).toBeNull();
  expect(document.querySelector('[aria-label="common.delete 산책"]')).toBeTruthy();
});

it("keeps the collection and its notes in place when deletion fails", async () => {
  vi.mocked(backend.deleteOrganizerCollection).mockRejectedValueOnce("cannot delete");
  const selector = 'button[aria-label="common.delete Reading"]';
  await click(document.querySelector<HTMLButtonElement>(selector)!);
  await click(buttons().find(b => b.textContent?.trim() === "common.delete")!);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain("cannot delete");
  expect(document.querySelector(selector)).toBeTruthy();
  expect(changed).not.toHaveBeenCalled();
});
