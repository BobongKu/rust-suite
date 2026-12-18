// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ComparerView } from "@/tools/ComparerView";
import { backend } from "@/bridge/client";

vi.mock("@/lib/preferences", () => ({
  usePreferences: () => ({ prefs: { comparerSyncScroll: false }, updatePrefs: vi.fn() }),
}));
vi.mock("@/lib/i18n", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("@/bridge/client", () => ({ backend: { comparerDiff: vi.fn(async () => []) } }));

const documents = ["봄", "여름🙂", "가을"].map((data, i) => ({ id: i + 1, label: data, data }));
const add = vi.fn();
let root: Root;
let mount: HTMLDivElement;
const render = (items: typeof documents) => act(async () => {
  root.render(<ComparerView items={items} onAddItem={add} onRemoveItem={vi.fn()} onClearItems={vi.fn()} />);
});

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
});
afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

it("keeps the surviving right document and selects a different left document after deletion", async () => {
  await render(documents);
  expect(backend.comparerDiff).toHaveBeenLastCalledWith("봄", "여름🙂", true);
  await render(documents.slice(1));
  expect(backend.comparerDiff).toHaveBeenLastCalledWith("가을", "여름🙂", true);
  await render(documents.slice(1, 2));
  await render(documents.slice(1));
  expect(backend.comparerDiff).toHaveBeenLastCalledWith("여름🙂", "가을", true);
});

it("counts pasted UTF-8 bytes and keeps the last emoji whole in text previews", async () => {
  const data = "가".repeat(63) + "🙂끝";
  vi.stubGlobal("navigator", { clipboard: { readText: async () => data } });
  await render([{ id: 1, label: "제목", data }]);
  const paste = Array.from(mount.querySelectorAll("button")).find(button => button.textContent?.includes("comparer.paste"));
  await act(async () => { paste!.click(); });
  expect(add).toHaveBeenCalledWith("Pasted (196 B)", data);
  expect(mount.textContent).toContain("가".repeat(63) + "🙂");
});

it("hides old text while a new selection is pending and ignores superseded results", async () => {
  const result = (text: string) => [{ kind: "modified" as const, left: text, right: "여름🙂" }];
  let complete!: (blocks: ReturnType<typeof result>) => void;
  vi.mocked(backend.comparerDiff)
    .mockResolvedValueOnce(result("previous"))
    .mockImplementationOnce(() => new Promise<ReturnType<typeof result>>(resolve => { complete = resolve; }))
    .mockResolvedValueOnce(result("current"));
  await render(documents);
  expect(mount.querySelector("mark")?.textContent).toBe("previous");
  const options = mount.querySelectorAll<HTMLButtonElement>("button[aria-pressed]");
  await act(async () => { options[2].click(); });
  expect(backend.comparerDiff).toHaveBeenLastCalledWith("가을", "여름🙂", true);
  expect(mount.querySelector("mark")).toBeNull();
  await act(async () => { options[0].click(); });
  await act(async () => { complete(result("stale")); });
  expect(mount.querySelector("mark")?.textContent).toBe("current");
});
