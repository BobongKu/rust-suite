// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ImportNoteColors } from "@/features/projects/ImportNoteColors";
import type { NoteHighlights } from "@/features/projects/localDocuments";

const key = "rustsuite.organizer.highlights.v1";
const original = JSON.stringify({ 1: "blue", 2: "red", 3: "green", 4: "pink" });
const items = [1, 2, 3].map(id => ({ id, collection: "Inbox", notes: "노트 " + id }));
const onImport = vi.fn();
let root: Root;
const render = (highlights: NoteHighlights = { 2: "gray" }, notes = items) => act(async () => {
  root.render(<ImportNoteColors items={notes} highlights={highlights} onImport={onImport} />);
});
const click = (el: HTMLElement) => act(async () => el.click());
const trigger = () => document.querySelector<HTMLButtonElement>('button[aria-haspopup="dialog"]')!;
const options = () => [...document.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')];
const apply = () => [...document.querySelectorAll<HTMLButtonElement>('[role="dialog"] button')]
  .find(el => el.textContent?.includes("개 적용"))!;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.setItem(key, original);
  root = createRoot(document.body.appendChild(document.createElement("div")));
});

afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
  localStorage.clear();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

it("imports a reviewed subset and keeps the original color map", async () => {
  await render();
  await click(trigger());
  expect(options()).toHaveLength(2);
  expect(apply().disabled).toBe(true);
  expect(document.body.textContent).not.toContain("노트 2");
  await click(options()[1]);
  await click(apply());
  expect(onImport).toHaveBeenCalledExactlyOnceWith({ 3: "green" });
  expect(localStorage.getItem(key)).toBe(original);
});

it("drops selections for removed or newly colored notes while the dialog is open", async () => {
  await render({});
  await click(trigger());
  for (const option of options()) await click(option);
  await render({ 1: "orange" }, items.slice(0, 2));
  await click(apply());
  expect(onImport).toHaveBeenCalledExactlyOnceWith({ 2: "red" });
});

it("discards selections on Escape and hides the import when no matches remain", async () => {
  await render();
  await click(trigger());
  await click(options()[0]);
  await act(async () => {
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  });
  expect(document.querySelector('[role="dialog"]')).toBeNull();
  await click(trigger());
  expect(options().every(item => !item.checked)).toBe(true);
  await render({ 1: "pink", 2: "pink", 3: "pink" });
  expect(trigger()).toBeNull();
  expect(onImport).not.toHaveBeenCalled();
});
