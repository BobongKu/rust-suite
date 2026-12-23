import * as React from "react";
import { ChevronDown, ChevronRight, Download, Loader2, RefreshCw, Smartphone } from "lucide-react";
import { backend } from "@/bridge/client";
import type {
  AndroidSdkStatusDto,
  MobileHardwareProfileDto,
  MobileSystemImageDto,
} from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useI18n } from "@/lib/i18n";
import { ImageDownloadPanel } from "./ImageDownloadPanel";
import { EnvSetupPanel } from "./EnvSetupPanel";

function suggestedName(profile: string, api: number, names: string[]) {
  const base = `${profile.replace(/\s+/g, "_")}_API_${api}`;
  const taken = new Set(names.map((name) => name.toLowerCase()));
  let next = base;
  let n = 2;
  while (taken.has(next.toLowerCase())) next = `${base}_${n++}`;
  return next;
}

export interface AddDeviceDialogProps {
  mode: "avd" | "connect" | "setup" | null;
  onOpenChange: (open: boolean) => void;
  existingAvdNames: string[];
  sdkStatus?: AndroidSdkStatusDto | null;
  onCreated: (avdName: string, launched: boolean) => Promise<void> | void;
  onRefreshDevices: () => Promise<void> | void;
}

export function AddDeviceDialog({
  mode,
  onOpenChange,
  existingAvdNames,
  sdkStatus,
  onCreated,
  onRefreshDevices,
}: AddDeviceDialogProps) {
  const { t } = useI18n();
  const [images, setImages] = React.useState<MobileSystemImageDto[]>([]);
  const [profiles, setProfiles] = React.useState<MobileHardwareProfileDto[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  const [panel, setPanel] = React.useState<"form" | "download" | "setup">("form");
  const [downloadOrigin, setDownloadOrigin] = React.useState<"form" | "setup">("form");
  const suggested = React.useRef("");
  const [error, setError] = React.useState<string | null>(null);

  const [name, setName] = React.useState("");
  const [profileId, setProfileId] = React.useState("pixel_8");
  const [imageId, setImageId] = React.useState("");
  const [launchAfter, setLaunchAfter] = React.useState(true);
  const [advOpen, setAdvOpen] = React.useState(false);
  const [ramMb, setRamMb] = React.useState("4096");
  const [storageGb, setStorageGb] = React.useState("8");
  const [cpuCores, setCpuCores] = React.useState("4");
  // Snapshot refreshes should update duplicate detection without resetting an open form.
  const namesRef = React.useRef(existingAvdNames);
  namesRef.current = existingAvdNames;

  const isAvdFlow = mode === "avd" || mode === "setup";

  React.useEffect(() => {
    setPanel(mode === "setup" ? "setup" : "form");
    setDownloadOrigin("form");
    if (!isAvdFlow) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    setImages([]);
    setImageId("");
    setName("");
    void Promise.all([
      backend.mobileListSystemImages(),
      backend.mobileListHardwareProfiles(),
    ])
      .then(([imgs, profs]) => {
        if (cancelled) return;
        setImages(imgs);
        setProfiles(profs);
        const defaultProf = profs.find((p) => p.id === "pixel_8") ?? profs[0];
        if (defaultProf) {
          setProfileId(defaultProf.id);
          setRamMb(String(defaultProf.ramMb));
          setStorageGb(String(defaultProf.dataPartitionGb));
        }
        const defaultImg =
          imgs.find((i) => i.hostCompatible && i.recommendedForCapture) ??
          imgs.find((i) => i.hostCompatible) ??
          imgs[0];
        if (defaultImg) {
          setImageId(defaultImg.id);
          suggested.current = suggestedName(defaultProf?.name ?? "Pixel_8", defaultImg.apiLevel, namesRef.current);
          setName(suggested.current);
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [isAvdFlow, mode]);

  const envIncomplete = Boolean(sdkStatus && (!sdkStatus.adbPath || !sdkStatus.emulatorPath));
  const selectedImg = images.find((i) => i.id === imageId);
  const launchWarning = !selectedImg?.hostCompatible
    ? t("mobile.imageCpuMismatch")
    : sdkStatus && !sdkStatus.emulatorPath
      ? t("mobile.emulatorMissing")
      : sdkStatus?.linuxKvmMissing
        ? t("mobile.kvmCreateHint")
        : null;
  const trimmedName = name.trim();
  const isDuplicate =
    trimmedName.length > 0 &&
    existingAvdNames.some((n) => n.toLowerCase() === trimmedName.toLowerCase());
  const invalidOnWindows = /Windows/i.test(navigator.userAgent) &&
    (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(trimmedName) || trimmedName.endsWith("."));
  const invalidName =
    invalidOnWindows || trimmedName.length > 128 || trimmedName.includes("..") ||
    (trimmedName.length > 0 && !/^[A-Za-z0-9_.-]+$/.test(trimmedName));
  const canSubmit =
    isAvdFlow &&
    !loading &&
    !creating &&
    trimmedName.length > 0 &&
    !isDuplicate &&
    !invalidName &&
    Boolean(selectedImg) &&
    Boolean(profileId);

  const handleProfileChange = (nextId: string) => {
    setProfileId(nextId);
    const prof = profiles.find((p) => p.id === nextId);
    if (prof) {
      setRamMb(String(prof.ramMb));
      setStorageGb(String(prof.dataPartitionGb));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setCreating(true);
    setError(null);
    try {
      const parsedRam = Number.parseInt(ramMb, 10);
      const parsedStorage = Number.parseInt(storageGb, 10);
      const parsedCores = Number.parseInt(cpuCores, 10);
      const res = await backend.mobileCreateAvd({
        name: trimmedName,
        imageId,
        profileId,
        ramMb: Number.isFinite(parsedRam) ? parsedRam : null,
        dataPartitionGb: Number.isFinite(parsedStorage) ? parsedStorage : null,
        cpuCores: Number.isFinite(parsedCores) ? parsedCores : null,
        launchAfterCreate: launchAfter && !launchWarning,
      });
      await onCreated(res.avdName, res.launched);
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setCreating(false);
    }
  };

  const onInstalled = (image: MobileSystemImageDto) => {
    setImages((existing) => [image, ...existing.filter((i) => i.id !== image.id)]);
    setImageId(image.id);
    if (!name || name === suggested.current) {
      const profile = profiles.find((p) => p.id === profileId)?.name ?? "Pixel_8";
      suggested.current = suggestedName(profile, image.apiLevel, existingAvdNames);
      setName(suggested.current);
    }
    setError(null);
    setPanel("form");
    void onRefreshDevices();
  };
  const downloadButton = (
    <Button type="button" variant="outline" size="sm" disabled={creating}
      className="h-6 gap-1.5 px-2 text-[11px]" onClick={() => { setDownloadOrigin("form"); setPanel("download"); }}>
      <Download className="size-3" aria-hidden="true" />
      {t("mobile.downloadImages")}
    </Button>
  );
  const setupButton = (
    <Button type="button" variant="outline" size="sm" disabled={creating}
      className="h-6 gap-1.5 px-2 text-[11px]" onClick={() => setPanel("setup")}>
      <Download className="size-3" aria-hidden="true" />
      {t("mobile.envSetupBtn")}
    </Button>
  );

  return (
    <Dialog open={mode !== null} onOpenChange={onOpenChange}>
      <DialogContent className="block max-w-[30rem] p-0">
        <div className="flex min-h-11 items-center gap-2 border-b border-pane-line bg-chrome px-5 pr-12">
          <DialogTitle className="flex items-center gap-2 text-sm">
            <Smartphone className="h-4 w-4 text-primary" aria-hidden="true" />
            <span>
              {mode === "connect" ? t("mobile.connectDeviceTitle")
                : panel === "setup" ? t("mobile.envSetupTitle")
                  : panel === "download" ? t("mobile.downloadImages") : t("mobile.createAvdTitle")}
            </span>
          </DialogTitle>
          <DialogDescription className="sr-only">{t("mobile.noDevicesDesc")}</DialogDescription>
        </div>

        {mode === "connect" ? (
          <div className="space-y-4 px-5 pt-4 text-xs">
            <div className="space-y-1.5 leading-relaxed">
              <div className="font-medium text-foreground">USB</div>
              <div className="text-muted-foreground">
                {t("mobile.usbHint")}
              </div>
            </div>
            <div className="space-y-1.5 leading-relaxed">
              <div className="font-medium text-foreground">Wi-Fi (adb connect)</div>
              <code className="block overflow-auto rounded-sm border border-pane-line bg-chrome px-2 py-1 font-mono text-[11px] text-foreground">
                adb pair &lt;ip&gt;:&lt;port&gt; &amp;&amp; adb connect &lt;ip&gt;:&lt;port&gt;
              </code>
            </div>
            <div className="-mx-5 flex justify-end gap-2 border-t border-pane-line bg-chrome px-5 py-3">
              <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
                {t("common.cancel")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="default"
                onClick={() => {
                  void onRefreshDevices();
                  onOpenChange(false);
                }}
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                {t("common.refresh")}
              </Button>
            </div>
          </div>
        ) : panel === "setup" ? (
          <EnvSetupPanel
            onBack={mode === "avd" ? () => setPanel("form") : undefined}
            onContinueToAvd={() => setPanel("form")}
            onClose={() => onOpenChange(false)}
            onCompleted={() => {
              void onRefreshDevices();
            }}
            onOpenDownloadImages={() => {
              setDownloadOrigin("setup");
              setPanel("download");
            }}
          />
        ) : panel === "download" ? (
          <ImageDownloadPanel onBack={() => setPanel(downloadOrigin)} onInstalled={onInstalled} />
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 px-5 pt-4 text-xs">
            {loading ? (
              <div className="flex items-center justify-center gap-2 py-8 text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>{t("common.loading")}</span>
              </div>
            ) : images.length === 0 ? (
              <div className="space-y-2 rounded-md border border-[var(--warn-fg)]/40 bg-[var(--warn-bg)] p-3 text-[var(--warn-fg)]">
                <div className="font-medium">{t("mobile.noImages")}</div>
                <div className="text-[11px] opacity-90">
                  {t(sdkStatus?.canDownloadImages === false ? "mobile.imageToolsRequired" : "mobile.installImages")}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {downloadButton}
                  {envIncomplete && setupButton}
                </div>
              </div>
            ) : (
              <>
                {envIncomplete && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--warn-fg)]/40 bg-[var(--warn-bg)] px-3 py-2 text-[var(--warn-fg)]">
                    <span className="text-[11px]">
                      {t(!sdkStatus?.adbPath ? "mobile.adbMissing" : "mobile.emulatorMissing")}
                    </span>
                    {setupButton}
                  </div>
                )}
                <div className="space-y-1">
                  <label htmlFor="avd-name-input" className="font-medium text-foreground">
                    {t("mobile.avdNameLabel")}
                  </label>
                  <Input
                    id="avd-name-input"
                    aria-invalid={isDuplicate || invalidName}
                    aria-describedby={isDuplicate || invalidName ? "avd-name-error" : undefined}
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Pixel_8_API_35"
                    className="h-7 font-mono text-xs"
                  />
                  {(isDuplicate || invalidName) && (
                    <div id="avd-name-error" role="alert" className="text-xs text-err-fg">
                      {t(isDuplicate ? "mobile.duplicateName" : invalidOnWindows ? "mobile.windowsName" : "mobile.nameFormat")}
                    </div>
                  )}
                </div>

                <div className="space-y-1">
                  <label htmlFor="mobile-avdProfileLabel" className="font-medium text-foreground">{t("mobile.avdProfileLabel")}</label>
                  <Select value={profileId} onValueChange={handleProfileChange}>
                    <SelectTrigger id="mobile-avdProfileLabel" className="h-7 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {profiles.map((p) => (
                        <SelectItem key={p.id} value={p.id} className="text-xs">
                          {p.name} ({p.width}×{p.height})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="mobile-avdImageLabel" className="font-medium text-foreground">{t("mobile.avdImageLabel")}</label>
                    {downloadButton}
                  </div>
                  <Select value={imageId} onValueChange={setImageId}>
                    <SelectTrigger id="mobile-avdImageLabel" className="h-7 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {images.map((img) => (
                        <SelectItem key={img.id} value={img.id} className="text-xs">
                          API {img.apiLevel} · {img.tagDisplay} · {img.abi}
                          {!img.hostCompatible ? ` (${t("mobile.compatWarning")})` : ""}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {selectedImg && (
                    <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                      <span>{selectedImg.tagDisplay}</span>
                      <span>·</span>
                      <span className="font-mono">{selectedImg.abi}</span>
                      {selectedImg.recommendedForCapture ? (
                        <span className="text-[var(--ok-fg)]">{t("mobile.rootSupport")}</span>
                      ) : (
                        <span className="text-[var(--warn-fg)]">{t("mobile.playStoreImage")}</span>
                      )}
                    </div>
                  )}
                </div>

                <div className="rounded-md border border-border">
                  <button
                    type="button"
                    onClick={() => setAdvOpen((v) => !v)}
                    className="flex w-full cursor-pointer items-center gap-1.5 px-2.5 py-1.5 text-left text-[11px] font-medium text-muted-foreground hover:text-foreground"
                  >
                    {advOpen ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                    <span>{t("mobile.advancedSettings")}</span>
                  </button>
                  {advOpen && (
                    <div className="grid grid-cols-3 gap-2 border-t border-border p-2.5">
                      <div className="space-y-1">
                        <label htmlFor="mobile-avdRamLabel" className="text-[11px] text-muted-foreground">{t("mobile.avdRamLabel")}</label>
                        <Input id="mobile-avdRamLabel"
                          type="number"
                          min={1024}
                          max={16384}
                          step={512}
                          value={ramMb}
                          onChange={(e) => setRamMb(e.target.value)}
                          className="h-7 font-mono text-xs"
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="mobile-avdStorageLabel" className="text-[11px] text-muted-foreground">{t("mobile.avdStorageLabel")}</label>
                        <Input id="mobile-avdStorageLabel"
                          type="number"
                          min={2}
                          max={64}
                          value={storageGb}
                          onChange={(e) => setStorageGb(e.target.value)}
                          className="h-7 font-mono text-xs"
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="mobile-avdCoresLabel" className="text-[11px] text-muted-foreground">{t("mobile.avdCoresLabel")}</label>
                        <Input id="mobile-avdCoresLabel"
                          type="number"
                          min={1}
                          max={16}
                          value={cpuCores}
                          onChange={(e) => setCpuCores(e.target.value)}
                          className="h-7 font-mono text-xs"
                        />
                      </div>
                    </div>
                  )}
                </div>

                {launchWarning && (
                  <div role="status" className="text-xs text-[var(--warn-fg)]">
                    {launchWarning}
                  </div>
                )}
                <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                  <input
                    type="checkbox"
                    disabled={Boolean(launchWarning)}
                    checked={launchAfter && !launchWarning}
                    onChange={(e) => setLaunchAfter(e.target.checked)}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>{t("mobile.avdLaunchAfter")}</span>
                </label>
              </>
            )}

            {error && (
              <div className="rounded border border-[var(--err-fg)]/40 bg-[var(--err-bg)] px-2.5 py-1.5 text-[11px] text-[var(--err-fg)]">
                {error}
              </div>
            )}

            <div className="-mx-5 flex justify-end gap-2 border-t border-pane-line bg-chrome px-5 py-3">
              <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" variant="default" size="sm" disabled={!canSubmit}>
                {creating && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                <span>{creating ? t("mobile.avdCreating") : t("mobile.avdCreateBtn")}</span>
              </Button>
            </div>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
