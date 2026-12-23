import * as React from "react";
import { CheckCircle2, CircleAlert, Download, Loader2, RefreshCw } from "lucide-react";
import { backend } from "@/bridge/client";
import type { MobileEnvInstallResult, MobileEnvProgress, MobileEnvSetupPlan } from "@/bridge/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";

interface Props {
  onBack?: () => void;
  onContinueToAvd?: () => void;
  onClose: () => void;
  onCompleted: (result: MobileEnvInstallResult | null, hasImages: boolean) => void;
  onOpenDownloadImages: () => void;
}

function formatBytesMb(bytes: number | null | undefined): string | null {
  if (!bytes || bytes <= 0) return null;
  const mb = bytes / (1024 * 1024);
  return mb >= 100 ? `${Math.round(mb)} MB` : `${mb.toFixed(1)} MB`;
}

export function EnvSetupPanel({
  onBack,
  onContinueToAvd,
  onClose,
  onCompleted,
  onOpenDownloadImages,
}: Props) {
  const { t } = useI18n();
  const [plan, setPlan] = React.useState<MobileEnvSetupPlan>();
  const [revision, setRevision] = React.useState(0);
  const [progress, setProgress] = React.useState<MobileEnvProgress | null>(null);
  const [installedResult, setInstalledResult] = React.useState<MobileEnvInstallResult | null>(null);
  const [error, setError] = React.useState("");
  const [responding, setResponding] = React.useState(false);
  const job = React.useRef<string | null>(null);
  const loading = !plan && !error;

  React.useEffect(() => {
    let disposed = false;
    setError("");
    setPlan(undefined);
    setInstalledResult(null);
    void backend
      .mobileInspectEnvPlan()
      .then((data) => {
        if (!disposed) setPlan(data);
      })
      .catch((err) => {
        if (!disposed) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      disposed = true;
      const id = job.current;
      job.current = null;
      if (id) void backend.mobileEnvInstallAction(id, null).catch(() => {});
    };
  }, [revision]);

  const install = async () => {
    if (!plan || !plan.canInstall || job.current) return;
    const id = crypto.randomUUID();
    job.current = id;
    setError("");
    setProgress({
      kind: "progress",
      componentId: "",
      componentName: "",
      phase: "downloading",
      percent: null,
      downloadedBytes: 0,
      totalBytes: 0,
    });
    try {
      const result = await backend.mobileInstallAndroidEnv(id, plan.sdkRoot, (update) => {
        if (job.current === id) {
          setProgress(update);
          setResponding(false);
        }
      });
      if (job.current === id && result) {
        setInstalledResult(result);
        setPlan((prev) =>
          prev
            ? {
                ...prev,
                ready: Boolean(result.sdk.adbPath && result.sdk.emulatorPath),
                canInstall: false,
                installedImagesCount: result.sdk.installedImagesCount ?? prev.installedImagesCount,
                components: prev.components.map((c) => {
                  const installedPath =
                    c.id === "platform-tools"
                      ? result.sdk.adbPath
                      : c.id === "emulator"
                        ? result.sdk.emulatorPath
                        : c.installedPath;
                  return {
                    ...c,
                    installed: Boolean(installedPath),
                    installedPath: installedPath ?? null,
                  };
                }),
              }
            : prev,
        );
        onCompleted(result, (result.sdk.installedImagesCount ?? 0) > 0);
      }
    } catch (err) {
      if (job.current === id) setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (job.current === id) {
        job.current = null;
        setProgress(null);
        setResponding(false);
      }
    }
  };

  const respond = async (license: string | null) => {
    if (!job.current || responding) return;
    setResponding(true);
    try {
      await backend.mobileEnvInstallAction(job.current, license);
    } catch (err) {
      setResponding(false);
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const totalMissingBytes =
    plan?.components
      .filter((c) => !c.installed && c.supported && c.downloadBytes)
      .reduce((acc, c) => acc + (c.downloadBytes ?? 0), 0) ?? 0;

  const phaseLabel =
    progress?.kind === "progress"
      ? progress.phase === "verifying"
        ? t("mobile.envPhaseVerifying")
        : progress.phase === "extracting"
          ? t("mobile.envPhaseExtracting")
          : t("mobile.envPhaseDownloading")
      : "";

  const isReady = Boolean(plan?.ready);
  const needsImages = Boolean(plan && plan.installedImagesCount === 0);

  return (
    <div className="space-y-4 px-5 pt-4 text-xs">
      {loading && (
        <div role="status" className="flex items-center justify-center gap-2 py-8 text-muted-foreground">
          <Loader2 className="size-4 animate-spin" aria-hidden="true" />
          <span>{t("mobile.envLoading")}</span>
        </div>
      )}

      {plan && (
        <>
          <p className="leading-relaxed text-muted-foreground">{t("mobile.envDesc")}</p>

          <div className="divide-y divide-border rounded-md border border-border bg-card">
            {plan.components.map((comp) => {
              const sizeLabel = formatBytesMb(comp.downloadBytes);
              return (
                <div key={comp.id} className="flex items-center justify-between gap-3 px-3 py-2.5">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 font-medium text-foreground">
                      {comp.installed ? (
                        <CheckCircle2 className="size-3.5 shrink-0 text-[var(--ok-fg)]" aria-hidden="true" />
                      ) : (
                        <CircleAlert className="size-3.5 shrink-0 text-[var(--warn-fg)]" aria-hidden="true" />
                      )}
                      <span>
                        {comp.id === "platform-tools"
                          ? t("mobile.envPlatformTools")
                          : comp.id === "emulator"
                            ? t("mobile.envEmulator")
                            : comp.name}
                      </span>
                    </div>
                    {comp.installed && comp.installedPath && (
                      <div className="truncate font-mono text-[11px] text-muted-foreground" title={comp.installedPath}>
                        {comp.installedPath}
                      </div>
                    )}
                    {!comp.installed && comp.supported && (comp.version || sizeLabel) && (
                      <div className="text-[11px] text-muted-foreground tabular-nums">
                        {[comp.version ? `v${comp.version}` : null, sizeLabel].filter(Boolean).join(" · ")}
                      </div>
                    )}
                  </div>
                  <Badge
                    variant="outline"
                    className={
                      comp.installed
                        ? "shrink-0 border-[var(--ok-fg)]/35 bg-[var(--ok-bg)] text-[var(--ok-fg)]"
                        : comp.supported
                          ? "shrink-0 border-[var(--warn-fg)]/35 bg-[var(--warn-bg)] text-[var(--warn-fg)]"
                          : "shrink-0 text-muted-foreground"
                    }
                  >
                    {comp.installed
                      ? t("mobile.envInstalled")
                      : comp.supported
                        ? t("mobile.envMissing")
                        : t("mobile.unsupported")}
                  </Badge>
                </div>
              );
            })}
          </div>

          <div className="space-y-1 text-[11px] text-muted-foreground">
            <div>
              {t("mobile.imageLocation")}{" "}
              <span className="break-all font-mono text-foreground">{plan.sdkRoot}</span>
            </div>
            {!isReady && totalMissingBytes > 0 && !progress && (
              <div className="tabular-nums">
                {t("mobile.envTotalSize", { size: formatBytesMb(totalMissingBytes) ?? "" })}
              </div>
            )}
            {plan.linuxKvmMissing && (
              <div className="text-[var(--warn-fg)]">{t("mobile.kvmCreateHint")}</div>
            )}
          </div>

          {isReady && (
            <div
              role="status"
              className="rounded-md border border-[var(--ok-fg)]/35 bg-[var(--ok-bg)] px-3 py-2 text-[var(--ok-fg)]"
            >
              {installedResult ? t("mobile.envReadyDone") : t("mobile.envAlreadyReady")}
            </div>
          )}
        </>
      )}

      {progress?.kind === "license" && (
        <section className="space-y-2">
          <h3 className="font-medium text-foreground">{t("mobile.imageLicense")}</h3>
          <pre
            tabIndex={0}
            className="max-h-56 overflow-y-auto whitespace-pre-wrap break-words rounded border border-border bg-background p-2 text-[11px]"
          >
            {progress.text}
          </pre>
        </section>
      )}

      {progress?.kind === "progress" && (
        <div role="status" className="space-y-2">
          <div className="flex items-center gap-2 text-foreground">
            <Loader2 className="size-3.5 shrink-0 animate-spin" aria-hidden="true" />
            <span className="truncate">
              {progress.componentName ? `${progress.componentName} · ${phaseLabel}` : phaseLabel}
            </span>
            {progress.percent !== null && (
              <span className="ml-auto shrink-0 tabular-nums">{progress.percent}%</span>
            )}
          </div>
          <progress
            className="h-1 w-full accent-primary"
            aria-label={phaseLabel}
            value={progress.percent ?? undefined}
            max={100}
          />
          {progress.totalBytes > 0 && progress.phase === "downloading" && (
            <div className="text-right text-[11px] text-muted-foreground tabular-nums">
              {formatBytesMb(progress.downloadedBytes) ?? "0 MB"} / {formatBytesMb(progress.totalBytes)}
            </div>
          )}
        </div>
      )}

      {error && (
        <div role="alert" className="break-words text-err-fg">
          {error}
        </div>
      )}

      <div className="-mx-5 flex items-center justify-end gap-2 border-t border-pane-line bg-chrome px-5 py-3">
        {!progress && !loading && (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="mr-auto gap-1.5"
            onClick={() => setRevision((n) => n + 1)}
          >
            <RefreshCw className="size-3.5" aria-hidden="true" />
            {t("common.refresh")}
          </Button>
        )}

        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={responding}
          onClick={() => (progress ? void respond(null) : onBack ? onBack() : onClose())}
        >
          {progress ? t("common.cancel") : onBack ? t("common.back") : t("common.close")}
        </Button>

        {progress?.kind === "license" ? (
          <Button
            type="button"
            size="sm"
            disabled={responding}
            onClick={() => void respond(progress.text)}
          >
            {t("mobile.acceptImageLicense")}
          </Button>
        ) : !progress && isReady ? (
          needsImages ? (
            <Button type="button" size="sm" className="gap-1.5" onClick={onOpenDownloadImages}>
              <Download className="size-3.5" aria-hidden="true" />
              {t("mobile.downloadImages")}
            </Button>
          ) : (
            <Button type="button" size="sm" onClick={onContinueToAvd ?? onBack ?? onClose}>
              {onContinueToAvd || onBack ? t("mobile.envNextCreateAvd") : t("common.close")}
            </Button>
          )
        ) : !progress && plan?.canInstall ? (
          <Button type="button" size="sm" className="gap-1.5" onClick={() => void install()}>
            <Download className="size-3.5" aria-hidden="true" />
            {t("mobile.envInstallBtn")}
          </Button>
        ) : null}
      </div>
    </div>
  );
}
