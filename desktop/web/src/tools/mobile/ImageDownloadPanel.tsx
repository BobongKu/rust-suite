import * as React from "react";
import { Download, Loader2, RefreshCw } from "lucide-react";
import { backend } from "@/bridge/client";
import type { MobileImageCatalog, MobileImageProgress, MobileSystemImageDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useI18n } from "@/lib/i18n";

interface Props {
  onBack: () => void;
  onInstalled: (image: MobileSystemImageDto) => void;
}

export function ImageDownloadPanel({ onBack, onInstalled }: Props) {
  const { t } = useI18n();
  const [catalog, setCatalog] = React.useState<MobileImageCatalog>();
  const [revision, setRevision] = React.useState(0);
  const [packageId, setPackageId] = React.useState("");
  const [progress, setProgress] = React.useState<MobileImageProgress | null>(null);
  const [error, setError] = React.useState("");
  const [responding, setResponding] = React.useState(false);
  const job = React.useRef<string | null>(null);
  const images = catalog?.images ?? [];
  const selected = images.find((img) => img.packageId === packageId);
  const apis = [...new Set(images.map((img) => img.api))];
  const variants = images.filter((img) => img.api === selected?.api);
  const loading = !catalog && !error;

  React.useEffect(() => {
    let disposed = false;
    setError("");
    setCatalog(undefined);
    void backend.mobileListDownloadableImages().then((data) => {
      if (disposed) return;
      setCatalog(data);
      setPackageId(data.images[0]?.packageId ?? "");
    }).catch((err) => {
      if (!disposed) setError(String(err));
    });
    return () => {
      disposed = true;
      const id = job.current;
      job.current = null;
      if (id) void backend.mobileImageInstallAction(id, null).catch(() => {});
    };
  }, [revision]);

  const install = async () => {
    if (!catalog || !selected || job.current) return;
    const id = crypto.randomUUID();
    job.current = id;
    setError("");
    setProgress({ kind: "installing", percent: null });
    try {
      const installed = await backend.mobileInstallSystemImage(id, packageId, catalog.sdkRoot, (update) => {
        if (job.current === id) {
          setProgress(update);
          setResponding(false);
        }
      });
      if (job.current === id && installed) onInstalled(installed);
    } catch (err) {
      if (job.current === id) setError(String(err));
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
      await backend.mobileImageInstallAction(job.current, license);
    } catch (err) {
      setResponding(false);
      setError(String(err));
    }
  };

  return (
    <div className="space-y-4 px-5 pt-4 text-xs">
      {loading && (
        <div role="status" className="flex items-center justify-center gap-2 py-8 text-muted-foreground">
          <Loader2 className="size-4 animate-spin" aria-hidden="true" />
          {t("mobile.fetchImages")}
        </div>
      )}
      {catalog && !selected && <p role="status">{t("mobile.noMoreImages")}</p>}
      {selected && catalog && (
        <>
          <div className="flex items-end gap-3">
            <div className="w-24 shrink-0 space-y-1">
              <label htmlFor="image-api" className="font-medium">API</label>
              <Select value={selected.api} disabled={Boolean(progress)}
                onValueChange={(api) => setPackageId(images.find((img) => img.api === api)!.packageId)}>
                <SelectTrigger id="image-api" className="h-7 text-xs"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {apis.map((api) => <SelectItem key={api} value={api}>{api}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div className="min-w-0 flex-1 space-y-1">
              <label htmlFor="image-package" className="font-medium">{t("mobile.avdImageLabel")}</label>
              <Select value={packageId} onValueChange={setPackageId} disabled={Boolean(progress)}>
                <SelectTrigger id="image-package" className="h-7 w-full text-xs"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {variants.map((img) => (
                    <SelectItem key={img.packageId} value={img.packageId} className="text-xs">
                      {img.tag} · {img.abi}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="space-y-1 text-muted-foreground">
            <div className="font-medium text-foreground">{selected.description}</div>
            <div>{t("mobile.imageLocation")} <span className="break-all font-mono">{catalog.sdkRoot}</span></div>
            {!progress && <p>{t("mobile.imageDownloadNote")}</p>}
          </div>
        </>
      )}
      {progress?.kind === "license" && (
        <section className="space-y-2">
          <h3 className="font-medium">{t("mobile.imageLicense")}</h3>
          <pre tabIndex={0} className="max-h-56 overflow-y-auto whitespace-pre-wrap break-words rounded border border-border bg-background p-2 text-[11px]">
            {progress.text}
          </pre>
        </section>
      )}
      {progress?.kind === "installing" && (
        <div role="status" className="space-y-2">
          <div className="flex items-center gap-2">
            <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
            {t("mobile.installingImage")}
            {progress.percent !== null && <span className="ml-auto tabular-nums">{progress.percent}%</span>}
          </div>
          <progress className="h-1 w-full accent-primary" aria-label={t("mobile.installingImage")}
            value={progress.percent ?? undefined} max={100} />
        </div>
      )}
      {error && <div role="alert" className="break-words text-err-fg">{error}</div>}
      <div className="-mx-5 flex items-center justify-end gap-2 border-t border-pane-line bg-chrome px-5 py-3">
        {!progress && !loading && (
          <Button type="button" size="sm" variant="ghost" className="mr-auto gap-1.5"
            onClick={() => setRevision((n) => n + 1)}>
            <RefreshCw className="size-3.5" aria-hidden="true" />{t("common.refresh")}
          </Button>
        )}
        <Button type="button" size="sm" variant="outline" disabled={responding}
          onClick={() => progress ? void respond(null) : onBack()}>
          {t(progress ? "common.cancel" : "common.back")}
        </Button>
        {progress?.kind === "license" ? (
          <Button type="button" size="sm" disabled={responding} onClick={() => void respond(progress.text)}>
            {t("mobile.acceptImageLicense")}
          </Button>
        ) : !progress && selected ? (
          <Button type="button" size="sm" className="gap-1.5" onClick={() => void install()}>
            <Download className="size-3.5" aria-hidden="true" />{t("mobile.installImage")}
          </Button>
        ) : null}
      </div>
    </div>
  );
}
