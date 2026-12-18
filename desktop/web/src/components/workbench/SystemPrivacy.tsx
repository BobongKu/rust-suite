import * as React from "react";
import { Info, Shield, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";

export function CertificateStatus({ trusted }: { trusted?: boolean }) {
  const { t } = useI18n();
  const Icon = trusted ? ShieldCheck : Shield;
  return (
    <div role="status" className="space-y-1.5 text-xs">
      <div className="flex items-center gap-1.5 font-medium">
        <Icon aria-hidden="true" className="size-3.5 shrink-0" />
        {t(trusted === undefined ? "capture.caUnknown" : trusted ? "capture.caReadyShort" : "capture.caMissingShort")}
      </div>
      {trusted === false && (
        <p className="flex items-start gap-1.5 break-keep leading-relaxed text-muted-foreground">
          <Info aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
          {t("privacy.certificateWarning")}
        </p>
      )}
    </div>
  );
}

interface CertificateTrustProps {
  trusted: boolean;
  busy: boolean;
  onChange: (trusted: boolean) => Promise<void>;
  cancelReviewRef?: React.Ref<() => boolean>;
}

export function CertificateTrust(props: CertificateTrustProps) {
  // A change to the underlying value invalidates the pending confirmation.
  return <TrustReview key={String(props.trusted)} {...props} />;
}

function TrustReview({ trusted, busy, onChange, cancelReviewRef }: CertificateTrustProps) {
  const { t } = useI18n();
  const [reviewing, setReviewing] = React.useState(false);
  const button = React.useRef<HTMLButtonElement>(null);
  const cancel = React.useRef<HTMLButtonElement>(null);
  const id = React.useId();

  React.useEffect(() => {
    if (reviewing) cancel.current?.focus();
  }, [reviewing]);

  const close = () => {
    setReviewing(false);
    button.current?.focus();
  };

  React.useImperativeHandle(cancelReviewRef, () => () => {
    if (!reviewing || busy) return false;
    close();
    return true;
  }, [reviewing, busy]);

  return (
    <section className="space-y-2 break-keep px-3 py-2.5 text-xs">
      <CertificateStatus trusted={trusted} />
      <Button
        ref={button}
        type="button"
        variant="outline"
        className="w-full"
        aria-expanded={reviewing}
        aria-controls={id}
        disabled={busy}
        onClick={() => reviewing ? close() : setReviewing(true)}
      >
        {t(trusted ? "mcp.caUntrustBtn" : "mcp.caTrustBtn")}
      </Button>
      <div id={id} hidden={!reviewing} className="space-y-2 rounded-md border border-border bg-secondary/40 p-2.5">
        <p className="font-medium">{t(trusted ? "privacy.removeTitle" : "privacy.trustTitle")}</p>
        <p className="leading-relaxed text-muted-foreground" id={id + "-impact"}>
          {t(trusted ? "privacy.removeEffect" : "privacy.trustEffect")}
        </p>
        <div className="flex flex-wrap justify-end gap-2">
          <Button ref={cancel} type="button" disabled={busy} onClick={close}>
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            disabled={busy || !reviewing}
            aria-describedby={id + "-impact"}
            onClick={() => void onChange(!trusted)}
          >
            {busy ? t("mcp.caTrustBusy") : t(trusted ? "privacy.confirmRemove" : "privacy.confirmTrust")}
          </Button>
        </div>
      </div>
    </section>
  );
}
