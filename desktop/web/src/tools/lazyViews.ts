import { lazy } from "react";

// A menu loads its view on first use. The launcher and navigation stay mounted.
export const ProxyView = lazy(() =>
  import("@/tools/ProxyView").then(({ ProxyView }) => ({ default: ProxyView })),
);
export const UdpView = lazy(() =>
  import("@/tools/UdpView").then(({ UdpView }) => ({ default: UdpView })),
);
export const MobileView = lazy(() =>
  import("@/tools/MobileView").then(({ MobileView }) => ({ default: MobileView })),
);

export const TcpView = lazy(() =>
  import("@/tools/TcpView").then(({ TcpView }) => ({ default: TcpView })),
);
export const RepeaterView = lazy(() =>
  import("@/tools/RepeaterView").then(({ RepeaterView }) => ({ default: RepeaterView })),
);
export const TargetView = lazy(() =>
  import("@/tools/TargetView").then(({ TargetView }) => ({ default: TargetView })),
);
export const IntruderView = lazy(() =>
  import("@/tools/IntruderView").then(({ IntruderView }) => ({ default: IntruderView })),
);
export const DecoderView = lazy(() =>
  import("@/tools/DecoderView").then(({ DecoderView }) => ({ default: DecoderView })),
);
export const ComparerView = lazy(() =>
  import("@/tools/ComparerView").then(({ ComparerView }) => ({ default: ComparerView })),
);
export const LoggerView = lazy(() =>
  import("@/tools/LoggerView").then(({ LoggerView }) => ({ default: LoggerView })),
);
export const OrganizerView = lazy(() =>
  import("@/tools/OrganizerView").then(({ OrganizerView }) => ({ default: OrganizerView })),
);
export const McpView = lazy(() =>
  import("@/tools/McpView").then(({ McpView }) => ({ default: McpView })),
);
export const CollaboratorView = lazy(() =>
  import("@/tools/SequencerAndCollaborator").then(({ CollaboratorView }) => ({ default: CollaboratorView })),
);
export const SequencerView = lazy(() =>
  import("@/tools/SequencerAndCollaborator").then(({ SequencerView }) => ({ default: SequencerView })),
);
