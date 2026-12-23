export type ToolId =
  | "target"
  | "intruder"
  | "proxy"
  | "tcp"
  | "udp"
  | "mobile"
  | "repeater"
  | "collaborator"
  | "sequencer"
  | "decoder"
  | "comparer"
  | "logger"
  | "organizer"
  | "mcp";

export type HighlightColor =
  | "red"
  | "orange"
  | "yellow"
  | "green"
  | "cyan"
  | "blue"
  | "pink"
  | "magenta"
  | "gray";

export interface HttpEntry {
  id: number;
  tool: string;
  host: string;
  port: number;
  secure: boolean;
  method: string;
  url: string;
  path: string;
  query: string;
  hasParams: boolean;
  paramCount: number;
  edited: boolean;
  statusCode: number;
  length: number;
  mimeType: string;
  extension: string;
  title: string;
  notes: string;
  tls: string;
  ip: string;
  time: string;
  listenerPort: number;
  responseTimeMs: number;
  startResponseMs?: number;
  protocol: string;
  inScope: boolean;
  detectedCharset?: string;
  highlight?: HighlightColor | null;
  originalRequestRaw?: string | null;
  cookies?: string;
  requestRaw: string;
  responseRaw: string;
  requestTruncated?: boolean;
  responseTruncated?: boolean;
  requestTotalBytes?: number;
  responseTotalBytes?: number;
  clientPid?: number | null;
  clientProcess?: string | null;
}

export interface HttpEntryDetailDto {
  id: number;
  detectedCharset: string;
  protocol: string;
  originalRequestRaw: string | null;
  requestRaw: string;
  responseRaw: string;
  requestTruncated: boolean;
  responseTruncated: boolean;
  requestTotalBytes: number;
  responseTotalBytes: number;
}

export interface InterceptItem {
  id: number;
  heldAt: string;
  kind: "HTTP" | "WS";
  direction: "Request" | "Response" | "To server" | "To client";
  method: string;
  host: string;
  port: number;
  secure: boolean;
  url: string;
  statusCode: number;
  length: number;
  raw: string;
}

export interface WsFrameItem {
  id: number;
  connectionId: number;
  host: string;
  url: string;
  direction: "To server" | "To client";
  opcode: string;
  length: number;
  edited: boolean;
  time: string;
  payload: string;
  preview: string;
  notes: string;
}

export interface MatchReplaceRuleDto {
  id: string;
  enabled: boolean;
  scope: "http" | "ws";
  item: string;
  name: string;
  match: string;
  replace: string;
  ruleType: "Literal" | "Regex";
  comment: string;
}

export interface ProxyRuleDto {
  id: string;
  enabled: boolean;
  booleanOp: string;
  matchItem: string;
  relationship: string;
  condition: string;
}

export type ProxyCertMode = "self_signed" | "per_host" | "specific_host" | "custom_p12";

export interface ProxyListenerUpdateDto {
  port?: number;
  bindMode?: "loopback" | "all" | "specific";
  bindAddress?: string;
  redirectHost?: string;
  redirectPort?: number;
  forceTls?: boolean;
  invisible?: boolean;
  certMode?: ProxyCertMode;
  certHostname?: string;
  certFile?: string;
  certPassword?: string;
  tlsProtocols?: string[];
  http2?: boolean;
  running?: boolean;
}

export interface ProxyListenerDto {
  id?: number;
  index: number;
  running: boolean;
  bind: "loopback" | "all" | "specific";
  bindMode?: "loopback" | "all" | "specific";
  bindAddress: string;
  port: number;
  interfaceLabel: string;
  http2: boolean;
  redirectHost?: string;
  redirectPort?: number;
  forceTls?: boolean;
  invisible?: boolean;
  certMode?: ProxyCertMode;
  certHostname?: string;
  certFile?: string;
  tlsProtocols?: string[];
  redirectLabel?: string;
  certLabel?: string;
  tlsLabel?: string;
}

export interface TlsPassthroughRuleDto {
  id: string;
  enabled: boolean;
  host: string;
  port: string;
  comment: string;
}

export interface TlsPassthroughConfigDto {
  rules: TlsPassthroughRuleDto[];
  autoAdd: boolean;
}

export interface LoggerConfigDto {
  enabled?: boolean;
  memoryLimitMb: number;
  maxRequestKb: number;
  maxResponseKb: number;
  tools: string[];
  ignoreSessionHandling: boolean;
  inScopeOnly: boolean;
  discardNoResponse: boolean;
  parameterizedOnly: boolean;
  mimeTypes: string[];
  statusClasses: string[];
  searchTerm: string;
  searchRegex: boolean;
  searchCase: boolean;
  searchNegative: boolean;
}

export interface ProxyOptionsDto {
  interceptRequests: boolean;
  interceptResponses: boolean;
  fixRequestNewlines: boolean;
  updateContentLengthRequests: boolean;
  updateContentLengthResponses: boolean;
  unpackGzip: boolean;
  unpackRequests: boolean;
  unhideHiddenFields: boolean;
  highlightUnhidden: boolean;
  enableDisabledFields: boolean;
  removeLengthLimits: boolean;
  removeJsValidation: boolean;
  removeAllJavaScript: boolean;
  removeObjectTags: boolean;
  httpsLinksToHttp: boolean;
  removeSecureFlag: boolean;
  stripSecurityHeaders: boolean;
  http10: boolean;
  http10Responses: boolean;
  closeRequests: boolean;
  closeResponses: boolean;
  stripProxyHeaders: boolean;
  removeUnsupportedEncodings: boolean;
  stripWsExtensions: boolean;
  disableWebInterface: boolean;
  suppressErrors: boolean;
  dontLog: boolean;
  logOutOfScope: boolean;
  matchReplaceInScopeOnly: boolean;
  wsMatchReplaceInScopeOnly: boolean;
}

export interface UpstreamProxyRuleDto {
  enabled: boolean;
  proxyType: "HTTP" | "SOCKS";
  hostPattern: string;
  proxyHost: string;
  proxyPort: number;
  username: string;
  password: string;
}

export interface NetworkOptionsDto {
  connectTimeoutSec: number;
  readTimeoutSec: number;
  keepAlive: boolean;
  upstreamProxies: UpstreamProxyRuleDto[];
}

export interface SystemFontsDto {
  ui: string[];
  mono: string[];
  all: string[];
}

export interface DecodedMessageDto {
  text: string;
  charset: string;
  totalBytes?: number;
  truncated?: boolean;
}

export interface ScopeRuleDto {
  id: string;
  enabled: boolean;
  kind: "include" | "exclude";
  prefix: string;
  includeSubdomains: boolean;
}

export interface RepeaterSendOptionsDto {
  updateContentLength: boolean;
  unpackCompressed: boolean;
  followRedirects: "never" | "on_site" | "in_scope" | "always";
  processCookies: boolean;
  enforceProtocol: boolean;
  normalizeCrlf: boolean;
  reuseH1: boolean;
  reuseH2: boolean;
  stripConnectionH2: boolean;
  alpnOverride: boolean;
  sniOverride?: string | null;
  timeoutMs?: number | null;
}

export interface RepeaterSendRequest {
  host: string;
  port: number;
  secure: boolean;
  http2: boolean;
  rawRequest: string;
  followRedirects?: boolean;
  redirectMode?: "never" | "on_site" | "in_scope" | "always";
  cookiesInRedirects?: boolean;
  modeAcrossHosts?: boolean;
  updateContentLength?: boolean;
  unpackGzip?: boolean;
  normalizeLineEndings?: boolean;
  keepAlive?: boolean;
  h2StripConnection?: boolean;
  requestCharset?: string;
  options?: RepeaterSendOptionsDto;
}

export interface RepeaterSendResponse {
  statusCode: number;
  length: number;
  responseBytes?: number;
  elapsedMs: number;
  protocol: string;
  detectedCharset?: string;
  rawResponse: string;
  rawResponseBase64?: string;
  error?: string;
}

export interface RunScriptRequest {
  host: string;
  port: number;
  secure: boolean;
  requestRaw: string;
  responseRaw?: string;
  script: string;
}

export interface RunScriptResponse {
  status: string;
  log: string[];
  error?: string;
  millis: number;
  newRequest?: string;
}

export interface PayloadPresetDto {
  name: string;
  items: string[];
}

export type PayloadProcessingRuleType =
  | "add_prefix"
  | "add_suffix"
  | "match_replace"
  | "substring"
  | "reverse_substring"
  | "modify_case"
  | "encode"
  | "decode"
  | "hash"
  | "add_raw"
  | "skip_regex"
  | "replace_placeholder";

export interface PayloadProcessingRuleDto {
  enabled: boolean;
  ruleType: PayloadProcessingRuleType;
  param1?: string;
  param2?: string;
  isRegex?: boolean;
  caseSensitive?: boolean;
}

export interface GrepMatchRuleDto {
  enabled: boolean;
  pattern: string;
  isRegex?: boolean;
  caseSensitive?: boolean;
  excludeHeaders?: boolean;
}

export interface GrepExtractRuleDto {
  enabled: boolean;
  name: string;
  startDelim?: string;
  endDelim?: string;
  regex?: string;
  maxLen?: number;
}

export interface AutoPauseConfigDto {
  enabled: boolean;
  pattern: string;
  isRegex?: boolean;
  caseSensitive?: boolean;
  pauseWhenMissing?: boolean;
}

export interface IntruderAttackRequest {
  tabId: string;
  attackType: "Sniper" | "Battering ram" | "Pitchfork" | "Cluster bomb";
  target: string;
  updateHostHeader: boolean;
  http2: boolean;
  markedRequest: string;
  payloads: string[];
  threads: number;
  delayMs: number;
  grepRegex?: string;
  payloadSets?: string[][];
  processingRules?: PayloadProcessingRuleDto[];
  urlEncodeChars?: string;
  delayRandomJitterMs?: number;
  delayIncrementMs?: number;
  autoThrottleCodes?: number[];
  retries?: number;
  retryPauseMs?: number;
  makeBaseline?: boolean;
  updateContentLength?: boolean;
  setConnectionClose?: boolean;
  grepMatch?: GrepMatchRuleDto[];
  grepExtract?: GrepExtractRuleDto[];
  grepPayloads?: boolean;
  autoPause?: AutoPauseConfigDto;
  followRedirects?: "never" | "on_site" | "in_scope" | "always";
}

export interface IntruderAttackStarted {
  attackId: number;
  totalRequests: number;
}

export interface IntruderResultDto {
  attackId: number;
  tabId: string;
  index: number;
  position: number;
  payload: string;
  isBaseline?: boolean;
  statusCode: number;
  length: number;
  elapsedMs: number;
  grepMatched: boolean;
  grepHits?: string[];
  extracted?: Record<string, string>;
  payloadReflected?: boolean;
  autoPaused?: boolean;
  error?: string;
  requestRaw: string;
  responseRaw: string;
}

export interface IntruderFinishedDto {
  attackId: number;
  tabId: string;
  completed: number;
  total: number;
  stopped: boolean;
  autoPaused?: boolean;
}

export type DecoderStepKind =
  | "decode"
  | "encode"
  | "hash"
  | "format"
  | "crypto"
  | "extract"
  | "transform"
  | "forensics"
  | "compress"
  | "web";

export interface DecoderStep {
  id: string;
  enabled: boolean;
  kind: DecoderStepKind;
  format: string;
  op?: string;
  direction?: "encode" | "decode" | string;
  params?: Record<string, unknown>;
  alphabet?: string;
  plusAsSpace?: boolean;
  fromCharset?: string;
  toCharset?: string;
  key?: string;
  iv?: string;
  mode?: string;
  algorithm?: string;
  jwtHeader?: string;
  jwtPayload?: string;
  jwtAlg?: string;
  jwtSecret?: string;
  radix?: number;
  wrapTags?: boolean;
  delimiter?: string;
  padding?: boolean;
  keyEncoding?: string;
  outputEncoding?: string;
  encoding?: string;
  crib?: string;
  shift?: number;
  rails?: number;
  offset?: number;
  bits?: string | number;
  salt?: string;
  iterations?: number;
  keyLen?: number;
  minLen?: number;
  pattern?: string;
  caseSensitive?: boolean;
  unique?: boolean;
  path?: string;
  find?: string;
  replace?: string;
  isRegex?: boolean;
  splitDelim?: string;
  joinDelim?: string;
  start?: number;
  length?: number;
  unit?: string;
  fromRadix?: number;
  toRadix?: number;
}

export interface DecoderAnalysisDto {
  byteCount: number;
  charCount: number;
  bitsPerByte: number;
  entropyAssessment:
    | "Too short to judge"
    | "Low (structured text)"
    | "Medium"
    | "High (likely compressed or encrypted)"
    | string;
  printableAsciiPercent: number;
  validUtf8: boolean;
  recognizedEncoding: string[];
  suggestedSteps: DecoderStep[];
}

export interface DiffBlockDto {
  kind: "equal" | "modified" | "deleted" | "inserted";
  left: string;
  right: string;
}

export interface SequencerCaptureRequest {
  host: string;
  port: number;
  secure: boolean;
  rawRequest: string;
  count: number;
  source: "cookie" | "form" | "custom";
  pattern: string;
}

export interface SequencerCaptureResponse {
  tokens: string[];
  attempted: number;
  errors: number;
}

export interface CharBucketDto {
  label: string;
  count: number;
  percent: number;
}

export interface SequencerAnalysisDto {
  count: number;
  uniqueCount: number;
  duplicateCount: number;
  minLen: number;
  maxLen: number;
  avgLen: number;
  shannonPerChar: number;
  effectiveBits: number;
  monobitOnesRatio: number;
  longestBitRun: number;
  verdict: string;
  summary: string;
  buckets: CharBucketDto[];
}

export interface OastStatusDto {
  running: boolean;
  server: string;
  status: string;
  correlationId: string;
  payloadHost?: string | null;
}

export interface OastInteractionDto {
  id: number;
  protocol: string;
  fullId: string;
  nonce: string;
  remoteAddress: string;
  queryType: string;
  timestamp: string;
  rawRequest: string;
  rawResponse: string;
}

export interface OrganizerItemDto {
  id: number;
  collection: string;
  tool: string;
  status: "New" | "In progress" | "Done" | "Postponed" | "Ignored";
  host: string;
  method: string;
  url: string;
  statusCode: number;
  length: number;
  notes: string;
  requestRaw: string;
  responseRaw: string;
  time: string;
}

export interface AlertItem {
  id: number;
  time: string;
  source: string;
  message: string;
}

export interface IssueItem {
  id: number;
  time: string;
  severity: "High" | "Medium" | "Low" | "Information";
  confidence: "Certain" | "Firm" | "Tentative";
  name: string;
  host: string;
  path: string;
  detail: string;
}

export interface ProxyStatusDto {
  listening: boolean;
  address: string;
  port: number;
  interceptEnabled: boolean;
  caFingerprint: string;
  browserAvailable: boolean;
}

export interface BrowserNoiseConfigDto {
  enabled: boolean;
  startUrl: string;
  hosts: string[];
  defaultHosts: string[];
  suppressedCount: number;
}

export interface DetectedBrowserDto {
  kind: string;
  label: string;
  path: string;
  degoogled: boolean;
  active: boolean;
}

export interface BrowserEngineInfoDto {
  activePath: string | null;
  activeLabel: string;
  activeDegoogled: boolean;
  configuredPath: string;
  configuredValid: boolean;
  detected: DetectedBrowserDto[];
  ungoogledInstallHint: string;
  platform: string;
}

export interface MemoryStatsDto {
  usedMb: number;
  totalGb: number;
  fraction: number;
}

export interface ProjectSessionDto {
  mode: "temporary" | "disk";
  name: string;
  filePath: string | null;
  autoSave: boolean;
  dirty: boolean;
  lastSavedAt: string | null;
  entryCount: number;
  wsCount: number;
  organizerCount: number;
  fileSizeBytes: number;
}

export interface RecentProjectDto {
  autoSave?: boolean;
  name: string;
  filePath: string;
  lastAccessedMs: number;
  lastAccessedLabel: string;
  fileSizeBytes: number;
  entryCount: number;
  exists: boolean;
}

export interface ProjectStartupInfoDto {
  recentProjectsError?: string;
  defaultDir: string;
  defaultProjectName: string;
  currentSession: ProjectSessionDto;
  recentProjects: RecentProjectDto[];
}

export interface ProjectOpenResultDto {
  session: ProjectSessionDto;
  workspaceState: Record<string, unknown> | null;
  recentProjects: RecentProjectDto[];
}

export type McpRiskLevel = "read" | "write" | "active";
export type McpProfileId = "core" | "surface" | "web" | "tcp" | "browser" | "mobile" | "full";
export type CaptureMode = "off" | "cli" | "system";

export interface AiClientDto {
  id: string;
  name: string;
  detected: boolean;
  connected: boolean;
  configPath: string;
  configuredUrl: string | null;
  inSync: boolean;
  skillsInstalled: number;
  skillsTotal: number;
}

export interface AiClientToggleResultDto {
  clients: AiClientDto[];
  mcpStatus: McpStatusDto;
}

export interface CaptureDiagnoseDto {
  ok: boolean;
  captureMode: CaptureMode | "tun";
  tunControlOk?: boolean | null;
  tunLastHeartbeatMs?: number | null;
  proxyListening: boolean;
  proxyUrl: string | null;
  interceptActive: boolean;
  caPemExists: boolean;
  caBundleExists: boolean;
  caTrustedInOs: boolean;
  osCaTrustSupported: boolean;
  cliBridgeActive: boolean;
  systemProxyActive: boolean;
  systemSocksActive: boolean;
  watchdogActive: boolean;
  curlTlsBackend: string;
  autoBypassedHosts: string[];
  liveProbeOk: boolean;
  liveProbeDetail: string;
  socks5Listening: boolean;
  socks5Url: string | null;
  socks5ProbeOk: boolean;
  socks5ProbeDetail: string;
  pluginsConnectedCount: number;
  pluginsOutOfSyncCount: number;
  pluginsOutOfSyncNames: string[];
  hints: string[];
}

export interface McpConfigDto {
  host: string;
  port: number;
  autoStart: boolean;
  requireAuth: boolean;
  authToken: string;
  readOnly: boolean;
  maxBodyBytes: number;
  disabledTools: string[];
  defaultProfile: McpProfileId;
  bypassLlmApis: boolean;
  redactSecrets: boolean;
  enforceScopeForActive: boolean;
  agentProxyEnabled: boolean;
  tcpCaptureEnabled: boolean;
}

export interface McpToolInfoDto {
  name: string;
  risk: McpRiskLevel;
  description: string;
  enabled: boolean;
  blockedByReadOnly: boolean;
  callCount: number;
  inputSchema: Record<string, unknown>;
}

export interface McpLogEntryDto {
  id: number;
  time: string;
  transport: "http" | "sse" | "local";
  method: string;
  toolName: string | null;
  status: "ok" | "blocked" | "error";
  durationMs: number;
  summary: string;
  requestJson: string;
  responseJson: string;
}

export interface McpStatusDto {
  running: boolean;
  boundAddress: string;
  endpointUrl: string;
  sseUrl: string;
  protocolVersion: string;
  serverName: string;
  serverVersion: string;
  totalCalls: number;
  activeSseSessions: number;
  lastError: string | null;
  config: McpConfigDto;
  tools: McpToolInfoDto[];
  proxyUrl: string | null;
  socks5Url: string | null;
  socks5Port: number | null;
  tcpCaptureEnabled: boolean;
  systemSocksEnabled: boolean;
  proxychainsConfPath: string;
  tcpWrapperPath: string;
  caPemPath: string;
  caBundlePath: string;
  caSpki: string;
  proxyEnvPath: string;
  runtimeJsonPath: string;
  systemProxyEnabled: boolean;
  systemProxySupported: boolean;
  systemProxyError: string | null;
  captureMode: CaptureMode;
  watchdogActive: boolean;
  caTrustedInOs: boolean;
  osCaTrustSupported: boolean;
  autoBypassedHosts: string[];
  llmBypassHosts: string[];
}

export interface McpSendToRepeaterEvent {
  title?: string | null;
  host: string;
  port: number;
  secure: boolean;
  http2: boolean;
  requestRaw: string;
}

export interface McpSendToIntruderEvent {
  title?: string | null;
  target: string;
  attackType: string;
  markedRequest: string;
  payloads: string[];
}

export interface BrowserTlsRejectionEvent {
  host: string;
  targetPort: number;
  sni: string | null;
  clientPid: number | null;
  clientProcess: string | null;
  alert: string | null;
  detail: string;
  leafSha256: string | null;
  caTrustedInOs: boolean;
  timestampMs: number;
}

export interface MqttTopicFilterDto {
  topic: string;
  qos: number;
}

export interface MqttPacketDto {
  packetType: string;
  packetTypeCode: number;
  dup: boolean;
  qos: number;
  retain: boolean;
  remainingLength: number;
  totalLength: number;
  protocolName?: string | null;
  protocolLevel?: number | null;
  cleanSession?: boolean | null;
  keepAlive?: number | null;
  clientId?: string | null;
  username?: string | null;
  password?: string | null;
  topic?: string | null;
  packetId?: number | null;
  returnCode?: number | null;
  returnCodeLabel?: string | null;
  topics: MqttTopicFilterDto[];
  payloadUtf8?: string | null;
  payloadHex?: string | null;
  payloadLen: number;
  payloadIsJson: boolean;
}

export interface ProtobufFieldDto {
  fieldNumber: number;
  wireType: "varint" | "fixed64" | "length_delimited" | "fixed32";
  wireTypeCode: number;
  intValue?: string | null;
  signedValue?: string | null;
  floatValue?: number | null;
  stringValue?: string | null;
  hexValue?: string | null;
  byteLen?: number | null;
  nested?: ProtobufFieldDto[] | null;
}

export interface GrpcFrameDto {
  compressed: boolean;
  frameLength: number;
  totalLength: number;
  fields: ProtobufFieldDto[];
  rawPayloadHex: string;
}

export interface ProtocolFieldDto {
  label: string;
  value: string;
  kind?: "meta" | "highlight" | "code" | "secret" | "hex" | string | null;
}

export interface ProtocolMetaDto {
  protocolId: string;
  displayName: string;
  category: string;
  signature: string;
  confidence: string;
  fields: ProtocolFieldDto[];
}

export interface ProtocolInspectionDto {
  detectedProtocol: string;
  summary: string;
  byteLen: number;
  hexPreview: string;
  textUtf8: string;
  textEuckr: string;
  mqtt?: MqttPacketDto | null;
  grpc?: GrpcFrameDto | null;
  protobuf?: ProtobufFieldDto[] | null;
  meta?: ProtocolMetaDto | null;
}

export interface ProtobufFieldEditDto {
  fieldNumber: number;
  wireType: "varint" | "fixed64" | "length_delimited" | "fixed32";
  value: string;
  valueEncoding?: "utf8" | "hex" | "base64";
  nested?: ProtobufFieldEditDto[];
}

export type TcpCodecStageKind =
  | "aes-gcm"
  | "aes-cbc"
  | "aes-ecb"
  | "aes-ctr"
  | "aes-cfb"
  | "xor"
  | "rc4"
  | "gzip"
  | "zlib"
  | "deflate"
  | "brotli"
  | "base64"
  | "base64url"
  | "hex"
  | "reverse";

export interface TcpKeyValueDto {
  value: string;
  encoding: "utf8" | "hex" | "base64";
}

export interface TcpCodecStageDto {
  id: string;
  enabled: boolean;
  kind: TcpCodecStageKind;
  key: string;
  keyEncoding: "utf8" | "hex" | "base64" | "sha256" | "pbkdf2";
  kdfSalt: string;
  kdfIterations: number;
  kdfKeyLen: number;
  keyVar: string;
  ivMode: "fixed" | "prepend" | "append" | "offset";
  iv: string;
  ivEncoding: "utf8" | "hex" | "base64";
  ivOffset: number;
  ivLen: number;
  ivVar: string;
  padding: "pkcs7" | "zero" | "none";
  gcmTagMode: "append" | "prepend";
  gcmAad: string;
  gcmAadEncoding: "utf8" | "hex" | "base64";
  streamScope: "packet" | "connection";
}

export interface TcpFramingRuleDto {
  targetScope: "whole" | "offset" | "delimiter" | "mqtt_payload" | "json_field" | "protobuf_field";
  skipPrefixBytes: number;
  skipSuffixBytes: number;
  delimiterStart: string;
  delimiterEnd: string;
  jsonFieldPath: string;
  protobufFieldNumber: number;
  lengthFieldKind: "none" | "u16_be" | "u16_le" | "u32_be" | "u32_le";
  lengthFieldOffset: number;
  lengthIncludesHeader: boolean;
  checksumKind: "none" | "crc32_be" | "crc32_le" | "md5" | "sha1" | "sha256" | "hmac_sha256";
  checksumScope: "body" | "header_and_body";
  checksumKey: string;
  checksumKeyEncoding: "utf8" | "hex" | "base64";
}

export interface TcpMatchRuleDto {
  targetFilter: string;
  minBytes: number;
  magicPrefixHex: string;
  startAfterPacket: number;
  skipIfPlaintext: boolean;
}

export interface TcpDynamicKeyRuleDto {
  id: string;
  enabled: boolean;
  varName: string;
  direction: "any" | "C->S" | "S->C";
  packetSeq: number;
  extractMode: "offset" | "json_field" | "regex";
  offset: number;
  length: number;
  jsonPath: string;
  regexPattern: string;
  valueEncoding: "raw" | "utf8" | "hex" | "base64";
}

export interface TcpCodecDirectionPipelineDto {
  enabled: boolean;
  stages: TcpCodecStageDto[];
  framing: TcpFramingRuleDto;
  matchRule: TcpMatchRuleDto;
}

export interface TcpCodecConfigDto {
  enabled: boolean;
  mode: "pipeline" | "script";
  splitDirections: boolean;
  both: TcpCodecDirectionPipelineDto;
  c2s: TcpCodecDirectionPipelineDto;
  s2c: TcpCodecDirectionPipelineDto;
  dynamicKeyRules: TcpDynamicKeyRuleDto[];
  rhaiScript: string;
}

export interface TcpCodecProfileDto {
  id: string;
  name: string;
  description: string;
  codec: TcpCodecConfigDto;
}

export interface TcpConnectionKeysDto {
  connectionId: number;
  extractedHex: Record<string, string>;
  overrides: Record<string, TcpKeyValueDto>;
}

export interface TcpConnectionKeysSaveResultDto {
  keys: TcpConnectionKeysDto;
  packets: TcpPacketDto[];
}

export interface TcpByteSpanDto {
  start: number;
  end: number;
  kind: "header" | "length" | "iv" | "ciphertext" | "tag" | "trailer" | "checksum" | "delimiter";
  label: string;
}

export interface TcpStageTraceDto {
  index: number;
  kind: string;
  inputLen: number;
  outputLen: number;
  ok: boolean;
  error?: string | null;
}

export interface TcpListenerConfigDto {
  name: string;
  mode: "forward" | "socks5";
  bindHost: string;
  listenPort: number;
  targetHost: string;
  targetPort: number;
  clientTls: boolean;
  upstreamTls: boolean;
  protocol: "auto" | "raw" | "mqtt" | "grpc" | "protobuf";
  framing: "auto" | "chunk" | "mqtt" | "grpc" | "line" | "len2_be" | "len4_be" | "len2_le" | "len4_le";
  codec?: TcpCodecConfigDto;
}

export interface TcpListenerDto extends TcpListenerConfigDto {
  id: number;
  running: boolean;
  activeConnections: number;
  totalPackets: number;
  lastError?: string | null;
  codec: TcpCodecConfigDto;
  codecSummary: string;
}

export interface TcpCodecSaveResultDto {
  listenerId?: number | null;
  listener?: TcpListenerDto | null;
  config: TcpCodecConfigDto;
  packets: TcpPacketDto[];
}

export interface TcpCodecDecryptResultDto {
  ok: boolean;
  skipped: boolean;
  skipReason?: string | null;
  algorithm: string;
  plaintextBase64: string;
  parsed: ProtocolInspectionDto;
  byteSpans: TcpByteSpanDto[];
  stageTraces: TcpStageTraceDto[];
  roundTripOk?: boolean | null;
  roundTripNote?: string | null;
  error?: string | null;
}

export interface TcpPacketDto {
  id: number;
  listenerId: number;
  connectionId: number;
  packetSeq: number;
  listenerName: string;
  time: string;
  direction: "C->S" | "S->C";
  target: string;
  tls: boolean;
  protocol: string;
  summary: string;
  length: number;
  edited: boolean;
  rawBase64: string;
  hexPreview: string;
  textPreview: string;
  notes: string;
  highlight?: HighlightColor | null;
  parsed: ProtocolInspectionDto;
  decryptedBase64?: string | null;
  decryptedParsed?: ProtocolInspectionDto | null;
  decryptError?: string | null;
  decryptedAlgorithm?: string | null;
  clientPid?: number | null;
  clientProcess?: string | null;
}

export interface TcpStatusDto {
  runningListeners: number;
  totalListeners: number;
  packetCount: number;
}

export interface TcpRepeaterRequestDto {
  host: string;
  port: number;
  tls: boolean;
  protocolHint: "auto" | "raw" | "mqtt" | "grpc" | "protobuf";
  payloadBase64: string;
  autoEncrypt?: boolean;
  codecListenerId?: number | null;
  codecOverride?: TcpCodecConfigDto | null;
  readTimeoutMs?: number;
  maxReadBytes?: number;
}

export interface TcpRepeaterResponseDto {
  connected: boolean;
  elapsedMs: number;
  sentBytes: number;
  receivedBytes: number;
  responseBase64: string;
  parsed: ProtocolInspectionDto;
  decryptedBase64?: string | null;
  decryptedParsed?: ProtocolInspectionDto | null;
  decryptError?: string | null;
  sentPacketId?: number | null;
  recvPacketId?: number | null;
  error?: string | null;
}

// ---- Attack Surface Intelligence (Dual Human Visual + AI MCP Model) ----

export type SurfaceCoverageStatus =
  | "untested"
  | "in_progress"
  | "needs_review"
  | "vulnerable"
  | "safe"
  | "ignored";

export type SurfaceRiskLevel = "high" | "medium" | "low" | "info";
export type SurfaceProtocol = "http" | "ws" | "grpc" | "mqtt" | "tcp";
export type SurfaceCategory =
  | "core_api"
  | "auth"
  | "admin"
  | "page"
  | "realtime"
  | "static"
  | "third_party";

export interface SurfaceHypothesisDto {
  id: string;
  author: "human" | "ai" | string;
  title: string;
  category: string;
  severity: SurfaceRiskLevel;
  status: "open" | "confirmed" | "rejected";
  detail: string;
  updatedAt: string;
}

export interface SurfaceAnnotationDto {
  endpointId: string;
  coverageStatus: SurfaceCoverageStatus;
  humanPriority: boolean;
  notes: string;
  customTags: string[];
  hypotheses: SurfaceHypothesisDto[];
  updatedBy: string;
  updatedAt: string;
}

export interface SurfaceTraitDto {
  key: string;
  label: string;
  detail: string;
}

export interface SurfaceParamSchemaDto {
  name: string;
  location: string;
  inferredType: string;
  samples: string[];
  sensitive: boolean;
}

export interface SurfacePrincipalCellDto {
  principalId: string;
  principalLabel: string;
  statuses: number[];
  requestCount: number;
  avgLength: number;
  sampleEntryId?: number | null;
  has2xx: boolean;
  hasAuthError: boolean;
}

export interface SurfaceEndpointDto {
  id: string;
  protocol: SurfaceProtocol;
  host: string;
  port: number;
  secure: boolean;
  inScope: boolean;
  method: string;
  canonicalPath: string;
  rawPathsSample: string[];
  pathParamSamples: string[];
  category: SurfaceCategory;
  isStatic: boolean;
  isMutating: boolean;
  observed: boolean;
  discoveredFrom: string[];
  requestCount: number;
  statuses: number[];
  mimeTypes: string[];
  avgResponseBytes: number;
  traits: SurfaceTraitDto[];
  params: SurfaceParamSchemaDto[];
  responseFields: string[];
  principalIds: string[];
  authCells: SurfacePrincipalCellDto[];
  statusDiffSummary?: string | null;
  sampleEntryIds: number[];
  sampleTcpPacketIds: number[];
  sampleWsFrameIds: number[];
  codecAlgorithm?: string | null;
  annotation: SurfaceAnnotationDto;
  lastSeen: string;
}

export interface SurfacePrincipalDto {
  id: string;
  label: string;
  autoLabel: string;
  authKind: string;
  claimsSummary?: string | null;
  endpointCount: number;
  requestCount: number;
  hosts: string[];
}

export interface SurfaceDataFlowDto {
  id: string;
  fromEndpointId: string;
  fromLabel: string;
  toEndpointId: string;
  toLabel: string;
  fieldName: string;
  sourceLocation: string;
  sinkLocation: string;
  valueKind: "jwt" | "cookie" | "csrf" | "entity_id" | "token" | string;
  sampleRedacted: string;
  count: number;
}

export interface SurfaceStatusDiffDto {
  endpointId: string;
  host: string;
  method: string;
  canonicalPath: string;
  summary: string;
  principals: string[];
  sampleEntryId?: number | null;
}

export interface SurfaceHostSummaryDto {
  host: string;
  secure: boolean;
  inScope: boolean;
  protocols: string[];
  technologies: string[];
  endpointCount: number;
  unvisitedCount: number;
  paramEndpointCount: number;
  requestCount: number;
}

export interface SurfaceCoverageSummaryDto {
  total: number;
  untested: number;
  inProgress: number;
  needsReview: number;
  vulnerable: number;
  safe: number;
  ignored: number;
  focused: number;
}

export interface AttackSurfaceSnapshotDto {
  generatedAt: string;
  version: number;
  totalHttpEntries: number;
  totalWsFrames: number;
  totalTcpPackets: number;
  hosts: SurfaceHostSummaryDto[];
  principals: SurfacePrincipalDto[];
  endpoints: SurfaceEndpointDto[];
  dataFlows: SurfaceDataFlowDto[];
  statusDiffs: SurfaceStatusDiffDto[];
  traitCounts: Record<string, number>;
  categoryCounts: Record<string, number>;
  protocolCounts: Record<string, number>;
  coverage: SurfaceCoverageSummaryDto;
  pinnedPaths: string[];
}

export interface SurfaceRelatedEndpointDto {
  id: string;
  method: string;
  canonicalPath: string;
  category: SurfaceCategory;
  observed: boolean;
  coverageStatus: SurfaceCoverageStatus;
}

export interface SurfaceSamplePreviewDto {
  kind: "http" | "ws" | "tcp" | string;
  id: number;
  time: string;
  summary: string;
  statusCode?: number | null;
  principalLabel?: string | null;
  requestExcerpt: string;
  responseExcerpt: string;
}

export interface SurfaceEndpointDossierDto {
  endpoint: SurfaceEndpointDto;
  hostTechnologies: string[];
  incomingFlows: SurfaceDataFlowDto[];
  outgoingFlows: SurfaceDataFlowDto[];
  relatedEndpoints: SurfaceRelatedEndpointDto[];
  samplePreviews: SurfaceSamplePreviewDto[];
}

export interface SurfaceAnnotationPatchDto {
  endpointId: string;
  coverageStatus?: SurfaceCoverageStatus;
  humanPriority?: boolean;
  notes?: string;
  addTags?: string[];
  removeTags?: string[];
  customTags?: string[];
  addHypothesis?: {
    title: string;
    category?: string;
    severity?: SurfaceRiskLevel;
    status?: "open" | "confirmed" | "rejected";
    detail?: string;
  };
  updateHypothesisStatus?: {
    id: string;
    status: "open" | "confirmed" | "rejected";
  };
  removeHypothesisId?: string;
  author?: "human" | "ai";
}

export interface UdpEvent {
  id: number;
  timeMs: number;
  inbound: boolean;
  localPort: number | null;
  remotePort: number | null;
  bytes: number | null;
  outcome: "sent" | "received" | "policyDrop" | "fragment" | "invalid"
    | "bindError" | "sendError" | "receiveError" | "writeError";
  remoteIp?: string | null;
  process?: { pid: number; name: string } | null;
  payloadBase64?: string | null;
}

export interface UdpSendResult {
  sentBytes: number;
  responseBase64: string | null;
  responseBytes: number;
  responseFrom: string | null;
}

export interface UdpListenerDto {
  id: number;
  name: string;
  active: boolean;
  bindAddr: string;
  targetAddr: string;
  relayErrors?: number;
  lastError?: string | null;
}

export type TunCaptureScope = "all" | "host" | "mobile";

export interface TunStatusDto {
  revision?: number;
  historyEpoch?: number;
  lastHeartbeatMs?: number | null;
  udpLatest?: number;
  supported: boolean;
  platform: string;
  installSummary: string;
  installed: boolean;
  running: boolean;
  captureScope?: TunCaptureScope;
  interfaceName?: string | null;
  outboundInterface?: string | null;
  activeFlows: number;
  totalTcpFlows: number;
  droppedQuicPackets: number;
  dnsCachedHosts: number;
  bypassedLlmFlows: number;
  lastError?: string | null;
}

export type MobilePlatform = "android";

export type ProbeBackendKind =
  | "auto"
  | "ebpf_uprobe"
  | "jdwp_art"
  | "lldb_native"
  | "android_trace";

export type ProbeType =
  | "tls_plaintext"
  | "native_uprobe"
  | "art_method_trace"
  | "art_class_load"
  | "native_breakpoint"
  | "system_trace";

export type ProbeStatusState = "running" | "stopped" | "error";

export interface AndroidSdkStatusDto {
  adbPath: string | null;
  emulatorPath: string | null;
  linuxKvmMissing?: boolean;
  avdmanagerPath: string | null;
  sdkmanagerPath?: string | null;
  sdkRoot: string | null;
  sdkRoots?: string[];
  avdHome?: string;
  lldbPath: string | null;
  ebpfAgentDir: string;
  availableEbpfAgents: string[];
  javaAvailable?: boolean;
  canCreateAvd?: boolean;
  canDownloadImages?: boolean;
  canSetupEnv?: boolean;
  installedImagesCount?: number;
  ready: boolean;
  warnings: string[];
}

export interface MobileDeviceCapabilitiesDto {
  apiLevel: number | null;
  abi: string | null;
  kernelVersion: string | null;
  btfAvailable: boolean;
  rootCapable: boolean;
  debuggableBuild: boolean;
  globalJdwpEnabled?: boolean;
  atraceAvailable: boolean;
  supportedBackends: ProbeBackendKind[];
}

export interface MobileDeviceDto {
  id: string;
  platform: MobilePlatform;
  name: string;
  serial: string | null;
  avdName: string | null;
  state: string;
  isEmulator: boolean;
  bootCompleted?: boolean;
  deviceKind?: "avd" | "physical" | string;
  lastError?: string | null;
  proxyWired: boolean;
  caInstalled: boolean;
  captureActive?: boolean;
  capabilities: MobileDeviceCapabilitiesDto;
}

export interface MobileFirewallStateDto {
  quicFallback: "enabled" | "disabled" | "unsupported" | "unknown" | "error" | string;
  ipv6TcpBlock: "enabled" | "disabled" | "unsupported" | "unknown" | "error" | string;
  chainInstalled: boolean;
  verified: boolean;
  error?: string | null;
}

export interface MobileCaTrustReportDto {
  systemInstalled: boolean;
  apexInstalled: boolean;
  userInstalled: boolean;
  zygoteVerified: boolean;
  status: "verified" | "partial" | "unsupported" | "failed" | string;
  notes: string[];
}

export interface MobileCaptureSessionDto {
  sessionId: string;
  deviceId: string;
  revision: number;
  state: "idle" | "starting" | "running" | "degraded" | "stopping" | "failed" | string;
  tunScope?: string | null;
  caStatus: string;
  ebpfStatus: string;
  pidTrackingStatus: string;
  quicFallback: boolean;
  ipv6TcpBlock: boolean;
  ownedProbeIds: string[];
  warnings: string[];
  lastError?: string | null;
}

export interface MobileSnapshotDto {
  status: MobileStatusDto;
  devices: MobileDeviceDto[];
  probes: ActiveProbeDto[];
  captureSession?: MobileCaptureSessionDto | null;
  firewall?: MobileFirewallStateDto | null;
}

export interface MobileImageCatalog {
  sdkRoot: string;
  images: Array<{
    packageId: string;
    api: string;
    tag: string;
    abi: string;
    description: string;
  }>;
}

export type MobileImageProgress =
  | { kind: "installing"; percent: number | null }
  | { kind: "license"; text: string };

export interface MobileEnvComponentPlan {
  id: string;
  name: string;
  installed: boolean;
  installedPath: string | null;
  version: string | null;
  downloadBytes: number | null;
  supported: boolean;
}

export interface MobileEnvSetupPlan {
  sdkRoot: string;
  ready: boolean;
  canInstall: boolean;
  linuxKvmMissing: boolean;
  installedImagesCount: number;
  components: MobileEnvComponentPlan[];
}

export type MobileEnvProgress =
  | { kind: "license"; text: string }
  | {
      kind: "progress";
      componentId: string;
      componentName: string;
      phase: "downloading" | "verifying" | "extracting" | string;
      percent: number | null;
      downloadedBytes: number;
      totalBytes: number;
    };

export interface MobileEnvInstallResult {
  sdkRoot: string;
  installedComponents: string[];
  sdk: AndroidSdkStatusDto;
}

export interface MobileSystemImageDto {
  id: string;
  apiLevel: number;
  tag: string;
  tagDisplay: string;
  abi: string;
  revision?: string | null;
  sdkRoot: string;
  relPath: string;
  hostCompatible: boolean;
  recommendedForCapture: boolean;
}

export interface MobileHardwareProfileDto {
  id: string;
  name: string;
  manufacturer: string;
  width: number;
  height: number;
  density: number;
  ramMb: number;
  dataPartitionGb: number;
}

export interface MobileCreateAvdRequest {
  name: string;
  imageId: string;
  profileId: string;
  ramMb?: number | null;
  dataPartitionGb?: number | null;
  cpuCores?: number | null;
  launchAfterCreate: boolean;
}

export interface MobileCreateAvdResultDto {
  avdName: string;
  deviceId: string;
  avdDir: string;
  sdkRoot: string;
  imageRelPath: string;
  launched: boolean;
}

export interface MobileStatusDto {
  sdk: AndroidSdkStatusDto;
  devicesCount: number;
  runningEmulators: number;
  activeProbes: number;
  bufferedEvents: number;
  droppedEvents: number;
  proxyPort: number | null;
  caPemPath: string;
  caSubjectHashOld: string | null;
}

export interface DeclarativeProbeSpec {
  deviceId: string;
  appId?: string | null;
  pid?: number | null;
  backend: ProbeBackendKind;
  probeType: ProbeType;
  classFilter?: string | null;
  moduleFilter?: string | null;
  captureMode?: "auto" | "hook" | "pcapng" | null;
  symbols: string[];
  categories: string[];
  returnOverride?: string | null;
  maxBytesPerEvent: number;
  rateLimitPerSec: number;
  captureBacktrace: boolean;
  correlateWithProxy: boolean;
}

export interface ActiveProbeDto {
  id: string;
  deviceId: string;
  appId: string | null;
  pid: number | null;
  backend: ProbeBackendKind;
  probeType: ProbeType;
  state: ProbeStatusState;
  startedAt: string;
  eventCount: number;
  droppedCount: number;
  lastError: string | null;
  summary: string;
}

export interface RuntimeProbeEventDto {
  id: number;
  timestampMs: number;
  time: string;
  deviceId: string;
  probeId: string;
  backend: ProbeBackendKind;
  probeType: ProbeType;
  appId: string | null;
  pid: number | null;
  tid: number | null;
  symbol: string;
  direction: string | null;
  summary: string;
  argsJson: Record<string, unknown> | null;
  payloadUtf8: string | null;
  payloadHex: string | null;
  payloadBytes: number;
  backtrace: string[];
  correlatedHttpIds: number[];
  correlatedTcpIds: number[];
}

export interface MobileNetworkConfigReportDto {
  deviceId: string;
  serial: string;
  proxyPort: number | null;
  adbReverseOk: boolean;
  globalProxySet: boolean;
  caPushedPath: string | null;
  caSubjectHashOld: string | null;
  systemCaInstalled: boolean;
  caReport?: MobileCaTrustReportDto | null;
  notes: string[];
}

export interface MobileLaunchRequest {
  avdName: string;
  proxyPort?: number | null;
  headless?: boolean;
  softwareCpu?: boolean;
  writableSystem?: boolean;
  waitBoot?: boolean;
}

export interface MobileLaunchResultDto {
  deviceId: string;
  avdName: string;
  pid: number | null;
  serial: string | null;
  state: string;
  proxyPort: number | null;
  notes: string[];
}

export interface MobileAppControlRequest {
  deviceId: string;
  action: "list_packages" | "list_user_apps" | "list_processes" | "install" | "launch" | "stop" | "restart" | "enable_global_jdwp";
  appId?: string | null;
  apkPath?: string | null;
  filter?: string | null;
}

export interface MobileAppControlResultDto {
  deviceId: string;
  action: string;
  ok: boolean;
  message: string;
  items: string[];
}

export interface MobileScreenshotResultDto {
  deviceId: string;
  mimeType: string;
  base64Data: string;
  byteLen: number;
  width: number | null;
  height: number | null;
}

export interface MobileLogEntryDto {
  raw: string;
  time: string;
  pid: number | null;
  tid: number | null;
  level: string;
  tag: string;
  message: string;
}

export interface MobileUiInteractRequest {
  deviceId: string;
  action: "tap" | "swipe" | "text" | "keyevent" | "ui_dump";
  x?: number | null;
  y?: number | null;
  x2?: number | null;
  y2?: number | null;
  durationMs?: number | null;
  text?: string | null;
  keyevent?: string | null;
}

export interface MobileUiInteractResultDto {
  deviceId: string;
  action: string;
  ok: boolean;
  output: string;
}

export interface MobileSymbolItemDto {
  kind: string;
  owner: string;
  name: string;
  signature: string;
}

export interface MobileSymbolsResultDto {
  deviceId: string;
  source: string;
  pid: number | null;
  items: MobileSymbolItemDto[];
  total: number;
  truncated: boolean;
}

export interface MobileEventQuery {
  deviceId?: string | null;
  probeId?: string | null;
  appId?: string | null;
  backend?: string | null;
  symbol?: string | null;
  correlatedHttpId?: number | null;
  limit?: number | null;
}

export interface RunningProcessDto {
  pid: number;
  ppid: number | null;
  name: string;
  childCount: number;
}

export interface ProcessTreeSnapshotDto {
  rootPid: number;
  rootName: string | null;
  alive: boolean;
  includeChildren: boolean;
  pids: number[];
  childCount: number;
}
