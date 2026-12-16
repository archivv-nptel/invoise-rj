/**
 * Zero-dependency TypeScript Client SDK for R20-F03
 * Recurring Subscription & Usage Dunning (internal.core.v1)
 */

export const R20_F03_BASE_PATH =
  '/api/v2/invoise_rj/recurring-subscription-usage-dunning';

export const R20_F03_SCHEMA_VERSION = 'internal.core.v1' as const;
export const R20_F03_FEATURE_ID = 'R20-F03' as const;
export const R20_F03_CANONICAL_OWNER = 'R20' as const;
export const R20_F03_EVENT_TYPE =
  'com.meridian.r20.recurring_subscription_usage_dunning.v1' as const;
export const R20_F03_EVENT_SOURCE = '/invoise_rj/core/recurring/r20-f03' as const;

export const R20F_MAGIC_BYTES = new Uint8Array([0x52, 0x32, 0x30, 0x46]); // "R20F"
export const R20F_HEADER_SIZE = 16;
export const R20F_PROTOCOL_VERSION = 1;

export type BillingCycle =
  | 'daily'
  | 'weekly'
  | 'monthly'
  | 'quarterly'
  | 'annual'
  | 'usage';

export interface ExecuteSyncRequest {
  subscription_id?: string;
  customer_id?: string;
  invoice_id?: string | null;
  plan_code?: string;
  currency?: string;
  billing_cycle?: BillingCycle;
  usage_units?: number;
  unit_price_cents?: number;
  amount_due_cents?: number;
  dunning_step?: number;
  retry_attempt?: number;
  simulate_provider_unavailable?: boolean;
  provider_unavailable?: boolean;
  force_degraded?: boolean;
  metadata?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface DeltaEvent {
  sequence?: number;
  lamport_clock?: number;
  clock?: number;
  event_type?: string;
  from_status?: string | null;
  to_status?: string | null;
  status?: string | null;
  audit_checksum?: string | null;
  correlation_id?: string | null;
  occurred_at?: string | null;
  payload?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface TransitionRequest {
  target_status?: string;
  to_status?: string;
  status?: string;
  action?: string | null;
  reason?: string | null;
  expected_clock?: number | null;
  metadata?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface ProviderUnavailableEnvelope {
  code: 'OWN20_PROVIDER_UNAVAILABLE';
  message?: string | null;
  provider?: string | null;
  retryable?: boolean;
  retry_after_seconds?: number | null;
  degraded_fallback_used?: boolean;
  fallback_strategy?: string | null;
  correlation_id?: string | null;
  [key: string]: unknown;
}

export interface ExecutionResponse {
  feature_id?: string;
  canonical_owner?: string;
  schema_version?: string;
  execution_id: string;
  tenant_id: string;
  status: string;
  idempotency_key?: string | null;
  idempotent_replay?: boolean;
  replay?: boolean;
  lamport_clock?: number;
  clock?: number;
  version?: number;
  audit_checksum?: string;
  correlation_id?: string | null;
  zed_token?: string | null;
  degraded_fallback_used?: boolean;
  degraded?: boolean;
  provider_unavailable?: ProviderUnavailableEnvelope | null;
  provider_envelope?: ProviderUnavailableEnvelope | null;
  fallback_envelope?: ProviderUnavailableEnvelope | null;
  state?: Record<string, unknown> | null;
  result?: Record<string, unknown> | null;
  deltas?: DeltaEvent[];
  events?: DeltaEvent[];
  created_at?: string | null;
  updated_at?: string | null;
  [key: string]: unknown;
}

export interface ErrorResponse {
  error?: string | null;
  code: string;
  message: string;
  retryable?: boolean;
  details?: Record<string, unknown> | null;
  correlation_id?: string | null;
  [key: string]: unknown;
}

export interface HealthResponse {
  status: string;
  feature_id?: string;
  canonical_owner?: string;
  schema_version?: string;
  service?: string;
  timestamp?: string;
  [key: string]: unknown;
}

export interface RecurringDunningCloudEventData {
  feature_id: typeof R20_F03_FEATURE_ID;
  canonical_owner: typeof R20_F03_CANONICAL_OWNER;
  execution_id: string;
  tenant_id: string;
  status: string;
  audit_checksum: string;
  correlation_id: string;
  degraded_fallback_used: boolean;
  lamport_clock?: number;
  provider_unavailable?: ProviderUnavailableEnvelope | null;
  delta?: Record<string, unknown> | null;
  metadata?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface RecurringDunningCloudEvent {
  specversion: '1.0';
  id: string;
  type: typeof R20_F03_EVENT_TYPE;
  source: typeof R20_F03_EVENT_SOURCE;
  subject?: string;
  time?: string;
  datacontenttype: 'application/json';
  tenantid: string;
  correlationid: string;
  schemaversion: typeof R20_F03_SCHEMA_VERSION;
  sequence: number;
  auditchecksum: string;
  degradedfallback: boolean;
  data: RecurringDunningCloudEventData;
  [key: string]: unknown;
}

export interface ParsedSseFrame {
  id?: string;
  event?: string;
  retry?: number;
  data: RecurringDunningCloudEvent;
}

export enum R20FFrameType {
  Data = 0x01,
  Heartbeat = 0x02,
  Ack = 0x03,
  Error = 0x04,
}

export interface R20FFrameHeader {
  magic: 'R20F';
  version: number;
  frameType: R20FFrameType;
  flags: number;
  sequence: number;
  payloadLength: number;
}

export interface R20FBinaryFrame<TPayload = RecurringDunningCloudEvent> {
  header: R20FFrameHeader;
  payload: TPayload;
}

export interface RecurringDunningClientConfig {
  baseUrl: string;
  tenantId: string;
  actorRole?: string;
  defaultHeaders?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  idempotencyKey?: string;
  correlationId?: string;
  zedToken?: string;
  actorRole?: string;
  signal?: AbortSignal;
}

export interface SnapshotOptions extends Omit<RequestOptions, 'idempotencyKey'> {
  sinceClock?: number;
}

export interface ExecuteResult {
  status: number;
  data: ExecutionResponse;
  correlationId: string | null;
  zedToken: string | null;
}

export class RecurringDunningApiError extends Error {
  public readonly status: number;
  public readonly envelope: ErrorResponse;
  public readonly correlationId: string | null;

  constructor(status: number, envelope: ErrorResponse, correlationId: string | null = null) {
    super(`[${status}] ${envelope.code}: ${envelope.message}`);
    this.name = 'RecurringDunningApiError';
    this.status = status;
    this.envelope = envelope;
    this.correlationId = correlationId ?? envelope.correlation_id ?? null;
  }
}

/**
 * Encodes a payload into a binary WebSocket frame using the 16-byte R20F header:
 * - Bytes 0..3:   Magic ASCII "R20F" (0x52 0x32 0x30 0x46)
 * - Byte  4:      Protocol version (uint8)
 * - Byte  5:      Frame type (uint8: 1=Data, 2=Heartbeat, 3=Ack, 4=Error)
 * - Bytes 6..7:   Flags bitmask (uint16 big-endian)
 * - Bytes 8..11:  Sequence / Lamport clock (uint32 big-endian)
 * - Bytes 12..15: UTF-8 JSON payload byte length (uint32 big-endian)
 * - Bytes 16..N:  UTF-8 encoded JSON payload
 */
export function encodeR20FFrame<TPayload = RecurringDunningCloudEvent>(
  payload: TPayload,
  options: {
    frameType?: R20FFrameType;
    flags?: number;
    sequence?: number;
    version?: number;
  } = {},
): Uint8Array {
  const version = options.version ?? R20F_PROTOCOL_VERSION;
  const frameType = options.frameType ?? R20FFrameType.Data;
  const flags = options.flags ?? 0;
  const sequence = options.sequence ?? 0;

  const encoder = new TextEncoder();
  const payloadBytes = encoder.encode(JSON.stringify(payload));
  const buffer = new ArrayBuffer(R20F_HEADER_SIZE + payloadBytes.byteLength);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  bytes.set(R20F_MAGIC_BYTES, 0);
  view.setUint8(4, version & 0xff);
  view.setUint8(5, frameType & 0xff);
  view.setUint16(6, flags & 0xffff, false);
  view.setUint32(8, sequence >>> 0, false);
  view.setUint32(12, payloadBytes.byteLength >>> 0, false);
  bytes.set(payloadBytes, R20F_HEADER_SIZE);

  return bytes;
}

/**
 * Decodes an R20F binary WebSocket frame back into its header and parsed JSON payload.
 */
export function decodeR20FFrame<TPayload = RecurringDunningCloudEvent>(
  frame: Uint8Array | ArrayBuffer,
): R20FBinaryFrame<TPayload> {
  const bytes = frame instanceof Uint8Array ? frame : new Uint8Array(frame);

  if (bytes.byteLength < R20F_HEADER_SIZE) {
    throw new Error(
      `Invalid R20F frame: expected at least ${R20F_HEADER_SIZE} header bytes, received ${bytes.byteLength}.`,
    );
  }

  for (let i = 0; i < R20F_MAGIC_BYTES.length; i += 1) {
    if (bytes[i] !== R20F_MAGIC_BYTES[i]) {
      throw new Error('Invalid R20F frame: magic header mismatch.');
    }
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint8(4);
  const frameType = view.getUint8(5) as R20FFrameType;
  const flags = view.getUint16(6, false);
  const sequence = view.getUint32(8, false);
  const payloadLength = view.getUint32(12, false);

  const expectedTotal = R20F_HEADER_SIZE + payloadLength;
  if (bytes.byteLength < expectedTotal) {
    throw new Error(
      `Truncated R20F frame: header declares ${payloadLength} payload bytes, received ${bytes.byteLength - R20F_HEADER_SIZE}.`,
    );
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  const payloadSlice = bytes.subarray(R20F_HEADER_SIZE, expectedTotal);
  const jsonText = decoder.decode(payloadSlice);
  const payload = JSON.parse(jsonText) as TPayload;

  return {
    header: {
      magic: 'R20F',
      version,
      frameType,
      flags,
      sequence,
      payloadLength,
    },
    payload,
  };
}

/**
 * Parses one or more complete Server-Sent Event blocks into typed CloudEvents v1.0 frames.
 */
export function parseSseFrames(rawText: string): ParsedSseFrame[] {
  const normalized = rawText.replace(/\r\n/g, '\n');
  const blocks = normalized.split('\n\n');
  const frames: ParsedSseFrame[] = [];

  for (const block of blocks) {
    const trimmed = block.trim();
    if (trimmed.length === 0) {
      continue;
    }

    let id: string | undefined;
    let event: string | undefined;
    let retry: number | undefined;
    const dataLines: string[] = [];

    for (const line of trimmed.split('\n')) {
      if (line.startsWith(':')) {
        continue;
      }

      const separatorIdx = line.indexOf(':');
      const field = separatorIdx === -1 ? line : line.slice(0, separatorIdx);
      let value = separatorIdx === -1 ? '' : line.slice(separatorIdx + 1);
      if (value.startsWith(' ')) {
        value = value.slice(1);
      }

      if (field === 'id') {
        id = value;
      } else if (field === 'event') {
        event = value;
      } else if (field === 'retry') {
        const parsedRetry = Number.parseInt(value, 10);
        if (!Number.isNaN(parsedRetry)) {
          retry = parsedRetry;
        }
      } else if (field === 'data') {
        dataLines.push(value);
      }
    }

    if (dataLines.length === 0) {
      continue;
    }

    const rawData = dataLines.join('\n').trim();
    if (rawData.length === 0) {
      continue;
    }

    const parsedData = JSON.parse(rawData) as RecurringDunningCloudEvent;
    frames.push({ id, event, retry, data: parsedData });
  }

  return frames;
}

export class RecurringDunningClient {
  private readonly baseUrl: string;
  private readonly tenantId: string;
  private readonly actorRole?: string;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof fetch;

  constructor(config: RecurringDunningClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.tenantId = config.tenantId;
    this.actorRole = config.actorRole;
    this.defaultHeaders = config.defaultHeaders ? { ...config.defaultHeaders } : {};
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public async execute(
    request: ExecuteSyncRequest,
    options: RequestOptions = {},
  ): Promise<ExecuteResult> {
    const response = await this.fetchImpl(this.buildUrl(''), {
      method: 'POST',
      headers: this.buildHeaders(options, true),
      body: JSON.stringify(request),
      signal: options.signal,
    });

    const data = await this.parseJsonOrThrow<ExecutionResponse>(response);
    return {
      status: response.status,
      data,
      correlationId: response.headers.get('X-Correlation-Id'),
      zedToken: response.headers.get('X-Zed-Token'),
    };
  }

  public async getSnapshot(
    executionId: string,
    options: SnapshotOptions = {},
  ): Promise<ExecutionResponse> {
    const query =
      typeof options.sinceClock === 'number'
        ? `?since_clock=${encodeURIComponent(String(options.sinceClock))}`
        : '';

    const response = await this.fetchImpl(
      this.buildUrl(`/${encodeURIComponent(executionId)}${query}`),
      {
        method: 'GET',
        headers: this.buildHeaders(options, false),
        signal: options.signal,
      },
    );

    return this.parseJsonOrThrow<ExecutionResponse>(response);
  }

  public async transition(
    executionId: string,
    request: TransitionRequest,
    options: RequestOptions = {},
  ): Promise<ExecutionResponse> {
    const response = await this.fetchImpl(
      this.buildUrl(`/${encodeURIComponent(executionId)}/transition`),
      {
        method: 'POST',
        headers: this.buildHeaders(options, true),
        body: JSON.stringify(request),
        signal: options.signal,
      },
    );

    return this.parseJsonOrThrow<ExecutionResponse>(response);
  }

  public async healthz(options: { signal?: AbortSignal } = {}): Promise<HealthResponse> {
    const response = await this.fetchImpl(this.buildUrl('/healthz'), {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        ...this.defaultHeaders,
      },
      signal: options.signal,
    });

    return this.parseJsonOrThrow<HealthResponse>(response);
  }

  public async *streamProgress(
    executionId: string,
    options: SnapshotOptions = {},
  ): AsyncGenerator<RecurringDunningCloudEvent, void, unknown> {
    const query =
      typeof options.sinceClock === 'number'
        ? `?since_clock=${encodeURIComponent(String(options.sinceClock))}`
        : '';

    const headers = this.buildHeaders(options, false);
    headers.set('Accept', 'text/event-stream');

    const response = await this.fetchImpl(
      this.buildUrl(`/${encodeURIComponent(executionId)}/stream${query}`),
      {
        method: 'GET',
        headers,
        signal: options.signal,
      },
    );

    if (!response.ok) {
      await this.throwApiError(response);
    }

    if (!response.body) {
      const fullText = await response.text();
      for (const frame of parseSseFrames(fullText)) {
        yield frame.data;
      }
      return;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }

        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');

        let boundary = buffer.indexOf('\n\n');
        while (boundary !== -1) {
          const block = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);

          for (const frame of parseSseFrames(block)) {
            yield frame.data;
          }

          boundary = buffer.indexOf('\n\n');
        }
      }

      buffer += decoder.decode();
      if (buffer.trim().length > 0) {
        for (const frame of parseSseFrames(buffer)) {
          yield frame.data;
        }
      }
    } finally {
      reader.releaseLock();
    }
  }

  public encodeBinaryFrame<TPayload = RecurringDunningCloudEvent>(
    payload: TPayload,
    options?: {
      frameType?: R20FFrameType;
      flags?: number;
      sequence?: number;
      version?: number;
    },
  ): Uint8Array {
    return encodeR20FFrame(payload, options);
  }

  public decodeBinaryFrame<TPayload = RecurringDunningCloudEvent>(
    frame: Uint8Array | ArrayBuffer,
  ): R20FBinaryFrame<TPayload> {
    return decodeR20FFrame<TPayload>(frame);
  }

  private buildUrl(suffix: string): string {
    return `${this.baseUrl}${R20_F03_BASE_PATH}${suffix}`;
  }

  private buildHeaders(options: RequestOptions, includeContentType: boolean): Headers {
    const headers = new Headers(this.defaultHeaders);
    headers.set('Accept', 'application/json');
    headers.set('X-Tenant-Id', this.tenantId);

    if (includeContentType) {
      headers.set('Content-Type', 'application/json');
    }

    const role = options.actorRole ?? this.actorRole;
    if (role) {
      headers.set('X-Actor-Role', role);
    }

    if (options.idempotencyKey) {
      headers.set('Idempotency-Key', options.idempotencyKey);
    }

    if (options.correlationId) {
      headers.set('X-Correlation-Id', options.correlationId);
    }

    if (options.zedToken) {
      headers.set('X-Zed-Token', options.zedToken);
    }

    return headers;
  }

  private async parseJsonOrThrow<T>(response: Response): Promise<T> {
    if (!response.ok) {
      await this.throwApiError(response);
    }

    return (await response.json()) as T;
  }

  private async throwApiError(response: Response): Promise<never> {
    const correlationId = response.headers.get('X-Correlation-Id');
    let envelope: ErrorResponse;

    try {
      const body = (await response.json()) as Partial<ErrorResponse>;
      envelope = {
        error: typeof body.error === 'string' || body.error === null ? body.error : null,
        code: typeof body.code === 'string' ? body.code : `HTTP_${response.status}`,
        message: typeof body.message === 'string' ? body.message : response.statusText,
        retryable: typeof body.retryable === 'boolean' ? body.retryable : response.status >= 500,
        details: body.details ?? null,
        correlation_id: body.correlation_id ?? correlationId,
      };
    } catch {
      envelope = {
        error: null,
        code: `HTTP_${response.status}`,
        message: response.statusText || 'Request failed',
        retryable: response.status >= 500,
        details: null,
        correlation_id: correlationId,
      };
    }

    throw new RecurringDunningApiError(response.status, envelope, correlationId);
  }
}
