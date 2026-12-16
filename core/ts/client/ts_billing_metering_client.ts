/**
 * Zero-dependency TypeScript SDK client for Feature R20-F01
 * (TS Billing & Metering Sidecar API, schema version internal.core.v1).
 */

export const TS_BILLING_METERING_BASE_PATH =
  '/api/v2/invoise_rj/ts-billing-metering-sidecar-api' as const;

export const TS_BILLING_METERING_SCHEMA_VERSION = 'internal.core.v1' as const;

export const TS_BILLING_METERING_EVENT_TYPE =
  'com.meridian.r20.ts_billing_metering_sidecar_api.v1' as const;

export const TS_BILLING_METERING_FEATURE_ID = 'R20-F01' as const;

export const TS_BILLING_METERING_OWNER = 'R20' as const;

export type SchemaVersion = typeof TS_BILLING_METERING_SCHEMA_VERSION;

export type CloudEventType = typeof TS_BILLING_METERING_EVENT_TYPE;

export interface MeteringEvent {
  event_id: string;
  metric_key: string;
  quantity: number;
  unit_price_minor: number;
  tax_rate_bps?: number | null;
  recorded_at?: string | null;
}

export interface DagNode {
  id: string;
  type: string;
  config?: Record<string, unknown> | null;
}

export interface DagEdge {
  from: string;
  to: string;
}

export interface ExecutionDag {
  nodes: DagNode[];
  edges: DagEdge[];
}

export interface ExecuteRequest {
  schema_version: SchemaVersion;
  billing_period: string;
  currency: string;
  metering_events: MeteringEvent[];
  dag?: ExecutionDag | null;
  metadata?: Record<string, unknown> | null;
}

export interface TransitionRequest {
  schema_version: SchemaVersion;
  target_status: string;
  checkpoint_note?: string | null;
  metering_delta?: MeteringEvent[] | null;
}

export interface ProviderUnavailableEnvelope {
  code: 'OWN20_PROVIDER_UNAVAILABLE';
  retryable: boolean;
  degraded_fallback_used: boolean;
  correlation_id: string;
}

export interface MeteringSummary {
  [key: string]: unknown;
}

export interface ExecutionResponse {
  schema_version: SchemaVersion;
  execution_id: string;
  tenant_id: string;
  idempotency_key: string;
  status: string;
  audit_checksum: string;
  previous_checksum: string | null;
  version: number;
  replayed: boolean;
  degraded_fallback_used: boolean;
  correlation_id: string;
  zed_token: string | null;
  metering_summary: MeteringSummary;
  dag: ExecutionDag | null;
  error_envelope: ProviderUnavailableEnvelope | null;
}

export interface HealthzResponse {
  status: string;
  feature_id: typeof TS_BILLING_METERING_FEATURE_ID;
  owner: typeof TS_BILLING_METERING_OWNER;
  schema_version: SchemaVersion;
  circuit_breaker: Record<string, unknown>;
  telemetry_buffer: Record<string, unknown>;
  feature_flags: Record<string, unknown>;
}

export interface ErrorDetail {
  code: string;
  message: string;
  details: unknown[] | Record<string, unknown> | null;
  retryable: boolean;
}

export interface ErrorResponse {
  error: ErrorDetail;
  correlation_id: string;
}

export interface CloudEventPayload {
  schema_version?: SchemaVersion;
  execution_id: string;
  tenant_id: string;
  idempotency_key?: string;
  status: string;
  version?: number;
  audit_checksum?: string;
  previous_checksum?: string | null;
  correlation_id?: string;
  zed_token?: string | null;
  replayed?: boolean;
  degraded_fallback_used?: boolean;
  metering_summary?: MeteringSummary;
  error_envelope?: ProviderUnavailableEnvelope | null;
  [key: string]: unknown;
}

export interface CloudEventFrame<TData extends CloudEventPayload = CloudEventPayload> {
  specversion: '1.0';
  id: string;
  source: string;
  type: CloudEventType;
  subject?: string | null;
  datacontenttype?: 'application/json' | null;
  dataschema?: string | null;
  time?: string | null;
  tenantid?: string | null;
  correlationid?: string | null;
  data: TData;
}

export interface SidecarRequestContext {
  tenantId: string;
  actorRole: string;
  correlationId?: string;
  zedToken?: string;
}

export interface ExecuteRequestOptions extends SidecarRequestContext {
  idempotencyKey: string;
}

export interface ExecuteResult {
  status: 200 | 201;
  data: ExecutionResponse;
}

export interface TsBillingMeteringClientConfig {
  baseUrl: string;
  defaultTenantId?: string;
  defaultActorRole?: string;
  fetchImpl?: typeof fetch;
}

export class TsBillingMeteringApiError extends Error {
  public readonly status: number;
  public readonly errorResponse: ErrorResponse | null;
  public readonly correlationId: string | null;

  public constructor(
    message: string,
    status: number,
    errorResponse: ErrorResponse | null
  ) {
    super(message);
    this.name = 'TsBillingMeteringApiError';
    this.status = status;
    this.errorResponse = errorResponse;
    this.correlationId = errorResponse?.correlation_id ?? null;
  }
}

export class TsBillingMeteringClient {
  private readonly baseUrl: string;
  private readonly defaultTenantId?: string;
  private readonly defaultActorRole?: string;
  private readonly fetchImpl: typeof fetch;

  public constructor(config: TsBillingMeteringClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.defaultTenantId = config.defaultTenantId;
    this.defaultActorRole = config.defaultActorRole;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public async healthz(signal?: AbortSignal): Promise<HealthzResponse> {
    const response = await this.fetchImpl(
      `${this.baseUrl}${TS_BILLING_METERING_BASE_PATH}/healthz`,
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
        },
        signal,
      }
    );

    return this.parseJsonResponse<HealthzResponse>(response);
  }

  public async execute(
    request: ExecuteRequest,
    options: ExecuteRequestOptions,
    signal?: AbortSignal
  ): Promise<ExecuteResult> {
    if (!options.idempotencyKey.trim()) {
      throw new Error('Idempotency-Key header is required for execute().');
    }

    const headers = this.buildHeaders(options, options.idempotencyKey, true);
    const response = await this.fetchImpl(
      `${this.baseUrl}${TS_BILLING_METERING_BASE_PATH}`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify(request),
        signal,
      }
    );

    const data = await this.parseJsonResponse<ExecutionResponse>(response);
    const status = response.status === 200 ? 200 : 201;

    return { status, data };
  }

  public async getExecution(
    executionId: string,
    context: Partial<SidecarRequestContext> = {},
    signal?: AbortSignal
  ): Promise<ExecutionResponse> {
    const headers = this.buildHeaders(context, undefined, false);
    const response = await this.fetchImpl(
      `${this.baseUrl}${TS_BILLING_METERING_BASE_PATH}/${encodeURIComponent(executionId)}`,
      {
        method: 'GET',
        headers,
        signal,
      }
    );

    return this.parseJsonResponse<ExecutionResponse>(response);
  }

  public async transition(
    executionId: string,
    request: TransitionRequest,
    context: Partial<SidecarRequestContext> = {},
    signal?: AbortSignal
  ): Promise<ExecutionResponse> {
    const headers = this.buildHeaders(context, undefined, true);
    const response = await this.fetchImpl(
      `${this.baseUrl}${TS_BILLING_METERING_BASE_PATH}/${encodeURIComponent(executionId)}/transitions`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify(request),
        signal,
      }
    );

    return this.parseJsonResponse<ExecutionResponse>(response);
  }

  public streamUrl(executionId: string): string {
    return `${this.baseUrl}${TS_BILLING_METERING_BASE_PATH}/${encodeURIComponent(executionId)}/stream`;
  }

  public buildHeaders(
    context: Partial<SidecarRequestContext> = {},
    idempotencyKey?: string,
    includeJsonContentType = false
  ): Record<string, string> {
    const tenantId = context.tenantId ?? this.defaultTenantId;
    const actorRole = context.actorRole ?? this.defaultActorRole;

    if (!tenantId || !tenantId.trim()) {
      throw new Error('X-Tenant-Id header is required.');
    }

    if (!actorRole || !actorRole.trim()) {
      throw new Error('X-Actor-Role header is required.');
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-Tenant-Id': tenantId,
      'X-Actor-Role': actorRole,
    };

    if (includeJsonContentType) {
      headers['Content-Type'] = 'application/json';
    }

    if (idempotencyKey !== undefined) {
      headers['Idempotency-Key'] = idempotencyKey;
    }

    if (context.correlationId !== undefined && context.correlationId.trim() !== '') {
      headers['X-Correlation-Id'] = context.correlationId;
    }

    if (context.zedToken !== undefined && context.zedToken.trim() !== '') {
      headers['ZedToken'] = context.zedToken;
    }

    return headers;
  }

  private async parseJsonResponse<T>(response: Response): Promise<T> {
    const text = await response.text();
    let parsed: unknown = null;

    if (text.trim() !== '') {
      try {
        parsed = JSON.parse(text) as unknown;
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      const errorResponse = isErrorResponse(parsed) ? parsed : null;
      const message =
        errorResponse?.error.message ??
        `TS Billing & Metering Sidecar API request failed with HTTP ${response.status}`;

      throw new TsBillingMeteringApiError(message, response.status, errorResponse);
    }

    return parsed as T;
  }
}

export function parseSseCloudEvents(rawStream: string): CloudEventFrame[] {
  const frames: CloudEventFrame[] = [];
  const normalized = rawStream.replace(/\r\n/g, '\n');
  const blocks = normalized.split('\n\n');

  for (const block of blocks) {
    const lines = block
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith(':'));

    if (lines.length === 0) {
      continue;
    }

    let eventName = '';
    const dataLines: string[] = [];

    for (const line of lines) {
      if (line.startsWith('event:')) {
        eventName = line.slice('event:'.length).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice('data:'.length).trim());
      }
    }

    if (dataLines.length === 0) {
      continue;
    }

    const parsed = JSON.parse(dataLines.join('\n')) as CloudEventFrame;
    if (
      eventName === '' ||
      eventName === TS_BILLING_METERING_EVENT_TYPE ||
      parsed.type === TS_BILLING_METERING_EVENT_TYPE
    ) {
      frames.push(parsed);
    }
  }

  return frames;
}

function isErrorResponse(value: unknown): value is ErrorResponse {
  if (typeof value !== 'object' || value === null) {
    return false;
  }

  const record = value as Record<string, unknown>;
  if (typeof record.correlation_id !== 'string') {
    return false;
  }

  if (typeof record.error !== 'object' || record.error === null) {
    return false;
  }

  const detail = record.error as Record<string, unknown>;
  return (
    typeof detail.code === 'string' &&
    typeof detail.message === 'string' &&
    typeof detail.retryable === 'boolean'
  );
}
