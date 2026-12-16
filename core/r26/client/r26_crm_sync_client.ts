export type SchemaVersion = 'internal.core.v1';

export const R26_SCHEMA_VERSION: SchemaVersion = 'internal.core.v1';
export const R26_FEATURE_ID = 'R20-F04' as const;
export const R26_BASE_PATH = '/api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync' as const;

export interface ErrorEnvelope {
  code?: string;
  message?: string;
  retryable?: boolean;
  details?: Record<string, unknown>;
  [key: string]: unknown;
}

export type ProviderUnavailableValue =
  | boolean
  | string
  | Record<string, unknown>
  | null;

export interface SyncEnvelope<TData extends Record<string, unknown> = Record<string, unknown>> {
  schema_version: SchemaVersion;
  feature_id: typeof R26_FEATURE_ID;
  canonical_owner: string;
  execution_id: string;
  tenant_id: string;
  idempotency_key: string;
  status: string;
  version: number;
  previous_checksum: string | null;
  audit_checksum: string;
  correlation_id: string;
  zed_token: string | null;
  degraded_fallback_used: boolean;
  replayed: boolean;
  error_envelope: ErrorEnvelope | null;
  provider_unavailable: ProviderUnavailableValue;
  data: TData;
}

export interface HealthzResponse {
  status: string;
  schema_version?: SchemaVersion;
  feature_id?: typeof R26_FEATURE_ID;
  canonical_owner?: string;
  capability_tier?: string;
  timestamp?: string;
  checks?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ExecuteSyncRequest {
  schema_version?: SchemaVersion;
  tenant_id?: string;
  idempotency_key?: string;
  correlation_id?: string;
  deal_id?: string;
  crm_provider?: string;
  deal_name?: string;
  deal_stage?: string;
  amount?: number;
  currency?: string;
  customer_name?: string;
  customer_email?: string;
  line_items?: Array<Record<string, unknown>>;
  simulate_provider_unavailable?: boolean;
  payload?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface WebhookSyncRequest {
  schema_version?: SchemaVersion;
  tenant_id?: string;
  idempotency_key?: string;
  event_id?: string;
  event_type?: string;
  crm_provider?: string;
  deal_id?: string;
  amount?: number;
  currency?: string;
  payload?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface TransitionSyncRequest {
  schema_version?: SchemaVersion;
  tenant_id?: string;
  target_status?: string;
  to_status?: string;
  status?: string;
  expected_version?: number;
  reason?: string;
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface R26CloudEventData {
  feature_id: typeof R26_FEATURE_ID;
  canonical_owner: string;
  execution_id: string;
  tenant_id: string;
  status: string;
  audit_checksum: string;
  correlation_id: string;
  degraded_fallback_used: boolean;
  [key: string]: unknown;
}

export interface CloudEventV1<TData extends R26CloudEventData = R26CloudEventData> {
  specversion: '1.0';
  id: string;
  source: '/invoise_rj/core/r26/r20-f04';
  type: 'com.meridian.r20.r26_crm_deal_to_invoice_auto_sync.v1';
  subject?: string;
  time: string;
  datacontenttype: 'application/json';
  schemaversion: SchemaVersion;
  dataschema?: string;
  data: TData;
  [key: string]: unknown;
}

export interface SseFrame<TData extends R26CloudEventData = R26CloudEventData> {
  id: string | null;
  event: string | null;
  retry: number | null;
  rawData: string;
  cloudEvent: CloudEventV1<TData> | null;
}

export interface R26CrmSyncRequestOptions {
  tenantId?: string;
  idempotencyKey?: string;
  correlationId?: string;
  zedToken?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface R26CrmSyncClientConfig {
  baseUrl: string;
  apiToken?: string;
  tenantId?: string;
  defaultHeaders?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export class R26CrmSyncApiError extends Error {
  public readonly status: number;
  public readonly code: string | null;
  public readonly correlationId: string | null;
  public readonly errorEnvelope: ErrorEnvelope | null;
  public readonly body: unknown;

  constructor(
    message: string,
    status: number,
    body: unknown,
    errorEnvelope: ErrorEnvelope | null = null,
    correlationId: string | null = null,
  ) {
    super(message);
    this.name = 'R26CrmSyncApiError';
    this.status = status;
    this.body = body;
    this.errorEnvelope = errorEnvelope;
    this.code = typeof errorEnvelope?.code === 'string' ? errorEnvelope.code : null;
    this.correlationId = correlationId;
  }
}

export function parseSseFrame<TData extends R26CloudEventData = R26CloudEventData>(
  rawFrame: string,
): SseFrame<TData> | null {
  const lines = rawFrame.split(/\r?\n/);
  let id: string | null = null;
  let event: string | null = null;
  let retry: number | null = null;
  const dataLines: string[] = [];

  for (const line of lines) {
    if (line === '' || line.startsWith(':')) {
      continue;
    }

    const colonIndex = line.indexOf(':');
    const field = colonIndex === -1 ? line : line.slice(0, colonIndex);
    let value = colonIndex === -1 ? '' : line.slice(colonIndex + 1);
    if (value.startsWith(' ')) {
      value = value.slice(1);
    }

    switch (field) {
      case 'id':
        id = value;
        break;
      case 'event':
        event = value;
        break;
      case 'retry': {
        const parsedRetry = Number.parseInt(value, 10);
        if (!Number.isNaN(parsedRetry)) {
          retry = parsedRetry;
        }
        break;
      }
      case 'data':
        dataLines.push(value);
        break;
      default:
        break;
    }
  }

  if (id === null && event === null && retry === null && dataLines.length === 0) {
    return null;
  }

  const rawData = dataLines.join('\n');
  let cloudEvent: CloudEventV1<TData> | null = null;

  if (rawData.trim() !== '') {
    try {
      const parsed: unknown = JSON.parse(rawData);
      if (parsed !== null && typeof parsed === 'object') {
        cloudEvent = parsed as CloudEventV1<TData>;
      }
    } catch {
      cloudEvent = null;
    }
  }

  return {
    id,
    event,
    retry,
    rawData,
    cloudEvent,
  };
}

export class R26CrmSyncClient {
  private readonly baseUrl: string;
  private readonly apiToken: string | undefined;
  private readonly defaultTenantId: string | undefined;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof fetch;

  constructor(config: R26CrmSyncClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.apiToken = config.apiToken;
    this.defaultTenantId = config.tenantId;
    this.defaultHeaders = { ...(config.defaultHeaders ?? {}) };

    const resolvedFetch = config.fetchImpl ?? globalThis.fetch;
    if (typeof resolvedFetch !== 'function') {
      throw new Error('A Fetch API implementation is required for R26CrmSyncClient.');
    }
    this.fetchImpl = resolvedFetch.bind(globalThis);
  }

  public async execute<TData extends Record<string, unknown> = Record<string, unknown>>(
    request: ExecuteSyncRequest,
    options: R26CrmSyncRequestOptions = {},
  ): Promise<SyncEnvelope<TData>> {
    const body: ExecuteSyncRequest = {
      ...request,
      schema_version: R26_SCHEMA_VERSION,
    };

    return this.requestJson<SyncEnvelope<TData>>(R26_BASE_PATH, {
      method: 'POST',
      headers: this.buildHeaders(options, true),
      body: JSON.stringify(body),
      signal: options.signal,
    });
  }

  public async sendWebhook<TData extends Record<string, unknown> = Record<string, unknown>>(
    request: WebhookSyncRequest,
    signature: string,
    options: R26CrmSyncRequestOptions = {},
  ): Promise<SyncEnvelope<TData>> {
    const body: WebhookSyncRequest = {
      ...request,
      schema_version: R26_SCHEMA_VERSION,
    };

    const headers = this.buildHeaders(options, true);
    headers['X-Webhook-Signature'] = signature;
    headers['X-Signature-256'] = signature.startsWith('sha256=')
      ? signature
      : `sha256=${signature}`;

    return this.requestJson<SyncEnvelope<TData>>(`${R26_BASE_PATH}/webhook`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: options.signal,
    });
  }

  public async getStatus<TData extends Record<string, unknown> = Record<string, unknown>>(
    executionId: string,
    options: R26CrmSyncRequestOptions = {},
  ): Promise<SyncEnvelope<TData>> {
    const encodedId = encodeURIComponent(executionId);
    return this.requestJson<SyncEnvelope<TData>>(`${R26_BASE_PATH}/${encodedId}`, {
      method: 'GET',
      headers: this.buildHeaders(options, false),
      signal: options.signal,
    });
  }

  public async transition<TData extends Record<string, unknown> = Record<string, unknown>>(
    executionId: string,
    request: TransitionSyncRequest,
    options: R26CrmSyncRequestOptions = {},
  ): Promise<SyncEnvelope<TData>> {
    const encodedId = encodeURIComponent(executionId);
    const body: TransitionSyncRequest = {
      ...request,
      schema_version: R26_SCHEMA_VERSION,
    };

    return this.requestJson<SyncEnvelope<TData>>(`${R26_BASE_PATH}/${encodedId}/transition`, {
      method: 'POST',
      headers: this.buildHeaders(options, true),
      body: JSON.stringify(body),
      signal: options.signal,
    });
  }

  public async healthz(
    options: Pick<R26CrmSyncRequestOptions, 'headers' | 'signal' | 'correlationId'> = {},
  ): Promise<HealthzResponse> {
    return this.requestJson<HealthzResponse>(`${R26_BASE_PATH}/healthz`, {
      method: 'GET',
      headers: this.buildHeaders(options, false),
      signal: options.signal,
    });
  }

  public async *streamProgress<TData extends R26CloudEventData = R26CloudEventData>(
    executionId: string,
    options: R26CrmSyncRequestOptions = {},
  ): AsyncGenerator<SseFrame<TData>, void, unknown> {
    const encodedId = encodeURIComponent(executionId);
    const headers = this.buildHeaders(options, false);
    headers.Accept = 'text/event-stream';

    const response = await this.fetchImpl(`${this.baseUrl}${R26_BASE_PATH}/${encodedId}/stream`, {
      method: 'GET',
      headers,
      signal: options.signal,
    });

    if (!response.ok) {
      throw await this.buildApiError(response);
    }

    if (!response.body) {
      const fullText = await response.text();
      for (const rawFrame of fullText.split(/\r?\n\r?\n/)) {
        const parsed = parseSseFrame<TData>(rawFrame);
        if (parsed !== null) {
          yield parsed;
        }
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
          buffer += decoder.decode();
          break;
        }

        buffer += decoder.decode(value, { stream: true });
        const boundaryRegex = /\r?\n\r?\n/g;
        let lastIndex = 0;
        let match: RegExpExecArray | null = boundaryRegex.exec(buffer);

        while (match !== null) {
          const rawFrame = buffer.slice(lastIndex, match.index);
          lastIndex = match.index + match[0].length;
          const parsed = parseSseFrame<TData>(rawFrame);
          if (parsed !== null) {
            yield parsed;
          }
          match = boundaryRegex.exec(buffer);
        }

        if (lastIndex > 0) {
          buffer = buffer.slice(lastIndex);
        }
      }

      if (buffer.trim() !== '') {
        const parsed = parseSseFrame<TData>(buffer);
        if (parsed !== null) {
          yield parsed;
        }
      }
    } finally {
      reader.releaseLock();
    }
  }

  private buildHeaders(
    options: R26CrmSyncRequestOptions,
    includeJsonContentType: boolean,
  ): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...this.defaultHeaders,
    };

    if (includeJsonContentType) {
      headers['Content-Type'] = 'application/json';
    }

    if (this.apiToken) {
      headers.Authorization = `Bearer ${this.apiToken}`;
    }

    const tenantId = options.tenantId ?? this.defaultTenantId;
    if (tenantId) {
      headers['X-Tenant-Id'] = tenantId;
    }

    if (options.idempotencyKey) {
      headers['Idempotency-Key'] = options.idempotencyKey;
    }

    if (options.correlationId) {
      headers['X-Correlation-Id'] = options.correlationId;
    }

    if (options.zedToken) {
      headers['X-Zed-Token'] = options.zedToken;
    }

    if (options.headers) {
      for (const [key, value] of Object.entries(options.headers)) {
        headers[key] = value;
      }
    }

    return headers;
  }

  private async requestJson<TResponse>(path: string, init: RequestInit): Promise<TResponse> {
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, init);

    if (!response.ok) {
      throw await this.buildApiError(response);
    }

    const parsed: unknown = await response.json();
    return parsed as TResponse;
  }

  private async buildApiError(response: Response): Promise<R26CrmSyncApiError> {
    const rawText = await response.text();
    let parsedBody: unknown = rawText;

    if (rawText.trim() !== '') {
      try {
        parsedBody = JSON.parse(rawText) as unknown;
      } catch {
        parsedBody = rawText;
      }
    }

    let errorEnvelope: ErrorEnvelope | null = null;
    let correlationId: string | null = response.headers.get('X-Correlation-Id');
    let message = `R26 CRM sync request failed with HTTP ${response.status}`;

    if (parsedBody !== null && typeof parsedBody === 'object') {
      const record = parsedBody as Record<string, unknown>;
      if (record.error_envelope !== null && typeof record.error_envelope === 'object') {
        errorEnvelope = record.error_envelope as ErrorEnvelope;
      }
      if (typeof record.correlation_id === 'string') {
        correlationId = record.correlation_id;
      }
      if (typeof errorEnvelope?.message === 'string' && errorEnvelope.message !== '') {
        message = errorEnvelope.message;
      } else if (typeof record.message === 'string' && record.message !== '') {
        message = record.message;
      }
    }

    return new R26CrmSyncApiError(message, response.status, parsedBody, errorEnvelope, correlationId);
  }
}
