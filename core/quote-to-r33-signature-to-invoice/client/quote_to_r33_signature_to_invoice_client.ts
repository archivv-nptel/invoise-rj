/**
 * TypeScript SDK for R20-F06: Quote-to-R33-Signature-to-Invoice
 * Base endpoint: /api/v2/invoise_rj/quote-to-r33-signature-to-invoice
 */

export type QuoteToR33Status =
  | 'DRAFT_QUOTE'
  | 'PENDING_R33_SIGNATURE'
  | 'R33_SIGNED'
  | 'INVOICE_ISSUED'
  | 'DEGRADED_FALLBACK'
  | 'FAILED';

export interface LineItemInput {
  description: string;
  quantity: number | string;
  unit_price: number | string;
  tax_rate?: number | string;
}

export interface ExecuteRequest {
  quote_id: string;
  client_id: string;
  currency: string;
  line_items: LineItemInput[];
  r33_envelope_id?: string | null;
  r33_signer_email?: string | null;
  allowed_doc_ids?: number[];
  query_text?: string;
  filters?: Record<string, unknown>;
  sources?: string[];
  limit?: number;
  cursor?: string | null;
  correlation_id?: string;
  memory_ceiling_bytes?: number;
}

export interface QueryRequest {
  filters?: Record<string, unknown>;
  sources?: string[];
  limit?: number;
  cursor?: string | null;
  r22_allowed_ids?: number[];
  query_text?: string;
  memory_ceiling_bytes?: number;
  correlation_id?: string;
}

export interface TransitionRequest {
  target_status: QuoteToR33Status;
  r33_signature_hash?: string | null;
  invoice_number?: string | null;
  reason?: string | null;
  correlation_id?: string;
}

export interface TransitionCheckpoint {
  sequence: number;
  from_status: QuoteToR33Status | null;
  to_status: QuoteToR33Status;
  timestamp: string;
  r33_signature_hash?: string | null;
  invoice_number?: string | null;
  reason?: string | null;
  previous_checksum: string;
}

export interface QuoteToR33StateRecord {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  quote_id: string;
  client_id: string;
  currency: string;
  subtotal: string;
  tax_total: string;
  grand_total: string;
  status: QuoteToR33Status;
  error_code: string | null;
  audit_checksum: string;
  payload_json: Record<string, unknown> & {
    checkpoints?: TransitionCheckpoint[];
  };
  created_at: string;
  updated_at: string;
}

export interface PaginationMeta {
  limit: number;
  has_more: boolean;
  next_cursor: string | null;
  total_items: number;
}

export interface CloudEventEnvelope {
  specversion: '1.0';
  type: 'com.meridian.r20.quote_to_r33_signature_to_invoice.v1';
  source: '/invoise-rj/r20-f06';
  id: string;
  time: string;
  datacontenttype: 'application/json';
  subject: string;
  tenantid: string;
  auditchecksum: string;
  data: Record<string, unknown>;
}

export interface TelemetrySnapshot {
  count?: number;
  degraded_count?: number;
  p50_ms?: number;
  p95_ms?: number;
  p99_ms?: number;
  [key: string]: unknown;
}

export interface ExecuteResponse {
  status_code: number;
  replayed: boolean;
  degraded: boolean;
  error_code: string | null;
  record: QuoteToR33StateRecord;
  query_plan?: Record<string, unknown>;
  federated_results?: Array<Record<string, unknown>>;
  pagination?: PaginationMeta;
  event?: CloudEventEnvelope;
  telemetry: TelemetrySnapshot;
}

export interface QueryResponse {
  status_code: number;
  degraded: boolean;
  error_code: string | null;
  query_plan: Record<string, unknown>;
  federated_results: Array<Record<string, unknown>>;
  pagination: PaginationMeta;
  telemetry: TelemetrySnapshot;
}

export interface TransitionResponse {
  status_code: number;
  record: QuoteToR33StateRecord;
  event: CloudEventEnvelope;
  telemetry: TelemetrySnapshot;
}

export interface ProgressChunk {
  stage: 'PLAN_BUILT' | 'BITMAP_FILTERED' | 'RRF_FUSED' | 'COMPLETED';
  progress: number;
  state_id: string;
  tenant_id: string;
  status: QuoteToR33Status;
  audit_checksum?: string;
  timestamp: string;
}

export interface HealthzResponse {
  status: 'ok' | 'degraded';
  service: string;
  schema_version: string;
  adapter: Record<string, unknown>;
  feature_flags: Record<string, boolean>;
  telemetry: TelemetrySnapshot;
  timestamp: string;
}

export interface QuoteToR33ClientConfig {
  baseUrl: string;
  tenantId: string;
  bearerToken?: string;
  defaultCorrelationId?: string;
  fetchImpl?: typeof fetch;
}

export class QuoteToR33ApiError extends Error {
  public readonly status: number;
  public readonly errorCode: string;
  public readonly details: Record<string, unknown>;

  constructor(
    message: string,
    status: number,
    errorCode = 'UNKNOWN_ERROR',
    details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = 'QuoteToR33ApiError';
    this.status = status;
    this.errorCode = errorCode;
    this.details = details;
  }
}

export class QuoteToR33SignatureToInvoiceClient {
  private static readonly DEFAULT_PREFIX =
    '/api/v2/invoise_rj/quote-to-r33-signature-to-invoice';

  private readonly endpointBase: string;
  private readonly tenantId: string;
  private readonly bearerToken?: string;
  private readonly defaultCorrelationId?: string;
  private readonly fetchImpl: typeof fetch;

  constructor(config: QuoteToR33ClientConfig) {
    const trimmed = config.baseUrl.replace(/\/+$/, '');
    this.endpointBase = trimmed.endsWith(QuoteToR33SignatureToInvoiceClient.DEFAULT_PREFIX)
      ? trimmed
      : `${trimmed}${QuoteToR33SignatureToInvoiceClient.DEFAULT_PREFIX}`;
    this.tenantId = config.tenantId;
    this.bearerToken = config.bearerToken;
    this.defaultCorrelationId = config.defaultCorrelationId;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public async healthz(correlationId?: string): Promise<HealthzResponse> {
    return this.request<HealthzResponse>('GET', '/healthz', undefined, { correlationId });
  }

  public async execute(
    idempotencyKey: string,
    payload: ExecuteRequest,
    options?: { correlationId?: string; simulateDegraded?: boolean },
  ): Promise<ExecuteResponse> {
    const query = options?.simulateDegraded ? '?simulate_degraded=1' : '';
    return this.request<ExecuteResponse>('POST', `/execute${query}`, payload, {
      idempotencyKey,
      correlationId: options?.correlationId ?? payload.correlation_id,
    });
  }

  public async query(
    payload: QueryRequest,
    correlationId?: string,
  ): Promise<QueryResponse> {
    return this.request<QueryResponse>('POST', '/query', payload, {
      correlationId: correlationId ?? payload.correlation_id,
    });
  }

  public async getById(
    stateId: string,
    correlationId?: string,
  ): Promise<QuoteToR33StateRecord> {
    return this.request<QuoteToR33StateRecord>(
      'GET',
      `/${encodeURIComponent(stateId)}`,
      undefined,
      { correlationId },
    );
  }

  public async transition(
    stateId: string,
    payload: TransitionRequest,
    correlationId?: string,
  ): Promise<TransitionResponse> {
    return this.request<TransitionResponse>(
      'POST',
      `/${encodeURIComponent(stateId)}/transition`,
      payload,
      { correlationId: correlationId ?? payload.correlation_id },
    );
  }

  public async streamProgress(
    stateId: string,
    onChunk?: (chunk: ProgressChunk) => void,
    correlationId?: string,
  ): Promise<ProgressChunk[]> {
    const headers = this.buildHeaders({
      correlationId,
      accept: 'text/event-stream',
    });

    const response = await this.fetchImpl(
      `${this.endpointBase}/${encodeURIComponent(stateId)}/stream`,
      { method: 'GET', headers },
    );

    if (!response.ok) {
      await this.throwApiError(response);
    }

    const contentType = response.headers.get('content-type') ?? '';
    if (contentType.includes('application/json')) {
      const jsonChunks = (await response.json()) as ProgressChunk[];
      for (const chunk of jsonChunks) {
        onChunk?.(chunk);
      }
      return jsonChunks;
    }

    const text = await response.text();
    const chunks: ProgressChunk[] = [];
    for (const line of text.split(/\r?\n/)) {
      if (!line.startsWith('data:')) {
        continue;
      }
      const raw = line.slice(5).trim();
      if (!raw || raw === '[DONE]') {
        continue;
      }
      const parsed = JSON.parse(raw) as ProgressChunk;
      chunks.push(parsed);
      onChunk?.(parsed);
    }

    return chunks;
  }

  private async request<T>(
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
    options?: { idempotencyKey?: string; correlationId?: string },
  ): Promise<T> {
    const headers = this.buildHeaders({
      idempotencyKey: options?.idempotencyKey,
      correlationId: options?.correlationId,
      hasBody: body !== undefined,
    });

    const response = await this.fetchImpl(`${this.endpointBase}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    if (!response.ok) {
      await this.throwApiError(response);
    }

    return (await response.json()) as T;
  }

  private buildHeaders(options: {
    idempotencyKey?: string;
    correlationId?: string;
    hasBody?: boolean;
    accept?: string;
  }): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: options.accept ?? 'application/json',
      'X-Tenant-Id': this.tenantId,
    };

    if (options.hasBody) {
      headers['Content-Type'] = 'application/json';
    }
    if (this.bearerToken) {
      headers.Authorization = `Bearer ${this.bearerToken}`;
    }
    if (options.idempotencyKey) {
      headers['Idempotency-Key'] = options.idempotencyKey;
    }
    const corr = options.correlationId ?? this.defaultCorrelationId;
    if (corr) {
      headers['X-Correlation-Id'] = corr.replace(/[\r\n]/g, '');
    }

    return headers;
  }

  private async throwApiError(response: Response): Promise<never> {
    let payload: Record<string, unknown> = {};
    try {
      payload = (await response.json()) as Record<string, unknown>;
    } catch {
      // Non-JSON error body
    }

    const message =
      typeof payload.message === 'string'
        ? payload.message
        : `Request failed with HTTP ${response.status}`;
    const errorCode =
      typeof payload.error_code === 'string' ? payload.error_code : 'HTTP_ERROR';
    const details =
      payload.details && typeof payload.details === 'object'
        ? (payload.details as Record<string, unknown>)
        : {};

    throw new QuoteToR33ApiError(message, response.status, errorCode, details);
  }
}
