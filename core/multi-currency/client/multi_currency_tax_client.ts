/**
 * Zero-dependency TypeScript SDK for Invoise RJ Feature R20-F02
 * (Multi-Currency & Automated Tax/GST — internal.core.v1).
 */

export type SchemaVersion = 'internal.core.v1';

export type NumericValue = number | string;

export interface LineItemInput {
  readonly item_id?: string | null;
  readonly sku?: string | null;
  readonly description: string;
  readonly hsn_sac_code?: string | null;
  readonly quantity: NumericValue;
  readonly unit_price: NumericValue;
  readonly discount?: NumericValue | null;
  readonly tax_rate?: NumericValue | null;
  readonly tax_category?: string | null;
  readonly currency?: string | null;
  readonly tax_exempt?: boolean;
}

export interface ExecuteRequest {
  readonly schema_version: SchemaVersion;
  readonly tenant_id?: string | null;
  readonly idempotency_key: string;
  readonly base_currency: string;
  readonly target_currency: string;
  readonly jurisdiction?: string | null;
  readonly tax_regime?: string | null;
  readonly supplier_state_code?: string | null;
  readonly place_of_supply?: string | null;
  readonly supplier_gstin?: string | null;
  readonly customer_gstin?: string | null;
  readonly reverse_charge?: boolean;
  readonly fx_rate_override?: NumericValue | null;
  readonly simulate_provider_outage?: boolean;
  readonly line_items: ReadonlyArray<LineItemInput>;
  readonly metadata?: Readonly<Record<string, unknown>> | null;
  readonly correlation_id?: string | null;
  readonly zed_token?: string | null;
}

export interface TransitionRequest {
  readonly schema_version: SchemaVersion;
  readonly target_status: string;
  readonly expected_version?: number | null;
  readonly checkpoint_note?: string | null;
}

export interface ProviderUnavailableEnvelope {
  readonly code: 'OWN20_PROVIDER_UNAVAILABLE';
  readonly retryable: boolean;
  readonly degraded_fallback_used: boolean;
  readonly correlation_id: string;
  readonly message?: string | null;
  readonly provider?: string | null;
}

export interface TaxTotals {
  readonly base_currency?: string;
  readonly target_currency?: string;
  readonly fx_rate?: NumericValue;
  readonly subtotal?: NumericValue;
  readonly converted_subtotal?: NumericValue;
  readonly tax_total?: NumericValue;
  readonly cgst_total?: NumericValue;
  readonly sgst_total?: NumericValue;
  readonly igst_total?: NumericValue;
  readonly cess_total?: NumericValue;
  readonly grand_total?: NumericValue;
  readonly [key: string]: unknown;
}

export interface LineItemResult {
  readonly item_id?: string | null;
  readonly description?: string;
  readonly hsn_sac_code?: string | null;
  readonly quantity?: NumericValue;
  readonly unit_price?: NumericValue;
  readonly taxable_amount?: NumericValue;
  readonly tax_rate?: NumericValue;
  readonly tax_amount?: NumericValue;
  readonly cgst_amount?: NumericValue;
  readonly sgst_amount?: NumericValue;
  readonly igst_amount?: NumericValue;
  readonly line_total?: NumericValue;
  readonly [key: string]: unknown;
}

export interface PipelineMetrics {
  readonly duration_ms?: number;
  readonly stages_executed?: number;
  readonly line_count?: number;
  readonly fx_provider_latency_ms?: number | null;
  readonly tax_engine_latency_ms?: number | null;
  readonly [key: string]: unknown;
}

export interface CacheStats {
  readonly fx_cache_hit?: boolean;
  readonly tax_rule_cache_hit?: boolean;
  readonly hits?: number;
  readonly misses?: number;
  readonly [key: string]: unknown;
}

export interface ExecutionResponse {
  readonly schema_version: SchemaVersion;
  readonly execution_id: string;
  readonly tenant_id: string;
  readonly idempotency_key: string;
  readonly status: string;
  readonly audit_checksum: string;
  readonly previous_checksum: string | null;
  readonly version: number;
  readonly replayed: boolean;
  readonly degraded_fallback_used: boolean;
  readonly correlation_id: string;
  readonly zed_token: string | null;
  readonly totals: TaxTotals;
  readonly line_results: ReadonlyArray<LineItemResult>;
  readonly pipeline_metrics: PipelineMetrics;
  readonly cache_stats: CacheStats;
  readonly error_envelope: ProviderUnavailableEnvelope | null;
}

export interface HealthResponse {
  readonly status: string;
  readonly service?: string | null;
  readonly feature?: string | null;
  readonly owner?: string | null;
  readonly schema_version?: string | null;
  readonly timestamp?: string | null;
  readonly checks?: Readonly<Record<string, unknown>> | null;
}

export interface ErrorResponse {
  readonly schema_version?: string | null;
  readonly code?: string | null;
  readonly error?: string | null;
  readonly message?: string | null;
  readonly correlation_id?: string | null;
  readonly retryable?: boolean | null;
  readonly errors?: Readonly<Record<string, unknown>> | null;
  readonly details?: Readonly<Record<string, unknown>> | null;
}

export interface MultiCurrencyCloudEventData {
  readonly schema_version?: SchemaVersion;
  readonly execution_id: string;
  readonly tenant_id: string;
  readonly idempotency_key?: string;
  readonly status: string;
  readonly version: number;
  readonly audit_checksum: string;
  readonly previous_checksum?: string | null;
  readonly replayed?: boolean;
  readonly degraded_fallback_used: boolean;
  readonly correlation_id: string;
  readonly zed_token?: string | null;
  readonly checkpoint_note?: string | null;
  readonly totals?: TaxTotals;
  readonly line_results?: ReadonlyArray<LineItemResult>;
  readonly pipeline_metrics?: PipelineMetrics;
  readonly cache_stats?: CacheStats;
  readonly error_envelope?: ProviderUnavailableEnvelope | null;
}

export interface MultiCurrencyCloudEvent {
  readonly specversion: '1.0';
  readonly id: string;
  readonly source: '/invoise_rj/core/multi-currency/r20-f02';
  readonly type: 'com.meridian.r20.multi_currency_automated_tax_gst.v1';
  readonly datacontenttype: 'application/json';
  readonly time: string;
  readonly subject: string;
  readonly tenantid: string;
  readonly correlationid: string;
  readonly schemaversion: SchemaVersion;
  readonly data: MultiCurrencyCloudEventData;
}

export interface SseProgressFrame {
  readonly id: string | null;
  readonly event: string | null;
  readonly retry: number | null;
  readonly rawData: string;
  readonly cloudEvent: MultiCurrencyCloudEvent;
}

export interface MultiCurrencyTaxClientConfig {
  readonly baseUrl: string;
  readonly bearerToken?: string;
  readonly tenantId?: string;
  readonly defaultHeaders?: Readonly<Record<string, string>>;
  readonly fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  readonly tenantId?: string;
  readonly correlationId?: string;
  readonly zedToken?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly signal?: AbortSignal;
}

export class MultiCurrencyTaxApiError extends Error {
  public readonly status: number;
  public readonly body: ErrorResponse | null;
  public readonly correlationId: string | null;

  public constructor(
    message: string,
    status: number,
    body: ErrorResponse | null,
    correlationId: string | null
  ) {
    super(message);
    this.name = 'MultiCurrencyTaxApiError';
    this.status = status;
    this.body = body;
    this.correlationId = correlationId;
  }
}

const BASE_ENDPOINT_PATH = '/api/v2/invoise_rj/multi-currency-automated-tax-gst';

export class MultiCurrencyTaxClient {
  private readonly baseUrl: string;
  private readonly bearerToken?: string;
  private readonly tenantId?: string;
  private readonly defaultHeaders: Readonly<Record<string, string>>;
  private readonly fetchImpl: typeof fetch;

  public constructor(config: MultiCurrencyTaxClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.bearerToken = config.bearerToken;
    this.tenantId = config.tenantId;
    this.defaultHeaders = config.defaultHeaders ?? {};
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public async execute(
    request: ExecuteRequest,
    options?: RequestOptions
  ): Promise<ExecutionResponse> {
    const extraHeaders: Record<string, string> = {
      'Idempotency-Key': request.idempotency_key,
      ...(options?.headers ?? {}),
    };

    return this.requestJson<ExecutionResponse>(
      'POST',
      BASE_ENDPOINT_PATH,
      request,
      {
        ...options,
        headers: extraHeaders,
      }
    );
  }

  public async getStatus(
    executionId: string,
    options?: RequestOptions
  ): Promise<ExecutionResponse> {
    const encodedId = encodeURIComponent(executionId);
    return this.requestJson<ExecutionResponse>(
      'GET',
      `${BASE_ENDPOINT_PATH}/${encodedId}`,
      undefined,
      options
    );
  }

  public async transition(
    executionId: string,
    request: TransitionRequest,
    options?: RequestOptions
  ): Promise<ExecutionResponse> {
    const encodedId = encodeURIComponent(executionId);
    return this.requestJson<ExecutionResponse>(
      'POST',
      `${BASE_ENDPOINT_PATH}/${encodedId}/transition`,
      request,
      options
    );
  }

  public async healthz(options?: RequestOptions): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>(
      'GET',
      `${BASE_ENDPOINT_PATH}/healthz`,
      undefined,
      options
    );
  }

  public async *streamProgress(
    executionId: string,
    options?: RequestOptions
  ): AsyncGenerator<SseProgressFrame, void, unknown> {
    const encodedId = encodeURIComponent(executionId);
    const url = `${this.baseUrl}${BASE_ENDPOINT_PATH}/${encodedId}/stream`;
    const headers = this.buildHeaders(options, 'text/event-stream');

    const response = await this.fetchImpl(url, {
      method: 'GET',
      headers,
      signal: options?.signal,
    });

    if (!response.ok) {
      throw await this.buildApiError(response);
    }

    if (response.body === null) {
      throw new MultiCurrencyTaxApiError(
        'SSE stream response did not contain a readable body',
        response.status,
        null,
        response.headers.get('x-correlation-id')
      );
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

        buffer += decoder.decode(value, { stream: true });
        buffer = buffer.replace(/\r\n/g, '\n');

        let delimiterIndex = buffer.indexOf('\n\n');
        while (delimiterIndex !== -1) {
          const rawBlock = buffer.slice(0, delimiterIndex);
          buffer = buffer.slice(delimiterIndex + 2);

          const parsed = this.parseSseBlock(rawBlock);
          if (parsed !== null) {
            yield parsed;
          }

          delimiterIndex = buffer.indexOf('\n\n');
        }
      }

      buffer += decoder.decode();
      const trailing = buffer.replace(/\r\n/g, '\n').trim();
      if (trailing.length > 0) {
        const parsed = this.parseSseBlock(trailing);
        if (parsed !== null) {
          yield parsed;
        }
      }
    } finally {
      reader.releaseLock();
    }
  }

  private async requestJson<TResponse>(
    method: 'GET' | 'POST',
    path: string,
    payload?: unknown,
    options?: RequestOptions
  ): Promise<TResponse> {
    const url = `${this.baseUrl}${path}`;
    const headers = this.buildHeaders(options, 'application/json');

    const init: RequestInit = {
      method,
      headers,
      signal: options?.signal,
    };

    if (payload !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(payload);
    }

    const response = await this.fetchImpl(url, init);
    if (!response.ok) {
      throw await this.buildApiError(response);
    }

    return (await response.json()) as TResponse;
  }

  private buildHeaders(
    options: RequestOptions | undefined,
    acceptHeader: string
  ): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: acceptHeader,
      ...this.defaultHeaders,
      ...(options?.headers ?? {}),
    };

    if (this.bearerToken !== undefined && headers['Authorization'] === undefined) {
      headers['Authorization'] = `Bearer ${this.bearerToken}`;
    }

    const resolvedTenantId = options?.tenantId ?? this.tenantId;
    if (resolvedTenantId !== undefined && headers['X-Tenant-Id'] === undefined) {
      headers['X-Tenant-Id'] = resolvedTenantId;
    }

    if (options?.correlationId !== undefined) {
      headers['X-Correlation-Id'] = options.correlationId;
    }

    if (options?.zedToken !== undefined) {
      headers['X-Zed-Token'] = options.zedToken;
    }

    return headers;
  }

  private async buildApiError(response: Response): Promise<MultiCurrencyTaxApiError> {
    const correlationId = response.headers.get('x-correlation-id');
    let parsedBody: ErrorResponse | null = null;

    try {
      const text = await response.text();
      if (text.trim().length > 0) {
        parsedBody = JSON.parse(text) as ErrorResponse;
      }
    } catch {
      parsedBody = null;
    }

    const message =
      parsedBody?.message ??
      parsedBody?.error ??
      `Multi-Currency Tax API request failed with HTTP ${response.status}`;

    return new MultiCurrencyTaxApiError(
      message,
      response.status,
      parsedBody,
      parsedBody?.correlation_id ?? correlationId
    );
  }

  private parseSseBlock(block: string): SseProgressFrame | null {
    const lines = block.split('\n');
    let id: string | null = null;
    let event: string | null = null;
    let retry: number | null = null;
    const dataLines: string[] = [];

    for (const line of lines) {
      if (line.length === 0 || line.startsWith(':')) {
        continue;
      }

      const colonIndex = line.indexOf(':');
      const field = colonIndex === -1 ? line : line.slice(0, colonIndex);
      let value = colonIndex === -1 ? '' : line.slice(colonIndex + 1);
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
      return null;
    }

    const rawData = dataLines.join('\n');
    const cloudEvent = JSON.parse(rawData) as MultiCurrencyCloudEvent;

    return {
      id,
      event,
      retry,
      rawData,
      cloudEvent,
    };
  }
}
