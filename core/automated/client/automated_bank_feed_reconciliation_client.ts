export type ReconciliationStatus =
  | 'RECEIVED'
  | 'SCHEDULED'
  | 'RECONCILING'
  | 'RECONCILED'
  | 'DEGRADED_FALLBACK'
  | 'DEAD_LETTERED'
  | 'FAILED';

export interface BankTransaction {
  id: string;
  amount_cents: number;
  currency: string;
  reference: string;
  booked_at: string;
}

export interface ReconciliationInvoice {
  id: string;
  invoice_number: string;
  amount_cents: number;
  currency: string;
  issued_at: string;
}

export interface ExecuteReconciliationRequest {
  bank_account_id: string;
  currency: string;
  transactions: BankTransaction[];
  invoices: ReconciliationInvoice[];
  target?: string;
  correlation_id?: string;
  date_tolerance_days?: number;
}

export interface CloudEventEnvelope<TData = Record<string, unknown>> {
  specversion: '1.0';
  type: 'com.meridian.r20.automated_bank_feed_reconciliation.v1';
  source: '/invoise-rj/r20-f07';
  id: string;
  time: string;
  datacontenttype: 'application/json';
  subject: string;
  tenantid: string;
  auditchecksum: string;
  data: TData;
}

export interface ReconciliationRecord {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  bank_account_id: string;
  currency: string;
  target: string;
  correlation_id: string;
  status: ReconciliationStatus;
  previous_status?: ReconciliationStatus;
  transition_reason?: string;
  degraded: boolean;
  error_code: string | null;
  audit_checksum: string;
  previous_audit_checksum: string | null;
  reconciliation: Record<string, unknown>;
  dispatch: Record<string, unknown>;
  event: CloudEventEnvelope;
  created_at: string;
  updated_at: string;
}

export interface ExecuteReconciliationResponse {
  status_code: number;
  replayed: boolean;
  degraded: boolean;
  error_code: string | null;
  audit_checksum: string;
  record: ReconciliationRecord;
  reconciliation: Record<string, unknown>;
  event: CloudEventEnvelope;
  telemetry: Record<string, unknown>;
}

export interface ScheduleReconciliationRequest {
  target: string;
  bank_account_id: string;
  scheduled_at?: number;
  payload?: Record<string, unknown>;
  correlation_id?: string;
}

export interface ScheduleReconciliationResponse {
  status_code: number;
  job: Record<string, unknown>;
  deduplicated: boolean;
  queue: Record<string, unknown>;
}

export interface DispatchReconciliationRequest {
  now?: number;
  limit?: number;
}

export interface DispatchReconciliationResponse {
  status_code: number;
  metrics: Record<string, unknown>;
  lag_seconds: number;
  queue: Record<string, unknown>;
}

export interface StreamProgressChunk {
  stage: 'RECEIVED' | 'MATCHING' | 'DISPATCHING' | 'COMPLETED';
  progress_percent: 25 | 50 | 75 | 100;
  state_id: string;
  tenant_id: string;
  status: ReconciliationStatus;
  audit_checksum?: string;
  timestamp: string;
}

export interface TransitionReconciliationRequest {
  target_status: ReconciliationStatus;
  reason?: string;
  correlation_id?: string;
}

export interface TransitionReconciliationResponse {
  status_code: number;
  record: ReconciliationRecord;
  audit_checksum: string;
  previous_audit_checksum: string | null;
  event: CloudEventEnvelope;
}

export interface HealthzResponse {
  status: 'healthy' | 'degraded' | string;
  service: string;
  adapter: {
    status: string;
    targets: Record<string, unknown>;
    mtls_enabled: boolean;
    standalone_mode: boolean;
    sidecar_endpoint: string;
  };
  queue: Record<string, unknown>;
  telemetry: Record<string, unknown>;
  timestamp: string;
}

export interface AutomatedBankFeedReconciliationClientConfig {
  baseUrl: string;
  tenantId: string;
  bearerToken?: string;
  fetchImpl?: typeof fetch;
  defaultHeaders?: Record<string, string>;
}

export class AutomatedBankFeedReconciliationApiError extends Error {
  public readonly statusCode: number;
  public readonly errorCode: string | null;
  public readonly body: unknown;

  public constructor(message: string, statusCode: number, errorCode: string | null = null, body: unknown = null) {
    super(message);
    this.name = 'AutomatedBankFeedReconciliationApiError';
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.body = body;
  }
}

export class AutomatedBankFeedReconciliationClient {
  public static readonly DEFAULT_BASE_PATH = '/api/v2/invoise_rj/automated-bank-feed-reconciliation';
  private readonly baseUrl: string;
  private readonly tenantId: string;
  private readonly bearerToken?: string;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultHeaders: Record<string, string>;

  public constructor(config: AutomatedBankFeedReconciliationClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.tenantId = config.tenantId;
    this.bearerToken = config.bearerToken;
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.defaultHeaders = { ...(config.defaultHeaders ?? {}) };
  }

  public async healthz(): Promise<HealthzResponse> {
    return this.request<HealthzResponse>('GET', '/healthz');
  }

  public async execute(
    idempotencyKey: string,
    payload: ExecuteReconciliationRequest
  ): Promise<ExecuteReconciliationResponse> {
    return this.request<ExecuteReconciliationResponse>('POST', '/execute', payload, {
      'Idempotency-Key': idempotencyKey,
    });
  }

  public async schedule(
    idempotencyKey: string,
    payload: ScheduleReconciliationRequest
  ): Promise<ScheduleReconciliationResponse> {
    return this.request<ScheduleReconciliationResponse>('POST', '/schedule', payload, {
      'Idempotency-Key': idempotencyKey,
    });
  }

  public async dispatch(
    payload: DispatchReconciliationRequest = {}
  ): Promise<DispatchReconciliationResponse> {
    return this.request<DispatchReconciliationResponse>('POST', '/dispatch', payload);
  }

  public async getById(id: string): Promise<ReconciliationRecord> {
    return this.request<ReconciliationRecord>('GET', `/${encodeURIComponent(id)}`);
  }

  public async streamProgress(id: string): Promise<StreamProgressChunk[]> {
    return this.request<StreamProgressChunk[]>('GET', `/${encodeURIComponent(id)}/stream`);
  }

  public async transition(
    id: string,
    payload: TransitionReconciliationRequest
  ): Promise<TransitionReconciliationResponse> {
    return this.request<TransitionReconciliationResponse>(
      'POST',
      `/${encodeURIComponent(id)}/transition`,
      payload
    );
  }

  private async request<TResponse>(
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
    extraHeaders: Record<string, string> = {}
  ): Promise<TResponse> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-Tenant-Id': this.tenantId,
      ...this.defaultHeaders,
      ...extraHeaders,
    };

    if (this.bearerToken !== undefined && this.bearerToken !== '') {
      headers.Authorization = `Bearer ${this.bearerToken}`;
    }

    const init: RequestInit = {
      method,
      headers,
    };

    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, init);
    const text = await response.text();
    let parsed: unknown = null;

    if (text !== '') {
      try {
        parsed = JSON.parse(text) as unknown;
      } catch {
        parsed = text;
      }
    }

    if (!response.ok) {
      const errorCode =
        typeof parsed === 'object' &&
        parsed !== null &&
        'error_code' in parsed &&
        typeof (parsed as { error_code?: unknown }).error_code === 'string'
          ? (parsed as { error_code: string }).error_code
          : null;
      const message =
        typeof parsed === 'object' &&
        parsed !== null &&
        'message' in parsed &&
        typeof (parsed as { message?: unknown }).message === 'string'
          ? (parsed as { message: string }).message
          : `Request failed with status ${response.status}`;

      throw new AutomatedBankFeedReconciliationApiError(message, response.status, errorCode, parsed);
    }

    return parsed as TResponse;
  }
}
