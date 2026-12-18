/**
 * Invoise RJ - R20-F08 Accounting Sync (Xero / QuickBooks / Tally) Typed Client SDK
 *
 * Strictly typed TypeScript client for /api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally
 * with SES-1 tenant RBAC headers, Idempotency-Key propagation, ABI lens typing,
 * and CloudEvents 1.0 audit envelope definitions.
 */

export type AccountingProvider = 'xero' | 'quickbooks' | 'tally';

export type AccountingLensVersion = 'xero.v2' | 'quickbooks.v3' | 'tally.xml.v1';

export type AccountingSyncStateStatus =
  | 'queued'
  | 'running'
  | 'synced'
  | 'degraded'
  | 'failed'
  | 'rolled_back';

export interface TenantAuthContext {
  readonly tenantId: string;
  readonly scopes: readonly string[];
  readonly correlationId?: string;
}

export interface AccountingSyncExecuteInput {
  readonly provider: AccountingProvider;
  readonly lens_version?: AccountingLensVersion;
  readonly entity_type: 'invoice' | 'credit_note' | 'payment' | 'journal';
  readonly entity_id: string;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly capabilities?: readonly string[];
  readonly force_degraded?: boolean;
}

export interface IsolateTelemetry {
  readonly isolate_id: string;
  readonly runtime: string;
  readonly warm_hit: boolean;
  readonly cold_start_ms: number;
  readonly contained: boolean;
  readonly host_process_intact: boolean;
}

export interface AccountingSyncStateRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly provider: AccountingProvider;
  readonly lens_version: string;
  readonly status: AccountingSyncStateStatus;
  readonly idempotency_key: string;
  readonly audit_checksum: string;
  readonly previous_checksum: string;
  readonly degraded: boolean;
  readonly isolate?: IsolateTelemetry;
  readonly created_at?: string;
  readonly updated_at?: string;
}

export interface AccountingSyncExecuteResponse {
  readonly idempotent_replay: boolean;
  readonly state: AccountingSyncStateRecord;
  readonly cloud_event: AccountingSyncCloudEvent;
}

export interface AccountingSyncHealthzResponse {
  readonly status: 'ok' | 'degraded';
  readonly feature_id: 'R20-F08';
  readonly service: string;
  readonly providers: readonly AccountingProvider[];
  readonly timestamp: string;
}

export interface AccountingSyncStreamFrame {
  readonly sequence: number;
  readonly stage: string;
  readonly status: string;
  readonly elapsed_ms: number;
}

export interface AccountingSyncStreamResponse {
  readonly state_id: string;
  readonly tenant_id: string;
  readonly frames: readonly AccountingSyncStreamFrame[];
}

export interface AccountingSyncTransitionInput {
  readonly target_status: AccountingSyncStateStatus;
  readonly reason?: string;
}

export interface AccountingSyncCloudEvent {
  readonly specversion: '1.0';
  readonly id: string;
  readonly source: '/invoise-rj/r20-f08';
  readonly type: 'com.meridian.r20.accounting_sync_xero_quickbooks_tally.v1';
  readonly subject: string;
  readonly time: string;
  readonly datacontenttype: 'application/json';
  readonly tenantid: string;
  readonly data: Readonly<Record<string, unknown>>;
}

export interface AccountingSyncClientConfig {
  readonly baseUrl: string;
  readonly fetchImpl?: typeof fetch;
  readonly defaultHeaders?: Readonly<Record<string, string>>;
}

export class AccountingSyncApiError extends Error {
  public readonly statusCode: number;
  public readonly responseBody: unknown;

  public constructor(message: string, statusCode: number, responseBody: unknown) {
    super(message);
    this.name = 'AccountingSyncApiError';
    this.statusCode = statusCode;
    this.responseBody = responseBody;
  }
}

export class AccountingSyncXeroQuickbooksTallyClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultHeaders: Readonly<Record<string, string>>;

  public static readonly BASE_PATH = '/api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally';

  public constructor(config: AccountingSyncClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.defaultHeaders = config.defaultHeaders ?? {};
  }

  public async healthz(): Promise<AccountingSyncHealthzResponse> {
    return this.request<AccountingSyncHealthzResponse>('GET', '/healthz');
  }

  public async execute(
    auth: TenantAuthContext,
    idempotencyKey: string,
    input: AccountingSyncExecuteInput,
  ): Promise<AccountingSyncExecuteResponse> {
    return this.request<AccountingSyncExecuteResponse>('POST', '/execute', {
      headers: this.buildAuthHeaders(auth, idempotencyKey),
      body: input,
    });
  }

  public async getState(
    auth: TenantAuthContext,
    stateId: string,
  ): Promise<{ readonly state: AccountingSyncStateRecord }> {
    return this.request<{ readonly state: AccountingSyncStateRecord }>(
      'GET',
      `/${encodeURIComponent(stateId)}`,
      { headers: this.buildAuthHeaders(auth) },
    );
  }

  public async streamProgress(
    auth: TenantAuthContext,
    stateId: string,
  ): Promise<AccountingSyncStreamResponse> {
    return this.request<AccountingSyncStreamResponse>(
      'GET',
      `/${encodeURIComponent(stateId)}/stream`,
      { headers: this.buildAuthHeaders(auth) },
    );
  }

  public async transition(
    auth: TenantAuthContext,
    stateId: string,
    input: AccountingSyncTransitionInput,
  ): Promise<{ readonly state: AccountingSyncStateRecord }> {
    return this.request<{ readonly state: AccountingSyncStateRecord }>(
      'POST',
      `/${encodeURIComponent(stateId)}/transition`,
      {
        headers: this.buildAuthHeaders(auth),
        body: input,
      },
    );
  }

  private buildAuthHeaders(
    auth: TenantAuthContext,
    idempotencyKey?: string,
  ): Record<string, string> {
    const headers: Record<string, string> = {
      'X-Tenant-Id': auth.tenantId,
      'X-Tenant-Scopes': auth.scopes.join(' '),
    };
    if (auth.correlationId) {
      headers['X-Correlation-Id'] = auth.correlationId;
    }
    if (idempotencyKey) {
      headers['Idempotency-Key'] = idempotencyKey;
    }
    return headers;
  }

  private async request<T>(
    method: 'GET' | 'POST',
    path: string,
    options?: {
      readonly headers?: Readonly<Record<string, string>>;
      readonly body?: unknown;
    },
  ): Promise<T> {
    const url = `${this.baseUrl}${AccountingSyncXeroQuickbooksTallyClient.BASE_PATH}${path}`;
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...this.defaultHeaders,
      ...(options?.headers ?? {}),
    };

    const init: RequestInit = { method, headers };
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }

    const response = await this.fetchImpl(url, init);
    const text = await response.text();
    const parsed: unknown = text.length > 0 ? JSON.parse(text) : null;

    if (!response.ok) {
      throw new AccountingSyncApiError(
        `AccountingSync API error (${response.status}) on ${method} ${path}`,
        response.status,
        parsed,
      );
    }

    return parsed as T;
  }
}
