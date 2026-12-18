/**
 * Invoise RJ - R20-F16 Frozen v1.0 OpenAPI/gRPC Typed Client SDK
 *
 * Strictly typed TypeScript client for /api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks
 * enforcing Core-Unique (internal.core.v1) frozen v1.0 contract compatibility,
 * SES-1 tenant RBAC headers, and Idempotency-Key propagation.
 */

export type FrozenContractId = 'Core-Unique';
export type FrozenContractSchema = 'internal.core.v1';
export type FrozenSdkLanguage = 'typescript' | 'python' | 'go' | 'php';

export interface FrozenTenantContext {
  readonly tenantId: string;
  readonly scopes: readonly string[];
  readonly correlationId?: string;
}

export interface IssueApiKeyGrantInput {
  readonly client_name: string;
  readonly scopes: readonly string[];
  readonly ttl_seconds?: number;
  readonly target_sdks?: readonly FrozenSdkLanguage[];
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface ApiKeyGrantRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly client_name: string;
  readonly key_prefix: string;
  readonly scopes: readonly string[];
  readonly status: 'active' | 'revoked' | 'expired';
  readonly frozen_version: '1.0.0';
  readonly contract_fingerprint: string;
  readonly audit_checksum: string;
  readonly previous_checksum: string;
  readonly expires_at: string;
  readonly created_at?: string;
}

export interface FrozenGatewayCloudEvent {
  readonly specversion: '1.0';
  readonly id: string;
  readonly source: '/invoise-rj/r20-f16';
  readonly type: 'com.meridian.r20.frozen_v1_0_openapi_grpc_typed_client_sdks.v1';
  readonly subject: string;
  readonly dataschema: FrozenContractSchema;
  readonly contractid: FrozenContractId;
  readonly tenantid: string;
  readonly time: string;
  readonly data: Readonly<Record<string, unknown>>;
}

export interface IssueApiKeyGrantResponse {
  readonly idempotent_replay: boolean;
  readonly grant: ApiKeyGrantRecord;
  readonly plain_api_key?: string;
  readonly auth_validation_ms: number;
  readonly sla_met: boolean;
  readonly cloud_event: FrozenGatewayCloudEvent;
}

export interface FrozenGatewayHealthzResponse {
  readonly status: 'ok' | 'degraded';
  readonly service: string;
  readonly feature_id: 'R20-F16';
  readonly frozen_version: '1.0.0';
  readonly contract: Readonly<Record<string, unknown>>;
  readonly adapter: Readonly<Record<string, unknown>>;
  readonly sdk_manifest: Readonly<Record<string, unknown>>;
  readonly sla: Readonly<Record<string, unknown>>;
  readonly timestamp: string;
}

export interface InvoiseRjV1ClientConfig {
  readonly baseUrl: string;
  readonly fetchImpl?: typeof fetch;
  readonly defaultHeaders?: Readonly<Record<string, string>>;
}

export class FrozenSdkGatewayApiError extends Error {
  public readonly statusCode: number;
  public readonly responseBody: unknown;

  public constructor(message: string, statusCode: number, responseBody: unknown) {
    super(message);
    this.name = 'FrozenSdkGatewayApiError';
    this.statusCode = statusCode;
    this.responseBody = responseBody;
  }
}

export class InvoiseRjV1Client {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultHeaders: Readonly<Record<string, string>>;

  public static readonly FROZEN_VERSION = '1.0.0' as const;
  public static readonly CONTRACT_SCHEMA: FrozenContractSchema = 'internal.core.v1';
  public static readonly BASE_PATH = '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks';

  public constructor(config: InvoiseRjV1ClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.defaultHeaders = config.defaultHeaders ?? {};
  }

  public async healthz(): Promise<FrozenGatewayHealthzResponse> {
    return this.request<FrozenGatewayHealthzResponse>('GET', '/healthz');
  }

  public async issueApiKeyGrant(
    auth: FrozenTenantContext,
    idempotencyKey: string,
    input: IssueApiKeyGrantInput,
  ): Promise<IssueApiKeyGrantResponse> {
    return this.request<IssueApiKeyGrantResponse>('POST', '/grants', {
      headers: this.buildAuthHeaders(auth, idempotencyKey),
      body: input,
    });
  }

  public async getApiKeyGrant(
    auth: FrozenTenantContext,
    grantId: string,
  ): Promise<{ readonly grant: ApiKeyGrantRecord }> {
    return this.request<{ readonly grant: ApiKeyGrantRecord }>(
      'GET',
      `/${encodeURIComponent(grantId)}`,
      { headers: this.buildAuthHeaders(auth) },
    );
  }

  private buildAuthHeaders(
    auth: FrozenTenantContext,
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
    const url = `${this.baseUrl}${InvoiseRjV1Client.BASE_PATH}${path}`;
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
      throw new FrozenSdkGatewayApiError(
        `Frozen v1.0 Gateway API error (${response.status}) on ${method} ${path}`,
        response.status,
        parsed,
      );
    }

    return parsed as T;
  }
}
