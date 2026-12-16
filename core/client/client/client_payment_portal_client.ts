/**
 * Zero-dependency TypeScript SDK for Feature R20-F05: Client Self-Service Payment Portals.
 *
 * Base URI: /api/v2/invoise_rj/client-self-service-payment-portals
 * CloudEvents v1.0 Type: com.meridian.r20.client_self_service_payment_portals.v1
 * CloudEvents Source: /invoise_rj/core/client/r20-f05
 */

export const PORTAL_BASE_URI = '/api/v2/invoise_rj/client-self-service-payment-portals' as const;
export const PORTAL_SCHEMA_VERSION = 'internal.core.v1' as const;
export const PORTAL_CLOUDEVENT_TYPE = 'com.meridian.r20.client_self_service_payment_portals.v1' as const;
export const PORTAL_CLOUDEVENT_SOURCE = '/invoise_rj/core/client/r20-f05' as const;

export type PortalSchemaVersion = typeof PORTAL_SCHEMA_VERSION;
export type PortalActorRole = 'portal_operator' | 'viewer';
export type PortalTargetStatus =
  | 'PAYMENT_INITIATED'
  | 'SETTLED'
  | 'REVOKED'
  | 'CANCELLED'
  | (string & {});

export interface PortalErrorEnvelope {
  code?: string;
  message?: string;
  retryable?: boolean;
  details?: Record<string, unknown> | unknown[] | null;
  [key: string]: unknown;
}

export interface PortalExecuteRequest {
  schema_version: PortalSchemaVersion;
  portal_session_id: string;
  invoice_id: string;
  client_id: string;
  amount: number;
  currency: string;
  payment_method: string;
  rules?: Record<string, unknown> | unknown[] | null;
  digest_sha256?: string | null;
  ed25519_signature?: string | null;
  ed25519_public_key?: string | null;
  metadata?: Record<string, unknown> | null;
}

export interface PortalTransitionRequest {
  schema_version: PortalSchemaVersion;
  target_status: PortalTargetStatus;
  expected_version: number;
  reason?: string | null;
}

export interface PortalExecutionEnvelope<TData = Record<string, unknown> | null> {
  schema_version: string;
  feature_id: string;
  canonical_owner: string;
  execution_id: string;
  tenant_id: string;
  idempotency_key: string | null;
  status: string;
  version: number;
  previous_checksum: string | null;
  audit_checksum: string;
  correlation_id: string | null;
  zed_token: string | null;
  degraded_fallback_used: boolean;
  replayed: boolean;
  error_envelope: PortalErrorEnvelope | null;
  provider_unavailable: boolean;
  data: TData;
}

export interface PortalHealthzResponse {
  status: string;
  schema_version?: string;
  feature_id?: string;
  canonical_owner?: string;
  healthy?: boolean;
  timestamp?: string;
  [key: string]: unknown;
}

export interface CloudEventV1<TData = PortalExecutionEnvelope> {
  specversion: '1.0';
  id: string;
  source: typeof PORTAL_CLOUDEVENT_SOURCE | string;
  type: typeof PORTAL_CLOUDEVENT_TYPE | string;
  schemaversion: PortalSchemaVersion | string;
  datacontenttype?: string;
  subject?: string | null;
  time?: string;
  tenantid?: string | null;
  correlationid?: string | null;
  idempotencykey?: string | null;
  zedtoken?: string | null;
  data: TData;
}

export interface PortalStreamEvent<TData = PortalExecutionEnvelope> {
  event: string;
  id: string | null;
  raw: string;
  cloudEvent: CloudEventV1<TData> | null;
}

export interface PortalApiResult<T> {
  status: number;
  ok: boolean;
  headers: Headers;
  body: T;
}

export interface ClientPaymentPortalClientConfig {
  baseUrl: string;
  tenantId: string;
  defaultWriteRole?: PortalActorRole;
  defaultReadRole?: PortalActorRole;
  defaultHeaders?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export interface PortalRequestOptions {
  tenantId?: string;
  correlationId?: string;
  zedToken?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface PortalWriteOptions extends PortalRequestOptions {
  idempotencyKey?: string;
  actorRole?: PortalActorRole;
}

export interface PortalReadOptions extends PortalRequestOptions {
  actorRole?: PortalActorRole;
}

export interface PortalStreamOptions extends PortalReadOptions {
  lastEventId?: string;
}

export class ClientPaymentPortalError extends Error {
  public readonly status: number;
  public readonly body: unknown;
  public readonly headers: Headers;

  constructor(message: string, status: number, body: unknown, headers: Headers) {
    super(message);
    this.name = 'ClientPaymentPortalError';
    this.status = status;
    this.body = body;
    this.headers = headers;
  }
}

export class ClientPaymentPortalClient {
  private readonly baseUrl: string;
  private readonly tenantId: string;
  private readonly defaultWriteRole: PortalActorRole;
  private readonly defaultReadRole: PortalActorRole;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof fetch;

  constructor(config: ClientPaymentPortalClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.tenantId = config.tenantId;
    this.defaultWriteRole = config.defaultWriteRole ?? 'portal_operator';
    this.defaultReadRole = config.defaultReadRole ?? 'viewer';
    this.defaultHeaders = { ...(config.defaultHeaders ?? {}) };
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public async healthz(options: PortalRequestOptions = {}): Promise<PortalApiResult<PortalHealthzResponse>> {
    const url = `${this.baseUrl}${PORTAL_BASE_URI}/healthz`;
    const headers = this.buildBaseHeaders(options, undefined, 'application/json');
    const response = await this.fetchImpl(url, {
      method: 'GET',
      headers,
      signal: options.signal,
    });

    return this.parseJsonResult<PortalHealthzResponse>(response);
  }

  public async execute(
    payload: PortalExecuteRequest,
    options: PortalWriteOptions = {},
  ): Promise<PortalApiResult<PortalExecutionEnvelope>> {
    const url = `${this.baseUrl}${PORTAL_BASE_URI}`;
    const headers = this.buildTenantHeaders(
      options,
      options.actorRole ?? this.defaultWriteRole,
      options.idempotencyKey,
      'application/json',
    );
    headers.set('Content-Type', 'application/json');

    const response = await this.fetchImpl(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: options.signal,
    });

    return this.parseJsonResult<PortalExecutionEnvelope>(response);
  }

  public async show(
    executionId: string,
    options: PortalReadOptions = {},
  ): Promise<PortalApiResult<PortalExecutionEnvelope>> {
    const url = `${this.baseUrl}${PORTAL_BASE_URI}/${encodeURIComponent(executionId)}`;
    const headers = this.buildTenantHeaders(
      options,
      options.actorRole ?? this.defaultReadRole,
      undefined,
      'application/json',
    );

    const response = await this.fetchImpl(url, {
      method: 'GET',
      headers,
      signal: options.signal,
    });

    return this.parseJsonResult<PortalExecutionEnvelope>(response);
  }

  public async transition(
    executionId: string,
    payload: PortalTransitionRequest,
    options: PortalWriteOptions = {},
  ): Promise<PortalApiResult<PortalExecutionEnvelope>> {
    const url = `${this.baseUrl}${PORTAL_BASE_URI}/${encodeURIComponent(executionId)}/transition`;
    const headers = this.buildTenantHeaders(
      options,
      options.actorRole ?? this.defaultWriteRole,
      options.idempotencyKey,
      'application/json',
    );
    headers.set('Content-Type', 'application/json');

    const response = await this.fetchImpl(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: options.signal,
    });

    return this.parseJsonResult<PortalExecutionEnvelope>(response);
  }

  public async *stream(
    executionId: string,
    options: PortalStreamOptions = {},
  ): AsyncGenerator<PortalStreamEvent, void, unknown> {
    const url = `${this.baseUrl}${PORTAL_BASE_URI}/${encodeURIComponent(executionId)}/stream`;
    const headers = this.buildTenantHeaders(
      options,
      options.actorRole ?? this.defaultReadRole,
      undefined,
      'text/event-stream',
    );
    if (options.lastEventId) {
      headers.set('Last-Event-ID', options.lastEventId);
    }

    const response = await this.fetchImpl(url, {
      method: 'GET',
      headers,
      signal: options.signal,
    });

    if (!response.ok) {
      const errorBody = await this.safeReadErrorBody(response);
      throw new ClientPaymentPortalError(
        `Stream request failed with HTTP ${response.status}`,
        response.status,
        errorBody,
        response.headers,
      );
    }

    if (!response.body) {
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
        buffer += decoder.decode(value, { stream: true });

        let boundary = this.findSseFrameBoundary(buffer);
        while (boundary !== null) {
          const frame = buffer.slice(0, boundary.index);
          buffer = buffer.slice(boundary.index + boundary.length);
          const parsed = this.parseSseFrame(frame);
          if (parsed !== null) {
            yield parsed;
          }
          boundary = this.findSseFrameBoundary(buffer);
        }
      }

      buffer += decoder.decode();
      if (buffer.trim().length > 0) {
        const parsed = this.parseSseFrame(buffer);
        if (parsed !== null) {
          yield parsed;
        }
      }
    } finally {
      reader.releaseLock();
    }
  }

  private buildBaseHeaders(
    options: PortalRequestOptions,
    idempotencyKey?: string,
    accept = 'application/json',
  ): Headers {
    const headers = new Headers(this.defaultHeaders);
    headers.set('Accept', accept);

    if (options.correlationId) {
      headers.set('X-Correlation-Id', options.correlationId);
    }
    if (options.zedToken) {
      headers.set('X-Zed-Token', options.zedToken);
    }
    if (idempotencyKey) {
      headers.set('Idempotency-Key', idempotencyKey);
    }
    if (options.headers) {
      for (const [key, value] of Object.entries(options.headers)) {
        headers.set(key, value);
      }
    }

    return headers;
  }

  private buildTenantHeaders(
    options: PortalRequestOptions,
    actorRole: PortalActorRole,
    idempotencyKey?: string,
    accept = 'application/json',
  ): Headers {
    const headers = this.buildBaseHeaders(options, idempotencyKey, accept);
    headers.set('X-Tenant-Id', options.tenantId ?? this.tenantId);
    headers.set('X-Actor-Role', actorRole);
    return headers;
  }

  private async parseJsonResult<T>(response: Response): Promise<PortalApiResult<T>> {
    const text = await response.text();
    let parsed: unknown = null;

    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    if (!response.ok) {
      throw new ClientPaymentPortalError(
        `Client Payment Portal API request failed with HTTP ${response.status}`,
        response.status,
        parsed,
        response.headers,
      );
    }

    return {
      status: response.status,
      ok: response.ok,
      headers: response.headers,
      body: parsed as T,
    };
  }

  private async safeReadErrorBody(response: Response): Promise<unknown> {
    const text = await response.text();
    if (text.length === 0) {
      return null;
    }
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  private findSseFrameBoundary(input: string): { index: number; length: number } | null {
    const lfIndex = input.indexOf('\n\n');
    const crlfIndex = input.indexOf('\r\n\r\n');

    if (lfIndex === -1 && crlfIndex === -1) {
      return null;
    }
    if (lfIndex !== -1 && (crlfIndex === -1 || lfIndex < crlfIndex)) {
      return { index: lfIndex, length: 2 };
    }
    return { index: crlfIndex, length: 4 };
  }

  private parseSseFrame(frame: string): PortalStreamEvent | null {
    const lines = frame.split(/\r?\n/);
    let eventName = 'message';
    let eventId: string | null = null;
    const dataLines: string[] = [];

    for (const line of lines) {
      if (line.length === 0 || line.startsWith(':')) {
        continue;
      }
      const colonIdx = line.indexOf(':');
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
      if (value.startsWith(' ')) {
        value = value.slice(1);
      }

      if (field === 'event') {
        eventName = value;
      } else if (field === 'id') {
        eventId = value;
      } else if (field === 'data') {
        dataLines.push(value);
      }
    }

    if (dataLines.length === 0) {
      return null;
    }

    const raw = dataLines.join('\n');
    let cloudEvent: CloudEventV1 | null = null;
    try {
      const candidate = JSON.parse(raw) as Partial<CloudEventV1>;
      if (candidate && candidate.specversion === '1.0' && typeof candidate.type === 'string') {
        cloudEvent = candidate as CloudEventV1;
      }
    } catch {
      cloudEvent = null;
    }

    return {
      event: eventName,
      id: eventId,
      raw,
      cloudEvent,
    };
  }
}
