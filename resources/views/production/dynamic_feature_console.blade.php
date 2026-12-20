<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Invoise RJ — Production Feature Console</title>
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
        .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; background: #0ea5e9; color: #0f172a; font-weight: 700; }
        .state { margin-top: 8px; padding: 8px; border-radius: 6px; font-size: 13px; background: #0f172a; }
        textarea, input { width: 100%; box-sizing: border-box; background: #0f172a; color: #e2e8f0; border: 1px solid #475569; border-radius: 6px; padding: 8px; margin: 6px 0; font-family: monospace; }
        button { background: #38bdf8; color: #0f172a; border: none; border-radius: 6px; padding: 8px 14px; font-weight: 700; cursor: pointer; margin-right: 6px; }
        button.secondary { background: #475569; color: #e2e8f0; }
        pre { overflow-x: auto; max-height: 220px; background: #020617; padding: 10px; border-radius: 6px; font-size: 12px; }
    </style>
</head>
<body>
    <h1>Invoise RJ — Production Feature Console ({{ count($features) }} Active Features)</h1>
    <div>
        <label for="api-token">Bearer API Token (verified via DB SHA-256 lookup):</label>
        <input id="api-token" type="password" placeholder="Paste API key token..." autocomplete="off">
    </div>
    @if (empty($features))
        <div class="state" data-state="empty">No isolated feature manifests registered in config/prod_features yet.</div>
    @else
        <div class="grid">
            @foreach ($features as $feature)
                <div class="card" data-feature-id="{{ $feature['id'] }}">
                    <span class="badge">{{ $feature['id'] }}</span>
                    <h3>{{ $feature['name'] }}</h3>
                    <small>Endpoint: <code>{{ $feature['endpoint'] }}</code> | Alias: <code>{{ $feature['alias'] ?? '' }}</code></small>
                    <textarea id="payload-{{ $feature['id'] }}" rows="5">{{ json_encode($feature['samplePayload'] ?? [], JSON_PRETTY_PRINT) }}</textarea>
                    <div>
                        <button type="button" onclick="runFeature('{{ $feature['id'] }}', '{{ $feature['endpoint'] }}', 'POST')">Execute</button>
                        <button type="button" class="secondary" onclick="runFeature('{{ $feature['id'] }}', '{{ $feature['endpoint'] }}', 'GET')">List Records</button>
                    </div>
                    <div id="status-{{ $feature['id'] }}" class="state" data-state="idle">Ready (idle)</div>
                    <pre id="output-{{ $feature['id'] }}">Awaiting request...</pre>
                </div>
            @endforeach
        </div>
    @endif
    <script>
        async function runFeature(featureId, endpoint, method) {
            const statusEl = document.getElementById('status-' + featureId);
            const outputEl = document.getElementById('output-' + featureId);
            const token = (document.getElementById('api-token').value || '').trim();
            statusEl.dataset.state = 'loading';
            statusEl.textContent = 'Loading...';
            try {
                const headers = { 'Accept': 'application/json', 'Content-Type': 'application/json' };
                if (token) headers['Authorization'] = 'Bearer ' + token;
                if (method === 'POST') headers['Idempotency-Key'] = featureId + '-' + Date.now();
                const opts = { method, headers };
                if (method === 'POST') opts.body = document.getElementById('payload-' + featureId).value;
                const resp = await fetch(endpoint, opts);
                const data = await resp.json().catch(() => ({ status: resp.status }));
                statusEl.dataset.state = resp.ok ? (data.degraded_fallback_used ? 'degraded' : 'success') : 'error';
                statusEl.textContent = resp.ok ? ('HTTP ' + resp.status + ' (' + statusEl.dataset.state + ')') : ('Error HTTP ' + resp.status);
                outputEl.textContent = JSON.stringify(data, null, 2);
            } catch (err) {
                statusEl.dataset.state = 'error';
                statusEl.textContent = 'Network Error';
                outputEl.textContent = String(err);
            }
        }
    </script>
</body>
</html>
