# DropKey Grafana Dashboard

## Quick Import

1. Grafana UI → **Dashboards → Import**
2. Upload `dropkey_dashboard.json` (ya JSON paste karo)
3. Datasource dropdown mein apna Prometheus select karo
4. **Import** click karo

Done. Dashboard turant live ho jaata hai.

---

## Prerequisite — Prometheus Scraping Setup

`prometheus.yml` mein ye scrape config add karo:

```yaml
scrape_configs:
  - job_name: dropkey
    scrape_interval: 15s
    metrics_path: /metrics/prometheus
    scheme: http
    static_configs:
      - targets:
          - localhost:8000    # ya apna server IP:port
    # Agar METRICS_TOKEN set hai:
    authorization:
      type: Bearer
      credentials: YOUR_METRICS_TOKEN_HERE
```

Prometheus restart karo. Check karo:
```bash
curl http://localhost:9090/api/v1/targets
# dropkey job "UP" hona chahiye
```

---

## Dashboard Panels

| Panel | Query | Alert recommended? |
|-------|-------|--------------------|
| Active Sessions | `dropkey_active_sessions` | Yes — spike > 500 |
| Transfers (1h) | `increase(dropkey_transfer_success_total[1h])` | No |
| Failures (1h) | `increase(dropkey_transfer_failure_total[1h])` | Yes — > 10/hr |
| Chunk Retries (1h) | `increase(dropkey_chunk_retry_total[1h])` | Yes — > 50/hr |
| Server Uptime | `dropkey_uptime_seconds` | Yes — sudden drop |
| Transfer Latency p50/p95/p99 | `dropkey_transfer_latency_ms{quantile="0.5/0.95/0.99"}` | Yes — p95 > 60s |

---

## Grafana Alert Rules (recommended)

Grafana mein ye alerts banao (Alerting → Alert Rules → New):

**Alert 1 — High failure rate:**
```
WHEN increase(dropkey_transfer_failure_total[5m]) > 5
FOR 2m
SEVERITY: warning
MESSAGE: DropKey transfer failure rate spike detected
```

**Alert 2 — Session spike:**
```
WHEN dropkey_active_sessions > 500
FOR 1m
SEVERITY: warning
MESSAGE: Active sessions above threshold
```

**Alert 3 — Server restart detected:**
```
WHEN resets(dropkey_uptime_seconds[5m]) > 0
FOR 0m
SEVERITY: critical
MESSAGE: DropKey server restarted
```

---

## Folder Structure

```
grafana/
  dropkey_dashboard.json   ← ye file — Grafana mein import karo
  README.md                ← ye file
```

---

## Variables

Dashboard mein ek variable hai: `DS_PROMETHEUS` — import ke time Prometheus datasource select karo, baaki sab auto-populate hoga.

Dashboard `refresh: 30s` pe set hai — production mein ye theek hai.
