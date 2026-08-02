# DropKey v3.1 — Complete Publish Checklist
# Version: Enterprise Final
# Review: All 16 checkpoints reviewed + 6 improvements added
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🟥 PHASE 1: CORE FIXES (Must Complete First)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🔐 1. Backend Running Check
   [ ] uvicorn start ho raha hai:
       cd backend && uvicorn main:app --host 0.0.0.0 --port 8000
   [ ] http://localhost:8000/health → {"status":"ok"}
   [ ] http://localhost:8000/ready  → {"ready":true}
   [ ] koi import error nahi (requirements.txt installed hai)
   [ ] NODE_ENV=production set hai /etc/dropkey.env mein
   ★ NEW: Startup validation check karo:
       sudo journalctl -u dropkey -n 30 | grep "startup_diagnostics"

🧠 2. Redis Setup
   [ ] Redis running: redis-cli ping → PONG
   [ ] Password set hai (deploy.sh auto-generate karta hai)
   [ ] .env mein REDIS_URL=redis://:PASSWORD@127.0.0.1:6379/0
   [ ] Python se Redis connect: curl localhost:8000/health → backend:"redis"
   [ ] Redis localhost-only bind: grep "bind 127.0.0.1" /etc/redis/redis.conf
   ★ NEW: Redis TLS verify (ElastiCache pe): REDIS_URL rediss:// se start ho

🚫 3. Rate Limiting (CRITICAL)
   [ ] Lua atomic rate limiting active hai (main.py mein _RATE_LIMIT_LUA)
   [ ] Redis connected hai (Lua sirf Redis ke saath kaam karta hai)
   [ ] Test: 6 baar POST /generate-key → 6th pe 429 milna chahiye
       for i in {1..7}; do curl -s -o /dev/null -w "%{http_code}\n" -X POST http://localhost/generate-key; done
   [ ] Multi-instance safe: Redis mein rl:IP:endpoint keys ban rahe hain
       redis-cli keys "rl:*"
   ★ NEW: Fallback test karo — Redis band karo, rate limit still works (in-process)

🔐 4. CORS Security
   [ ] CORS_ORIGINS=* NAHI hai .env mein
   [ ] CORS_ORIGINS=https://yourdomain.com set hai
   [ ] Test: curl -H "Origin: https://evil.com" http://localhost/generate-key
       → Response mein Access-Control-Allow-Origin: https://evil.com NAHI hona chahiye
   [ ] Browser console mein CORS error nahi

🔑 5. Metrics Token Security
   [ ] METRICS_TOKEN auto-generated hai deploy.sh se (openssl rand -hex 32)
   [ ] /etc/dropkey.env mein METRICS_TOKEN= set hai
   [ ] Test without token: curl localhost/metrics → 403
   [ ] Test with token: curl -H "Authorization: Bearer TOKEN" localhost/metrics → 200
   [ ] Dashboard login mein same token use karo: https://yourdomain.com/dashboard
   ★ NEW: /metrics Nginx IP restrict bhi hai (10.0.0.0/8 only) — double protection

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🟧 PHASE 2: INFRA SETUP (Deployment Ready)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🌐 6. Nginx Setup
   [ ] Nginx installed + running: sudo systemctl status nginx
   [ ] dropkey.conf copied: /etc/nginx/sites-available/dropkey
   [ ] Domain placeholder replaced: grep YOUR_DOMAIN /etc/nginx/sites-available/dropkey → empty
   [ ] Rate limit zones exist: cat /etc/nginx/conf.d/dropkey-limits.conf
   [ ] Test: sudo nginx -t → "syntax is ok"
   [ ] http://yourdomain.com → backend se response milta hai
   [ ] Port 8000 directly accessible NAHI hai: curl http://yourdomain.com:8000 → fail
   ★ NEW (ALB deploy): dropkey_alb.conf use karo (no SSL block, real IP from ALB)

🔒 7. HTTPS Setup
   [ ] certbot install: certbot --version
   [ ] SSL cert generate: sudo certbot --nginx -d yourdomain.com
   [ ] https://yourdomain.com → secure padlock
   [ ] http:// → https:// redirect ho raha hai
   [ ] SSL auto-renew check: sudo systemctl status certbot.timer
       Ya cron: sudo crontab -l | grep certbot
   [ ] SSL expiry 90 din se zyada: curl -I https://yourdomain.com | grep -i expire
   ★ NEW (AWS): ACM certificate use karo ALB pe (free, auto-renews)

⚙️ 8. Systemd Service
   [ ] Service file exist: /etc/systemd/system/dropkey.service
   [ ] Auto-start enabled: sudo systemctl is-enabled dropkey → enabled
   [ ] Currently active: sudo systemctl is-active dropkey → active
   [ ] Crash test: sudo kill $(pgrep uvicorn) → 5 sec mein restart ho jaaye
   [ ] Memory limit set: grep MemoryMax /etc/systemd/system/dropkey.service
   [ ] EnvironmentFile path correct: /etc/dropkey.env readable hai
   ★ NEW: After=redis.service set hona chahiye systemd unit mein

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🟨 PHASE 3: SECURITY HARDENING
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🔐 9. Redis Security
   [ ] Password enabled: redis-cli ping → NOAUTH error (without -a flag)
   [ ] Localhost only: ss -tlnp | grep 6379 → 127.0.0.1:6379 ONLY
   [ ] Redis port 6379 firewall se block: sudo ufw status | grep 6379 → blocked
   [ ] Redis password NOT visible in process list: ps aux | grep redis
   [ ] /tmp/dropkey_redis_creds.txt exists with chmod 600
   ★ NEW (AWS): ElastiCache use karo — managed, HA, auto-backup

🚨 10. Metrics Protection (Double Layer)
   [ ] Layer 1 — Nginx IP: /metrics sirf VPC range (10.x, 172.x, 127.0.0.1) se accessible
   [ ] Layer 2 — App token: METRICS_TOKEN Bearer auth required
   [ ] Test public: curl https://yourdomain.com/metrics → 403 (Nginx deny)
   [ ] Test internal: curl -H "Authorization: Bearer TOKEN" http://localhost/metrics → 200
   [ ] /metrics/prometheus bhi protected hai (same METRICS_TOKEN)
   ★ NEW: Dashboard ke andar token store hota hai browser mein sirf — server pe store nahi

🧾 11. Logs Check
   [ ] Application logs: sudo journalctl -u dropkey -f → JSON format dikh raha
   [ ] Log file: tail -f /var/log/dropkey/dropkey.log
   [ ] Audit log: ls /var/log/dropkey/audit/ → security-audit-YYYY-MM-DD.log
   [ ] Log rotation: cat /etc/logrotate.d/dropkey → configured
   [ ] Error capture: sudo journalctl -u dropkey | grep ERROR
   [ ] Startup diagnostics: sudo journalctl -u dropkey | grep startup_diagnostics
   ★ NEW: CloudWatch Logs mein ship karo: /dropkey/application + /dropkey/audit

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🟦 PHASE 4: PRODUCT (User Side)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

👤 12. User Interface
   [ ] https://yourdomain.com → index.html load ho raha hai
   [ ] "Send Files" button kaam karta hai
   [ ] "Receive Files" button kaam karta hai
   [ ] Key generate ho raha hai (12-char key visible)
   [ ] QR code ban raha hai
   [ ] Progress bar dikh raha hai transfer ke time
   [ ] Mobile pe responsive hai
   ★ NEW: Admin dashboard: https://yourdomain.com/dashboard → login page aata hai

🔁 13. Transfer Testing
   [ ] Small file test (< 1MB): PDF ya image bhejo — sha256 ✅ aata hai
   [ ] Medium file (100MB): download poora ho raha hai
   [ ] Large file (1GB+): transfer complete ho raha hai (TTL 2 hours auto-extend)
   [ ] Different networks: sender WiFi, receiver mobile data
   [ ] Reconnect test: transfer ke beech internet band karo → reconnect pe resume
   [ ] Multi-file: 3-4 files ek saath select karo → sab complete
   [ ] Wrong key test: invalid key enter karo → "Key not found" error aana chahiye
   ★ NEW: Chunk retry test: bandwidth throttle karo → chunk retries log mein dikh rahe

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🟩 PHASE 5: FINAL VALIDATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🌍 14. Public Access Test
   [ ] Mobile se open ho raha (4G/5G — WiFi nahi)
   [ ] Different city se test (VPN use karo ya dost se test karao)
   [ ] Browser compatibility: Chrome ✅, Firefox ✅, Safari ✅, Edge ✅
   [ ] HTTPS padlock dikh raha sab browsers mein
   [ ] WebSocket connection working (browser DevTools → Network → WS tab)
   ★ NEW: TURN server test: symmetric NAT ke peeche bhi kaam karta hai?
       Chrome pe: chrome://webrtc-internals/ → ICE candidate types dekho

⚡ 15. Performance
   [ ] Page load < 3 seconds (GTmetrix ya Chrome Lighthouse)
   [ ] Transfer speed reasonable (P2P hai — signaling server pe load nahi)
   [ ] CPU usage on EC2: top → dropkey process 5-10% se zyada nahi idle pe
   [ ] Memory: ps aux | grep uvicorn → RSS < 200MB
   [ ] 5 simultaneous transfers test karo — server stable rehna chahiye
   ★ NEW: Transfer latency P95 dekho: curl .../metrics | grep latency

🧠 16. Edge Cases
   [ ] Disconnect handle: sender band karo → receiver pe "Sender disconnected" message
   [ ] Wrong key: receiver wrong key enter kare → clear error message
   [ ] Expired key: 5 min baad old key use karo → "Key expired" error
   [ ] Chunk retry: jo automatically handle hota hai — log mein confirm karo
   [ ] File type block: .exe file bhejne ki koshish karo → "File type not permitted"
   [ ] Large filename: 200+ character filename test karo → gracefully handle
   ★ NEW: Path traversal test: "../../../etc/passwd" naam se file → rejected
   ★ NEW: Rate limit test: 6 rapid POST /generate-key → 429 aana chahiye

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🔥 BONUS (NEXT LEVEL — Already Implemented ✅)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

✅ Redis Lua atomic rate limiting (main.py)
✅ CloudWatch metrics push (monitoring.py + main.py)
✅ Load balancing ready (deploy_enterprise.sh + nginx/dropkey_alb.conf)
✅ Admin + Monitoring dashboard (frontend/dashboard.html)
✅ Prometheus endpoint (/metrics/prometheus)
✅ Auto Scaling (deploy_enterprise.sh — ASG + CloudWatch alarms)
✅ Security audit log (logger.py — /var/log/dropkey/audit/)
✅ X-Request-ID distributed tracing
✅ Startup validation (NODE_ENV=production check)
✅ Per-chunk SHA-256 integrity + retry
✅ Resume transfers (chunk-level, Redis-backed)
✅ ECDH P-256 + random HKDF salt + AES-GCM 256

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
⚠️ ITEMS MISSING IN ORIGINAL CHECKLIST (Added)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

These were NOT in your original checklist but are critical:

🆕 A. Startup Validation Check
   [ ] NODE_ENV=production set hai → startup pe bad config se SystemExit
   Test: wrong CORS set karo → server refuse kare

🆕 B. Audit Log Shipping (Compliance)
   [ ] /var/log/dropkey/audit/ mein files ban rahi hain
   [ ] AWS S3 (Object Lock) ya CloudWatch Logs pe ship karo
   Required for SOC2/ISO27001/DPDP compliance

🆕 C. Log Format Verification
   [ ] LOG_FORMAT=json set hai (production mein text nahi)
   Test: sudo journalctl -u dropkey -n 5 → pure JSON lines

🆕 D. /ready Probe Check
   [ ] /ready aur /health dono check karo (alag hain)
   /health = process alive? /ready = traffic le sakta hai?

🆕 E. Backup + Rollback
   [ ] deploy.sh timestamped backup banata hai: ls dropkey-v3.bak.*
   [ ] Rollback test: DEPLOY_CHECKLIST.md mein procedure hai

🆕 F. Dashboard Access
   [ ] https://yourdomain.com/dashboard → login form dikh raha
   [ ] METRICS_TOKEN se login → Admin panel open hota hai
   [ ] Monitoring panel → /health + /ready live dikh raha

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📋 QUICK VERIFICATION COMMANDS (Copy-Paste Ready)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# 1. Service status
sudo systemctl status dropkey redis nginx

# 2. Health probes
curl -s http://localhost/health | python3 -m json.tool
curl -s http://localhost/ready  | python3 -m json.tool

# 3. Rate limit test (6th should be 429)
for i in {1..7}; do
  echo -n "Request $i: "
  curl -s -o /dev/null -w "%{http_code}" -X POST http://localhost/generate-key
  echo
done

# 4. CORS test (should NOT return evil.com)
curl -s -I -H "Origin: https://evil.com" http://localhost/generate-key \
  | grep -i "access-control"

# 5. Metrics auth test
curl -s -o /dev/null -w "%{http_code}" http://localhost/metrics
# → should be 403

# 6. Metrics with token
TOKEN=$(grep METRICS_TOKEN /etc/dropkey.env | cut -d= -f2)
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/metrics | python3 -m json.tool

# 7. Redis check
redis-cli -a $(grep REDIS_PASS /etc/dropkey.env | cut -d= -f2) ping

# 8. Logs
sudo journalctl -u dropkey -n 20 --no-pager

# 9. SSL check
curl -I https://yourdomain.com | grep -i "strict-transport\|x-frame\|content-security"

# 10. Audit log
ls -la /var/log/dropkey/audit/
tail -5 /var/log/dropkey/audit/security-audit-$(date +%Y-%m-%d).log 2>/dev/null || echo "No events yet"
