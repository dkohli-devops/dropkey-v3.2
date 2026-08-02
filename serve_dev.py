#!/usr/bin/env python3
"""Local development frontend server — serves frontend/ on port 3000."""
import http.server, socketserver, os

PORT = 3000
DIR  = os.path.join(os.path.dirname(__file__), "frontend")

class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw): super().__init__(*a, directory=DIR, **kw)
    def log_message(self, *a): pass

with socketserver.TCPServer(("", PORT), H) as s:
    print(f"✅ Frontend → http://localhost:{PORT}")
    print(f"   Backend  → http://localhost:8000")
    print(f"   Open two tabs to test sender + receiver.")
    try: s.serve_forever()
    except KeyboardInterrupt: print("\n🛑 Dev server stopped.")
