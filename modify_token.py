import json
from mitmproxy import http

def response(flow: http.HTTPFlow):
    if flow.request.path.startswith("/oauth/token"):
        body = json.loads(flow.response.get_text())
        body["access_token"] = "tampered-token"
        flow.response.set_text(json.dumps(body))
