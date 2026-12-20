import json
from mitmproxy import http

def response(flow: http.HTTPFlow):
    if flow.request.path.endswith("/token"):
        body = json.loads(flow.response.get_text())
        if "access_token" in body:
            body["access_token"] = "tampered-token"
            flow.response.set_text(json.dumps(body))
