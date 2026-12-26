# Observing Camunda 8's OIDC traffic in the Traffic Observer

This is the Part 9 setup: point the mitmproxy bridge at a Camunda 8
self-managed cluster connected to Auth0, and watch every OIDC exchange land
in the same Observer UI you used in Part 8 - with the same labels.

```
                              ┌────────────────────────────┐
   Browser ─────► Camunda 8   │  mitmproxy + bridge addon  │  ────► Auth0
   (Identity, Operate,         │  (explicit HTTP(S) proxy)  │       (tenant)
    Tasklist, Connectors)      └─────────────┬──────────────┘
                                             │ TrafficEntry batches
                                             ▼
                              Traffic Observer (:4000)  ◄── your browser, 2nd tab
```

The components keep talking to Auth0 exactly as before; the proxy is
transparent to them. Every intercepted exchange is classified (browser hop
vs server-to-server via `Sec-Fetch-*` metadata), labelled (`OIDC Discovery`,
`Authorization Redirect`, `Token Exchange`, `JWKS Public Keys`,
`UserInfo Lookup`, `Token Revocation`) and POSTed to the Observer's ingest
endpoint.

## 1. What you need

- Camunda 8 self-managed (Helm chart, 8.9+) configured for **generic OIDC**
  against your Auth0 tenant - follow
  [Connect Camunda to any OIDC provider](https://docs.camunda.io/docs/self-managed/deployment/helm/configure/authentication-and-authorization/generic-oidc-provider/):
  one OIDC client per component (Management Identity, Orchestration Cluster,
  Optimize...), each with its own audience and callback URL.
- mitmproxy (`pip install mitmproxy` or your package manager).
- The Observer from this repo: `go run ./cmd/observer`.

## 2. Auth0 tenant prep (the short version)

In the Auth0 tenant, create a **Web App (confidential client)** per Camunda
component with the callback URLs from the Camunda guide
(`<IDENTITY_URL>/auth/login-callback`, and the component callback paths).
Give each application access to a **custom API** (the audience). Camunda
validates the `aud` claim on every access token - if the audience is wrong
you will see it here first, as a rejected login with the decoded token in the
Observer.

> Camunda requires the `aud` claim on access tokens, including
> machine-to-machine tokens (Connectors use client credentials). Auth0
> includes `aud` for custom APIs - point every application at the API
> identifier, and note the Auth0 **issuer has a trailing slash**.

## 3. Start the Observer and the proxy

```bash
# Terminal 1 - the Observer (leave it open in a browser tab)
go run ./cmd/observer

# Terminal 2 - mitmproxy with the bridge addon
mitmdump -s mitm_observer_bridge.py -p 8888 --set block_global=false

# The addon reads:
#   OBSERVER_INGEST_URL  (default http://127.0.0.1:4000/internal/entries)
#   BRIDGE_HOST_FILTER   (e.g. .eu.auth0.com - capture only your tenant)
```

mitmproxy's CA appears at `~/.mitmproxy/mitmproxy-ca-cert.pem` on first
run. Everything that wants to make HTTPS calls through the proxy must trust
it, because mitmproxy re-signs the intercepted TLS sessions with this CA.

> Lab-only: if your IdP's certificate is *itself* signed by the mitmproxy CA
> (test setups), mitmproxy cannot verify it upstream; add
> `--set ssl_verify_upstream_trusted_ca=~/.mitmproxy/mitmproxy-ca-cert.pem`.
> Against real Auth0 (public CA) you do not need this.

## 4. Point the Camunda components at the proxy

Camunda components are Spring Boot apps. Spring's `RestTemplate`/JVM
networking honours the standard JVM proxy and truststore properties, so no
code changes are needed - set them as environment variables on the pods
(`JAVA_TOOL_OPTIONS` is picked up by every JVM):

```yaml
# values snippet for the affected deployments (identity, operate, tasklist,
# optimize, connectors, zeebe-gateway...)
env:
  - name: JAVA_TOOL_OPTIONS
    value: >-
      -Dhttp.proxyHost=mitmproxy.observability.svc
      -Dhttp.proxyPort=8888
      -Dhttps.proxyHost=mitmproxy.observability.svc
      -Dhttps.proxyPort=8888
      -Dhttp.nonProxyHosts=
      -Djavax.net.ssl.trustStore=/opt/camunda/truststore/cacerts-plus-mitmproxy.p12
      -Djavax.net.ssl.trustStorePassword=changeit
      -Djavax.net.ssl.trustStoreType=PKCS12
```

Three gotchas that cost people hours - all verified the hard way:

1. **`http.nonProxyHosts` defaults to `localhost|127.0.0.1|...`** and would
   make the JVM bypass the proxy. If Auth0 (or an internal IdP) resolves to
   something in that list, clear it explicitly as above.
2. **`javax.net.ssl.trustStore` *replaces* the default `cacerts`** - do not
   point it at a keystore containing only the mitmproxy CA, or every other
   TLS connection in the pod breaks. Build a combined truststore: copy the
   JVM's `cacerts`, append the mitmproxy CA with `keytool`:

   ```bash
   keytool -importkeystore -srckeystore "$JAVA_HOME/lib/security/cacerts" \
     -srcstorepass changeit -srcstoretype JKS \
     -destkeystore cacerts-plus-mitmproxy.p12 -deststorepass changeit -deststoretype PKCS12
   keytool -importcert -alias mitmproxyca -file mitmproxy-ca-cert.pem \
     -keystore cacerts-plus-mitmproxy.p12 -storetype PKCS12 -storepass changeit -noprompt
   ```

   Ship that file via a ConfigMap/secret volume (or bake it into a derived
   image) - the `value:` above assumes `/opt/camunda/truststore/`.
3. **The issuer URL must be identical from browsers and pods** - Camunda's
   generic OIDC does not support split-horizon DNS, and Auth0's issuer ends
   with a trailing slash. Both issues surface immediately in the Observer
   as failed `OIDC Discovery` hops.

## 5. What you should see

Walk a login: browser -> Identity -> Auth0 -> back. In the Observer:

| # | Channel | Flow | Label | What it is |
|---|---|---|---|---|
| 1 | backchannel | Component → IdP | OIDC Discovery | first component to fetch `/.well-known/openid-configuration` |
| 2 | frontchannel | Browser ↔ IdP | Authorization Redirect | the browser's `/authorize` hop (state, **nonce** and PKCE params visible in the URL) |
| 3 | backchannel | Component → IdP | Token Exchange | the component's `POST /token` with `client_secret` (and PKCE verifier) |
| 4 | backchannel | Component → IdP | JWKS Public Keys | fetched to validate the ID token signature |
| 5 | backchannel | Component → IdP | UserInfo Lookup | profile claims for the session |
| 6 | backchannel | Component → IdP | Token Revocation | on logout (watch Auth0's revocation audience dance) |

The browser's login page and consent hops (browser ↔ IdP) appear too, if the
*user's* browser also uses the proxy - configure the system proxy or run the
browser through it. Those hops are invisible to any client-side recorder;
this is the only vantage point that sees the whole dance.

Then repeat with a Connector's machine-to-machine call (client credentials):
you get a bare `Token Exchange` and the API call carrying the M2M token -
Parts 1-7 on one screen, at enterprise scale.

## 6. Validated at which layer (be honest in the post)

- **Validated end-to-end in CI**: a real Spring Boot app (Spring Security
  OAuth2 client - the same client stack Camunda's components build on)
  performing a full authorization-code login against an Auth0-shaped HTTPS
  IdP, JVM proxy properties + combined truststore, mitmproxy TLS
  interception, bridge classification, Observer display. Every hop in the
  table above was produced by this test.
- **Not re-tested here**: the Camunda Helm wiring itself (pod env vars,
  truststore volume) - the values follow Camunda's documented generic-OIDC
  guide; verify in your cluster before relying on them for the blog
  screenshots.

## 7. Teardown notes

Everything above is passive observation: no Camunda or Auth0 configuration
changes beyond the proxy env. Remove the `JAVA_TOOL_OPTIONS` entries and
the truststore volume, and the cluster returns to its previous behaviour -
the mitmproxy CA never leaves your observability namespace.
