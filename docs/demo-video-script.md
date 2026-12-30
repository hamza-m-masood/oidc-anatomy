# Demo video script — OIDC Anatomy in 75 seconds

A tight screen recording for a YouTube Short, README clip, or LinkedIn post.
The README GIF (`assets/demo.gif`) is a condensed storyboard of the same flow.

## Setup before recording

```bash
make demo        # fake IdP :5555 | client :3000 | observer :4000 | API :8080
```

Open two browser windows side by side (or use a split screen):

- **Left:** `http://localhost:3000` (the OIDC client)
- **Right:** `http://localhost:4000` (the Traffic Observer)

Use a clean browser profile or clear cookies so the landing page is visible at
the start. Keep the viewport wide enough that the observer sidebar and detail
panel are both visible.

## Storyboard

| Time | On screen | Voice-over / caption |
|---|---|---|
| 0:00–0:08 | Landing page: mascot, **OIDC Anatomy**, sign-in button, flow options. Hover over **PKCE** and **Break state**. | “This is OIDC Anatomy — a local Go workbench that shows every HTTP hop of an OIDC login. PKCE is on by default, and the flow options let you modify or deliberately break the flow.” |
| 0:08–0:16 | Click **Sign in with OIDC**. The browser bounces through the fake IdP and lands on `/user` with “Hello, Ada Lovelace”. | “Sign in through the authorization-code flow. The browser only gets a signed session cookie — tokens stay in the server-side vault.” |
| 0:16–0:22 | Switch to the observer window. The timeline fills in: `Browser → Client` (ochre), `Authorization Server → Browser → Client` for `/callback`, `Client → OIDC Provider`, `Client → Protected Resource`, `Protected Resource → OIDC Provider` (blue). | “The observer captures both channels. The sidebar colour tells you frontchannel or backchannel; every row names the full path — including the authorization server's redirect through the browser for `/callback`.” |
| 0:22–0:36 | Click the **POST /token — Token Exchange (PKCE)** row. Point at the **What to notice** card, then scroll to the request form body (`code_verifier`, `client_secret`) and the JSON response. | “The token exchange runs backchannel. The What to notice panel calls out the one-time code, the PKCE verifier, client authentication, and that the access token is for the API while the ID token is for the client.” |
| 0:36–0:46 | Click the **GET /api/private-scoped** row (or a 401 row from the lab). Point at the resource calls and their notes. | “The protected API validates that access token against the provider's JWKS. A 401 means the token was missing or invalid; a 403 means it was valid but lacked the required scope.” |
| 0:46–0:56 | Show **Copy URL / Copy cURL / Download JSON** and the **Redact secrets** toggle; briefly open **Export JSON**. | “Exports are redacted by default, so you can paste a trace into a blog post or issue without leaking tokens.” |
| 0:56–1:10 | Open `http://localhost:3000` and choose **Break state**. Land on the 400 error page with the expected-vs-received state table. Repeat briefly with **Break nonce** (or cut straight to the nonce error page). | “Break the flow on purpose: the callback error page shows the expected value beside what actually came back, so you can see exactly why state and nonce checks exist.” |
| 1:10–1:15 | Back on the landing page / observer overview. End card: `make demo` and `github.com/hamza-m-masood/oidc-anatomy`. | “Clone it, run make demo, and watch the whole OAuth dance in about a minute.” |

## Recording tips

- Record at 1080p (or 1200px wide) and crop the browser chrome so the captions
  remain readable on a phone.
- Keep the pointer movements slow and deliberate; for a Short, add captions
  matching the voice-over column above.
- The fake IdP auto-approves, so no login typing is needed.
- If you include the API lab, the 401 demo is `GET /api/private` with **no
  token** in the API & Attack Lab (`/lab`).
- The recorded README GIF uses these exact screens and captions; regenerate it
  from a fresh `make demo` run if the UI changes significantly.
