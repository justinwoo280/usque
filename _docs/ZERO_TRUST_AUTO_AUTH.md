# Zero Trust enrollment JWT automation

Usque now supports obtaining the short-lived Cloudflare Zero Trust enrollment
JWT without copying it from a browser page when an **Access Service Token** is
available.

## Important token distinction

The JWT returned by the Zero Trust `/warp` page is an enrollment assertion. It
is normally valid for roughly one minute and is intended to be exchanged once
at the WARP registration API. It is not an OAuth refresh token. A user SSO JWT
cannot be silently refreshed by Usque after the IdP session expires.

For unattended operation, Cloudflare's supported mechanism is an Access Service
Token. The flow is:

```text
GET https://<team>.cloudflareaccess.com/warp
CF-Access-Client-Id: <service-token-client-id>
CF-Access-Client-Secret: <service-token-client-secret>
          │
          └── 302 Location: com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=<JWT>
```

Usque reads the callback, validates its team/path/JWT expiry, and sends the
JWT immediately to the existing registration API. The JWT is not written to
`config.json`, logs, Android state, or the saved account. The resulting device
`access_token` and MASQUE private key remain in the normal configuration because
they are needed to run the enrolled device.

## CLI

Create a Service Token in Cloudflare Zero Trust and attach it to a Device
Enrollment policy with the **Service Auth** action. Then provide credentials
through the environment:

```sh
export USQUE_ZT_CLIENT_ID='...access'
export USQUE_ZT_CLIENT_SECRET='...'

./usque register \
  --zt-team my-team \
  --accept-tos \
  --config config.json
```

The client secret can instead be read from an owner-only file:

```sh
umask 077
printf '%s' "$CF_ACCESS_CLIENT_SECRET" > /tmp/usque-zt-secret
chmod 600 /tmp/usque-zt-secret

./usque register \
  --zt-team my-team \
  --zt-client-id '...access' \
  --zt-client-secret-file /tmp/usque-zt-secret \
  --accept-tos
```

The saved account contains only the public `zero_trust_team` identifier. It
does not contain either Service Token credential. `--zt-client-secret` is not
provided deliberately, so a secret is not placed in the process argument
list.

For an interactive SSO flow, the existing manual path remains available:

```sh
./usque register --jwt-file /path/to/one-time-enrollment.jwt --accept-tos
```

The file is read once and its contents are not saved. Put only the value after
`token=` in the file; the current CLI path does not parse the complete
`com.cloudflare.warp://` callback URL.

The Service Token path requires `--accept-tos`. This prevents an interactive
TOS prompt from delaying the short-lived JWT after it has been fetched.

## Refresh behavior

`api.ZeroTrustServiceTokenProvider` caches a fetched JWT only until 15 seconds
before its `exp` claim. The next `Token` call obtains a new JWT. `Refresh`
explicitly discards the cache and fetches one immediately. This handles token
expiry while an enrollment request is being prepared. If the registration API
rejects the first assertion with an authentication-style error, `register`
refreshes the assertion once and retries the registration request.

The running MASQUE tunnel does not use this JWT. It authenticates with the
device credentials returned by registration. Re-authenticating an already
registered identity is a separate operation: it requires a new registration
exchange and replacing the device credentials/endpoints, so it must not happen
silently on a tunnel reconnect. A future re-enrollment command can reuse the
same provider without changing the JWT acquisition code.

## Security boundary

- Service Token client secrets are credentials and should be kept in a secret
  manager, environment injected by the supervisor, or an owner-only file.
- The short-lived enrollment JWT is held in memory only and is never logged.
- The provider accepts only an HTTPS `*.cloudflareaccess.com` team domain and
  validates the callback host, `/auth` path, compact JWT shape, and `exp` claim.
- Service Tokens are not refreshed by this code. Their administrator-defined
  expiry/rotation is a separate lifecycle; rotate the client ID/secret in the
  environment or secret file when required.
