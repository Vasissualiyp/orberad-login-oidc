# For other plugins

The plugin offers the service `login-oidc.jwt`, version 1.0. Ask for `>=1.0,<2`:

```python
jwt = api.services.require("login-oidc.jwt", ">=1.0,<2")
keys = jwt.key_set("https://idp.example.com/jwks", api.store("jwks"))
rules = jwt.Rules(issuer="https://idp.example.com", audiences=("my-client",),
                  algorithms=("RS256",))
claims = jwt.verify(token, keys, rules, now=clock.now())   # raises jwt.JwtError
```

Give the key set a store of its own: it writes the whole document. It refreshes every hour,
fetches again for an unknown `kid` at most once a minute (strangers choose the `kid`), keeps the
old keys when a fetch fails, and refuses every token 24 hours after its last good fetch (`keys`).
`keys.refresh()` is spaced the same way; `keys.status()` describes the cache without key
material. There is no way to give it your own fetch: it always uses the checked https above.

`jwt.parse_jwks(document)` reads a key set you already have. `JwtError.code` is one of `size`,
`format`, `header`, `alg`, `kid`, `key`, `sig`, `payload`, `iss`, `aud`, `exp`, `nbf`, `iat`,
`lifetime`, `typ`, `keys`. A new major version means a change you have to follow.

The key set is kept in the store you give:

```json
{"v": 1, "rev": 7, "url": "https://idp.example.com/jwks", "fetched_at": 1700000000.0,
 "failed_at": null, "keys": []}
```
