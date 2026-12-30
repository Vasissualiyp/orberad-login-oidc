# orberad-login-oidc

<img src="docs/orberad.svg" align="right" width="72" alt="The logo of Orberad">

Sign in to the web page of [Orberad](https://github.com/Vasissualiyp/orberad) with your own OpenID Connect provider, such as
Authelia, Authentik or Keycloak. Only the identities you list on the host get in.

<img src="docs/screenshots/sign-in.png" width="660" alt="The login page with the button Continue with Single sign-on and, below it, pairing with a code from the host">

## What it does

- Adds the button **Continue with Single sign-on** to the login page (you can rename it).
- Sends the browser to your provider (authorization code with PKCE, state and nonce) and checks the
  ID token that comes back.
- Lets in the identities you have listed, and nobody else.
- Leaves the other ways in alone: pairing with `orberad web pair` and the other sign-in methods keep
  working whatever happens to the provider.
- Offers its token check to other plugins ([orberad-login-cloudflare](https://github.com/Vasissualiyp/orberad-login-cloudflare) uses it).

## What you need

- [Orberad](https://github.com/Vasissualiyp/orberad) with plugin interface 1.13 or newer (below 2).
- An OpenID Connect provider that you control.
- `web.public_url` set to the address you open the server at. It must be https (or localhost).
  Sign-in works at that address only.
- A server that reaches the provider directly over https. HTTP proxies are not used.

No other plugin is needed. To open the server from another device, set that up first:
[deploying Orberad](https://github.com/Vasissualiyp/orberad/blob/main/docs/deploy/README.md).

## Install

1. [Install Orberad](https://github.com/Vasissualiyp/orberad#install).
2. Add the plugin:

   ```sh
   orberad plugin add https://github.com/Vasissualiyp/orberad-login-oidc
   ```

3. At your provider, register a confidential client with the redirect URI
   `https://agents.example.com/login/login-oidc/callback` (your own address), the authorization
   code flow and PKCE with S256.
4. Put the client secret into a file that only you can read (`chmod 600`), and add to
   `config.toml`:

   ```toml
   [web]
   public_url = "https://agents.example.com"

   [plugins.login-oidc]
   issuer = "https://idp.example.com"          # Keycloak: https://idp.example.com/realms/home
   client_id = "orberad"
   client_secret_file = "/home/alice/secrets/oidc-client-secret"
   scopes = ["openid", "profile", "email"]     # profile and email only give a readable label
   ```

   Authentik's issuer ends in `/application/o/<application>/`, with the slash.
5. Restart the server: `orberad web restart`.
6. Check it: `orberad login-oidc check` shows each step as ok, warn or fail, with its fix. When all is
   set up, and after you listed yourself, it prints:

   ```
   ok    config      the settings are valid
   ok    public_url  redirect URI to register: https://agents.example.com/login/login-oidc/callback
   ok    discovery   the provider answers
   ok    fit         the provider offers what is configured
   ok    keys        1 usable keys
   ok    identity    an identity is listed
   ok    max_age     nothing to say
   ```

### From a checkout

Name the folder in the config file in place of `orberad plugin add`, then restart the server:

```toml
[plugins]
paths = ["~/src/orberad-login-oidc"]
```

### Update, switch off, remove

```sh
orberad plugin update login-oidc      # for a plugin added from git
orberad plugin disable login-oidc     # `orberad plugin enable login-oidc` turns it on again
orberad plugin remove login-oidc      # keeps your settings; --purge deletes its stored data too
orberad web restart                    # after any of these
```

A checkout named in `[plugins] paths` is updated with `git pull` and removed by taking it out of the
file. More: [plugins in Orberad](https://github.com/Vasissualiyp/orberad/blob/main/docs/plugins.md).

## Use it: the first sign-in

The login page offers a method only when it has a listed identity, so at first there is no button.

1. `orberad web login try login-oidc` shows the button for 10 minutes. It lets nobody in.
2. Open the login page and press the button. You are refused: you are not listed yet.
3. `orberad login-oidc seen` shows who signed in at the provider, with the command that lists each.
   Run it **for your own identity only**:

   ```
   orberad web login add identity login-oidc 'https://idp.example.com alice' --label alice@example.com
   ```

4. Sign in again. The page **Devices and sign-in** shows the new session and the listed identity:

   <img src="docs/screenshots/devices.png" width="660" alt="The Devices and sign-in page: this device is signed in as alice@example.com by Single sign-on">

If you know your subject at the provider already, list it at once and skip steps 1 to 3:
`orberad web login add identity login-oidc '<issuer> <subject>'`.

**A server reachable from the internet needs a sign-in method before it starts**, and showing the
button is none. With no other method yet, run `orberad web login add password --totp` first (you can
remove it later), or list your subject directly.

An identity is the pair of issuer and subject. If you change `issuer`, the listed identities no
longer match and have to be added again.

The pictures were taken with the stand-in provider of the tests and made-up data.

## Settings

The section is `[plugins.login-oidc]`. Every setting is changed in the config files only: none can
be changed from the web page, and a saved web setting is ignored.

| Setting | Meaning | Default |
|---|---|---|
| `issuer` | The provider's issuer URL, exactly as it announces it | required |
| `client_id` | The client id at the provider | required |
| `client_secret_file` | Absolute path of a file with the client secret; a regular file of yours, mode 600 | none |
| `token_auth` | `client_secret_basic`, `client_secret_post` or `none` (`none` exactly when there is no secret file) | basic, or none |
| `scopes` | What to ask for; must hold `openid` | `["openid"]` |
| `algorithms` | Accepted signatures: `RS256`, `PS256`, `ES256`, `EdDSA` | `["RS256"]` |
| `label` | The name on the button | `Single sign-on` |
| `ca_file` | A certificate file to trust **instead of** the system's | system |
| `max_age_s` | How old the sign-in at the provider may be, in seconds; 0 is off, else at least 60 | `0` |
| `prompt` | `login` or `select_account`, sent to the provider | none |

An unknown key or a bad value turns the method off; the server still starts.

## Privacy and security

- Stored: the provider's public key set, and the last 10 identities that signed in (subject,
  label, time, client address). No token, code or secret is stored or logged.
- A refusal looks the same to the browser whatever the reason; the reason's code is in the audit
  log.
- Requests to the provider go only to the https addresses it announces, follow no redirects, are
  bounded in size, wait at most 5 seconds each (name lookup and connecting included), run at
  most 4 at a time, and ignore proxy variables of the environment, so that no proxy sees the
  client secret. A provider that hangs holds up neither the other sign-in methods nor the
  server's stop.
- The settings are read when the server starts. While they are missing or broken (an unreadable
  secret file, or a `web.public_url` that is missing or plain http, too), your listed identities
  count for nothing: a server reachable from the internet with no other sign-in method does not
  start, and your last other method cannot be removed. A provider that does not answer changes
  neither. Run `orberad login-oidc check` before every restart after a change. If the server does not
  start, correct the settings or run `orberad web login add password --totp`, which needs no running
  server; while it runs, `orberad web pair` is the way back.
- At most 10 sign-ins may be under way from one address (an IPv6 /64 counts as one); a further one
  drops the oldest of that address.
- A sign-in counts as proof that it is you for ten minutes, so it allows pairing another device.
  While your session at the provider lives, one click signs in again, also on a device you revoked.
  Set `max_age_s` (for example `600`) on a server reachable from the internet, so that the provider
  asks again, and end the session at the provider when a device is lost.

## Limits / not verified yet

- **Not tried with a real provider account.** All tests run against a stand-in provider on the same
  machine; Authelia, Authentik and Keycloak have not been tried.
- No logout at the provider, userinfo, refresh tokens, implicit flow, encrypted tokens, request
  objects, client registration, step-up through the provider, more than one provider, group claims,
  mutual TLS, `private_key_jwt` or HTTP proxies.

## For other plugins

The plugin offers the service `login-oidc.jwt` 1.0, which checks signed tokens against a key set:
[docs/for-plugins.md](docs/for-plugins.md).

## Development

```
git clone <this repository> orberad-login-oidc && cd orberad-login-oidc
python -m pip install -e "/path/to/orberad[dev]"   # the base with its test tools
python -m playwright install chromium         # once, for the browser tests
python -m pytest                              # unit, contract, server and browser tests
ruff format --check . && ruff check .
orberad plugin check .
```

Neither `PYTHONPATH` nor installing the plugin is needed: pytest puts `src/` on the path, and the
servers that the tests start load the plugin through `[plugins] paths`. No test reaches a real
provider. `python tests/fakeidp.py --dir DIR --form` runs the stand-in provider for trying the
plugin by hand; it prints the settings to use.

## Licence

AGPL-3.0-or-later, see [LICENSE](LICENSE).
