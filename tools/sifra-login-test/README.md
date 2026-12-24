# Sifra Login Test

Use a disposable vault and test credentials. Accounts, sessions and WebAuthn
public keys are kept in memory and reset by **Reset test data** or a server
restart. Both end all sessions and clear the site's passkey registrations.
Passkeys saved on devices must be registered again. The server
uses a session-only cookie and sends `Cache-Control: no-store`. Accounts,
sessions and passkeys per account are capped.

## Run locally

Install Node.js 22+ and [mkcert](https://github.com/FiloSottile/mkcert). Run
`mkcert -install` once to trust the local certificate authority, then run this
from the repository root:

```sh
task test-site:local
```

Open [https://localhost:8443](https://localhost:8443). In Sifra, set the test
entry's Website to `https://localhost:8443`, including the port. The task
stores the local server certificate and key in the ignored `.local/` directory.

## Scenarios

- **Password** uses a conventional login form and lets you create a disposable test account.
- **Two-step login** separates the username and password fields.
- **Password + OTP** follows a password sign-in with a standard OTP field. Open
  **Demo credentials** on the site to configure Sifra with the demo login and
  TOTP secret.
- **Google-like fields** exposes the form-less identifier and OTP inputs. Sifra
  identifies them from their HTML attributes. Run `npm ci && npm test` in this
  directory to check detection across origins and rejection of ambiguous fields.
- **Passkeys** lets you create an account with a disposable username and
  password, register a passkey, sign out, then sign in using the passkey.
  Repeat on a phone or choose the browser's phone option to try the QR flow.
  The shared demo account supports password and OTP only.

## Raspberry Pi deployment

The site runs at [test-sifra-login.0x7f.it](https://test-sifra-login.0x7f.it)
on the LAN/VPN. The DNS record points to the ingress controller's private
address, and the ingress allows clients from `192.168.1.0/24`. If the Fritz!Box
DNS resolver filters that reply, add this exact hostname to its DNS rebind
exceptions.

Build the Docker image as `docker.io/library/sifra-login-test:local` on the Pi
and import it into k3s with `docker save docker.io/library/sifra-login-test:local |
sudo k3s ctr images import -`. Apply `kubernetes.yaml` followed by
`external-dns.yaml` using kubectl. When updating the local image, restart the
`sifra-login-test` deployment so the pod picks up the new image.

The site uses the `sifra-login-test` namespace and the existing
`letsencrypt-ovh-dns01` issuer. The DNS watcher runs in `media` to reference
the existing OVH credentials and watches only the test namespace and its
annotated ingress.

The pod has a read-only root filesystem, no persistent volume and a `192Mi`
memory limit. Node's V8 old-generation heap is capped at 64 MiB. The ingress
disables access logs and limits and buffers request bodies at 64 KiB in memory.
