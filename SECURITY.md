# Security Policy

This middleware decides who can reach the services behind Traefik. A bug in it
can let the wrong person in, so security reports are welcome and taken
seriously.

## Supported versions

Only the latest release gets security fixes. Fixes are not backported to older
releases. If you run an older version, upgrade to the latest release to get a
fix.

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a security
problem.** A public report tells attackers about the problem before a fix is
available.

Report it privately through GitHub instead:

1. Go to
   <https://github.com/andrewkroh/google-oidc-auth-middleware/security/advisories/new>.
   You can also open the **Security** tab of the repository and click
   **Report a vulnerability**.
2. Describe the problem. If you can, include:
   - the version of the middleware and of Traefik,
   - the relevant middleware configuration, with secrets removed,
   - the steps to reproduce the problem,
   - what an attacker can do with it, for example log in without being
     authorized or read another user's session.

Only you and the maintainers can see the report.

## What happens next

This project has one maintainer who works on it in their spare time, so
response times are best effort. In general:

1. The maintainer confirms that the report was received.
2. The maintainer checks the problem and tells you whether it is accepted.
3. If it is accepted, the maintainer prepares a fix in a private fork and may
   ask you to test it.
4. The fix is released, and a GitHub security advisory is published. You are
   credited in the advisory unless you ask not to be.

Please keep the problem private until the advisory is published.

## What is in scope

Reports about this middleware's code are in scope. Examples:

- **Authorization:** getting past the `authorized.emails`,
  `authorized.domains`, or `authorized.allowAllAuthenticatedUsers` checks.
- **User identity:** making the service behind the middleware see a different
  user in the `X-Forwarded-User` header, for example by sending your own copy
  of that header.
- **Login:** completing a login that the user did not start, or getting a
  session for another person's Google account.
- **ID tokens:** accepting an ID token that Google did not issue, that is not
  for this OAuth client, that has expired, or whose email Google has not
  verified.
- **Cookies:** forging or changing a cookie, using a cookie after it expires,
  or using one kind of signed cookie as another.
- **Redirects:** sending a user after login to a site that the configuration
  does not allow.
- **Secrets:** the middleware accepting a `cookie.secret` that is too short to
  protect the cookies.
- **Denial of service:** one request, or a few, that crashes Traefik, uses
  memory without limit, or blocks other users from logging in.
- **Leaks:** secrets, login codes, or tokens that appear in logs or error
  pages.

A bug that happens only because Traefik runs plugins in its Yaegi interpreter
is still in scope.

## What is out of scope

Problems in Traefik, in the Yaegi interpreter, in Google's services, or in a
setup that goes against the README are out of scope. Report Traefik and Yaegi
problems to the [Traefik project](https://github.com/traefik/traefik/security).

These are also out of scope, because they are expected behavior or outside
the middleware's control:

- **Stolen accounts:** a Google account that was taken over, or a Google
  Workspace admin who adds users to an authorized domain.
- **Configuration:** authorized lists that are set up wrong, or
  `authorized.allowAllAuthenticatedUsers` used with an *External* OAuth client.
- **Secrets:** a `cookie.secret` that someone else has seen or that you also
  use somewhere else.
- **No TLS:** traffic that someone can read or change because
  `cookie.insecure` is `true` and the site does not use HTTPS.
- **Routes that skip the middleware:** a Traefik router that does not use the
  middleware, or a service that can be reached without going through Traefik.
  In both cases anyone can send a fake `X-Forwarded-User` header.
- **Forwarded headers:** Traefik trusting `X-Forwarded-Host` or
  `X-Forwarded-Proto` from another proxy.
- **Shared cookie domain:** other sites under `cookie.domain` that receive the
  session cookie, and services that receive the `Cookie` header. The
  middleware does not remove it.
- **Cookie lifetime:** a session cookie works for anyone who holds it until it
  expires. A user who is removed in Google keeps access until
  `cookie.duration` ends.
- **Debug logs:** user emails and IP addresses in Traefik's debug log. They are
  logged on purpose.
- **Request floods:** large numbers of requests meant to overload the server.
