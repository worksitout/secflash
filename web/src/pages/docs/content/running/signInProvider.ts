// Docs page "Single sign-on": connecting one OpenID Connect provider (Settings, Users, Sign in
// with your provider), the steps per provider as accordions, and what shows after setup.
// Uses: ../types. Used by: ./index (Running SecFlash group).
import type { DocPage } from '../types'

export const SIGN_IN_PAGE: DocPage = {
  id: 'sign-in-provider',
  label: 'Single sign-on',
  summary:
    'Log in with Google, Microsoft, Authentik, Keycloak, GitLab or Zitadel, with your own keys.',
  keywords:
    'oidc openid connect sso single sign-on google microsoft entra azure authentik keycloak gitlab zitadel login provider client id secret issuer redirect link unlink',
  blocks: [
    {
      id: 'what',
      title: 'What it does',
      level: 2,
      paras: [
        'An admin can connect one sign-in provider, such as Google or Microsoft, so people log in without their SecFlash password. The provider must support [[OpenID Connect]]. Its button then shows on the login page under the password form.',
        'The button signs in people who have a SecFlash account and linked it to the provider. Each person links their own account once, so a provider account with the same email cannot take over a SecFlash account. [[Two-factor]] stays: after the provider says yes, SecFlash asks for your authenticator code.',
      ],
    },
    {
      id: 'setup',
      title: 'Set it up',
      level: 2,
      body: [
        {
          steps: [
            'Open **Settings**, **Users**, **Sign in with your provider** and copy the redirect URL. It is your SecFlash address followed by `/api/auth/oidc/callback`.',
            'At the provider, create a web application (a confidential client) with that redirect URL and the scopes `openid`, `email` and `profile`. The steps per provider are below.',
            'Paste the **Issuer URL** (the provider’s address) and the **Client ID** and press **Save**. Then save the **Client secret**. It is stored encrypted.',
            'Press **Test**. SecFlash contacts the provider and lists what it found.',
            'Each person opens **Settings**, **Account** and presses **Link** with the provider’s name, once.',
          ],
        },
        {
          p: '**Button label** sets the text on the login button. Left empty, SecFlash names the provider from the issuer.',
        },
        {
          p: 'Note: the issuer must start with `https://`. For an address on this machine or your local network `http://` is accepted, and the card then shows a warning.',
        },
        { p: 'Note: if you change the issuer later, people link their accounts again.' },
      ],
    },
    {
      id: 'google',
      title: 'Google',
      level: 2,
      fold: true,
      paras: [
        'In the Google Cloud console: APIs & Services, Credentials, Create credentials, OAuth client ID, Web application. Add the redirect URL under Authorized redirect URIs.',
        'Issuer: `https://accounts.google.com`',
      ],
      links: [
        {
          label: 'Google: OpenID Connect',
          url: 'https://developers.google.com/identity/openid-connect/openid-connect',
        },
      ],
    },
    {
      id: 'microsoft',
      title: 'Microsoft Entra ID',
      level: 2,
      fold: true,
      paras: [
        'In the Microsoft Entra admin center: App registrations, New registration. Set the redirect URI with the platform Web. Then open Certificates & secrets, New client secret, and copy its Value.',
        'Issuer: `https://login.microsoftonline.com/<tenant ID>/v2.0`, with the Directory (tenant) ID from the app’s Overview. Use your own tenant ID in place of `common` or `organizations`.',
      ],
      links: [
        {
          label: 'Microsoft: register an app',
          url: 'https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app',
        },
      ],
    },
    {
      id: 'authentik',
      title: 'Authentik',
      level: 2,
      fold: true,
      paras: [
        'Applications, Providers, Create, OAuth2/OpenID Provider. Set Client type to Confidential, add the redirect URL under Redirect URIs (strict) and keep the `openid`, `email` and `profile` scope mappings. Then create an application with that provider.',
        'Issuer: the OpenID Configuration Issuer on the provider page, like `https://authentik.example.com/application/o/secflash/`, with the trailing slash.',
      ],
      links: [
        {
          label: 'Authentik: OAuth2 provider',
          url: 'https://docs.goauthentik.io/docs/add-secure-apps/providers/oauth2/',
        },
      ],
    },
    {
      id: 'keycloak',
      title: 'Keycloak',
      level: 2,
      fold: true,
      paras: [
        'In the `realm` your users are in: Clients, Create client, type OpenID Connect. Turn Client authentication on and keep Standard flow. Add the redirect URL under Valid redirect URIs. The secret is on the client’s Credentials tab.',
        'Issuer: `https://keycloak.example.com/realms/<realm>`',
      ],
      links: [
        {
          label: 'Keycloak: OIDC clients',
          url: 'https://www.keycloak.org/docs/latest/server_admin/#_oidc_clients',
        },
      ],
    },
    {
      id: 'gitlab',
      title: 'GitLab',
      level: 2,
      fold: true,
      paras: [
        'User settings, Applications (on your own GitLab also a group’s or the Admin area’s Applications). Add the redirect URL, keep Confidential ticked and tick the `openid`, `email` and `profile` scopes. The Application ID is the client ID.',
        'Issuer: `https://gitlab.com`, or your own GitLab’s address.',
      ],
      links: [
        {
          label: 'GitLab as an OpenID Connect provider',
          url: 'https://docs.gitlab.com/integration/openid_connect_provider/',
        },
      ],
    },
    {
      id: 'zitadel',
      title: 'Zitadel',
      level: 2,
      fold: true,
      paras: [
        'In a project: New, Web application, with the authentication method Code (client secret). Add the redirect URL as a redirect URI. Copy the client ID and the secret, which Zitadel shows once.',
        'Issuer: your instance’s address, like `https://example-abc123.zitadel.cloud`',
      ],
      links: [
        {
          label: 'Zitadel: web app login',
          url: 'https://zitadel.com/docs/guides/integrate/login/oidc/login-users',
        },
      ],
    },
    {
      id: 'after-setup',
      title: 'After setup',
      level: 2,
      paras: [
        '**Settings**, **Users** shows **Provider linked** on the row of each person who linked. An admin can unlink anyone, and each person can unlink their own from **Account**. **Account**, **Sessions** marks a [[session]] that started at the provider with “via” and the provider’s name. Linking, unlinking, every login and changes to these settings appear in **Settings**, **Logs**.',
        'A person who has not linked yet sees: “This account isn’t linked to anyone in SecFlash. Sign in with your password and link it from Account.” Failed provider sign-ins count toward the login limit of 5 in 15 minutes.',
        'The provider button also shows on the sign-in page for [[MCP]] clients.',
      ],
    },
  ],
}
