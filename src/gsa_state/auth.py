from __future__ import annotations

import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import UUID

import httpx


class AuthenticationError(ValueError):
    pass


def github_application_token(client: httpx.Client) -> str:
    """Exchange a GitHub job's OIDC assertion; never use stored user credentials."""
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_EVENT_NAME") not in {
        "workflow_dispatch",
        "schedule",
    }:
        raise AuthenticationError("live inventory requires a trusted dispatch or scheduled job")
    try:
        tenant = str(UUID(os.environ["AZURE_TENANT_ID"]))
        client_id = str(UUID(os.environ["AZURE_CLIENT_ID"]))
        request_url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        request_token = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    except (KeyError, ValueError) as error:
        raise AuthenticationError("OIDC environment is missing or invalid") from error
    parts = urlsplit(request_url)
    if (
        parts.scheme != "https"
        or not parts.netloc.endswith(".actions.githubusercontent.com")
        or parts.username is not None
        or parts.password is not None
        or parts.port is not None
        or parts.fragment
    ):
        raise AuthenticationError("OIDC issuer endpoint is not allowed")
    query = [(key, value) for key, value in parse_qsl(parts.query) if key != "audience"]
    query.append(("audience", "api://AzureADTokenExchange"))
    oidc_url = urlunsplit(parts._replace(query=urlencode(query)))
    try:
        response = client.get(
            oidc_url,
            headers={"Authorization": f"Bearer {request_token}"},
            follow_redirects=False,
        )
        if response.status_code != 200:
            raise AuthenticationError("GitHub OIDC request failed")
        assertion = response.json().get("value")
        if not isinstance(assertion, str) or not assertion:
            raise AuthenticationError("GitHub OIDC response is invalid")
        response = client.post(
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            data={
                "client_id": client_id,
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
                "client_assertion_type": ("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                "client_assertion": assertion,
            },
            follow_redirects=False,
        )
        if response.status_code != 200:
            raise AuthenticationError("Entra application token exchange failed")
        token = response.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise AuthenticationError("Entra token response is invalid")
        return token
    except (httpx.HTTPError, ValueError, AttributeError) as error:
        raise AuthenticationError("application authentication failed") from error
