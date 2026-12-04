"""Check an API key with one tiny request to the provider's Anthropic-compatible endpoint.

This uses only the standard library, so checking a key needs no extra package. The key is sent only to the address
the person chose (https, or http on this computer for testing), is never followed through a redirect, and is hidden
from every message returned.
"""

import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

from gui.data.live_scan import DEEPSEEK_URL, hidden

CLAUDE_URL = "https://api.anthropic.com"
API_VERSION = "2023-06-01"
DEFAULT_MODELS = {"claude": "claude-sonnet-5-5", "deepseek": "deepseek-v4-flash"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the key to another host, so it is treated as an error instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def endpoint(provider, base_url=""):
    """The messages address for this provider, or a ValueError saying why the base address cannot be used."""
    base = (base_url or "").strip() or (DEEPSEEK_URL if provider == "deepseek" else CLAUDE_URL)
    parts = urllib.parse.urlsplit(base)
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ValueError("The base URL must start with https://, so the key is not sent in the clear.")
    if not parts.hostname:
        raise ValueError("The base URL is not a valid address.")
    path = parts.path.rstrip("/")
    if path.endswith("/v1"):  # the request path already adds /v1/messages
        path = path[:-3]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path + "/v1/messages", "", ""))


def _error_text(body):
    try:
        data = json.loads(body)
    except ValueError:
        return ""
    error = data.get("error") if isinstance(data, dict) else None
    if isinstance(error, dict):
        return str(error.get("message") or "")
    return str(error or "") if isinstance(error, str) else ""


GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/"


def ping_gemini(key, model, timeout=20, base_url=""):
    """(ok, message) for a Gemini key: ask Google for the model's details. Nothing is generated, so it costs nothing.

    The key goes in a header, never in the address, so it cannot end up in a log of addresses."""
    name = model.strip().removeprefix("models/")
    if not re.fullmatch(r"[\w.-]+", name):
        return False, "Enter a model ID such as gemini-2.5-flash."
    base = (base_url or "").strip() or GEMINI_URL
    parts = urllib.parse.urlsplit(base)
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        return False, "The base URL must start with https://, so the key is not sent in the clear."
    url = base.rstrip("/") + "/" + urllib.parse.quote(name)
    request = urllib.request.Request(url, headers={"x-goog-api-key": key}, method="GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace") or "{}")
    except urllib.error.HTTPError as error:
        detail = _error_text(error.read().decode("utf-8", errors="replace"))
        if error.code in (400, 401, 403):
            message = f"The key was rejected (error {error.code})." + (f" {detail}" if detail else "")
        elif error.code == 404:
            message = f"Google has no model called {name}. Check the model ID (for example gemini-2.5-flash)."
        elif error.code == 429:
            message = "Google is rate limiting this key (error 429). Wait a few minutes and try again."
        else:
            message = f"Google returned error {error.code}." + (f" {detail}" if detail else "")
        return False, hidden(message, [key])
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", error)
        return False, hidden(f"Could not reach Google: {reason}", [key])
    except ValueError:
        return False, "Google answered, but not in the expected form."
    shown = payload.get("displayName") or payload.get("name", name) if isinstance(payload, dict) else name
    return True, f"Model: {str(shown).removeprefix('models/')}"


def ping(provider, settings, timeout=20):
    """(ok, message). On success the message names the model that answered."""
    key = (settings.get("api_key") or "").strip()
    if not key:
        return False, "Enter an API key first."
    if provider == "gemini":
        model = (settings.get("model_id") or "").strip()
        if not model:
            return False, "Enter a model ID."
        return ping_gemini(key, model, timeout, settings.get("base_url", ""))
    model = (settings.get("model_id") or "").strip() or DEFAULT_MODELS.get(provider, "")
    if not model:
        return False, "Enter a model ID."
    try:
        url = endpoint(provider, settings.get("base_url", ""))
    except ValueError as error:
        return False, str(error)
    headers = {"x-api-key": key, "anthropic-version": API_VERSION, "content-type": "application/json"}
    if provider == "deepseek":
        headers["authorization"] = f"Bearer {key}"
    body = json.dumps({"model": model, "max_tokens": 8, "messages": [{"role": "user", "content": "ping"}]}).encode()
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace") or "{}")
    except urllib.error.HTTPError as error:
        detail = _error_text(error.read().decode("utf-8", errors="replace"))
        if error.code in (301, 302, 303, 307, 308):
            message = "The address redirected somewhere else, so the key was not sent on. Check the base URL."
        elif error.code in (401, 403):
            message = f"The key was rejected (error {error.code})." + (f" {detail}" if detail else "")
        elif error.code == 404:
            message = f"Not found (error 404). Check the model ID and the base URL." + (f" {detail}" if detail else "")
        elif error.code == 429:
            message = "The provider is rate limiting this key (error 429). Wait a few minutes and try again."
        else:
            message = f"The service returned error {error.code}." + (f" {detail}" if detail else "")
        return False, hidden(message, [key])
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", error)
        host = urllib.parse.urlsplit(url).hostname
        return False, hidden(f"Could not reach {host}: {reason}", [key])
    except ValueError:
        return False, "The service answered, but not in the expected form. Check the base URL."
    name = payload.get("model") if isinstance(payload, dict) else None
    return True, f"Model: {name or model}"
