"""Automated form login so scanners reach the pages behind a target's login wall.

The pipeline calls establish_session() once before scanning: it logs in with the configured
credentials, carries any CSRF/hidden fields the login form requires, captures the resulting session
cookie(s) (plus any forced cookies such as DVWA's security=low), and returns them as a Cookie header
that every web scanner already knows how to send via ScanRequest.auth_headers.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

import httpx

from .models import WebAuth

_HIDDEN = re.compile(r"<input[^>]+type=[\"']hidden[\"'][^>]*>", re.I)
_NAME = re.compile(r"name=[\"']([^\"']+)[\"']", re.I)
_VALUE = re.compile(r"value=[\"']([^\"']*)[\"']", re.I)
_FORM_ACTION = re.compile(r"<form[^>]+action=[\"']([^\"']*)[\"']", re.I)


def _hidden_fields(html: str) -> dict[str, str]:
    """Carry across hidden form fields (e.g. DVWA's anti-CSRF user_token) so the POST is accepted."""
    out: dict[str, str] = {}
    for tag in _HIDDEN.findall(html):
        n = _NAME.search(tag)
        if n:
            v = _VALUE.search(tag)
            out[n.group(1)] = v.group(1) if v else ""
    return out


def establish_session(auth: WebAuth, log=print) -> tuple[dict[str, str], bool, str]:
    """Log in and return (headers_to_add, logged_in_ok, reason). headers_to_add is {"Cookie": "..."} to
    merge into the scan's auth_headers; it is {} when login could not be performed at all. reason is a
    human-readable explanation of a failure (empty on success), so the report can say exactly what
    happened rather than only "provide login details"."""
    try:
        with httpx.Client(follow_redirects=True, timeout=20, verify=False) as c:  # nosec B501 - scanning a target under test
            r = c.get(auth.login_url)  # fetch fresh so any per-session CSRF token (e.g. DVWA user_token) is current
            hidden = _hidden_fields(r.text)
            data = dict(hidden)
            if auth.username_field:
                data[auth.username_field] = auth.username
            if auth.password_field:
                data[auth.password_field] = auth.password
            data.update(auth.extra_fields)
            m = _FORM_ACTION.search(r.text)
            action = urljoin(auth.login_url, m.group(1)) if (m and m.group(1)) else auth.login_url
            rp = c.post(action, data=data)
            body = rp.text
            final_path = urlsplit(str(rp.url)).path.lower()
            if auth.success_contains:
                ok = auth.success_contains.lower() in body.lower()
            else:  # otherwise success = we were redirected off the login page
                ok = bool(auth.login_marker) and auth.login_marker.lower() not in final_path
            jar = {k: v for k, v in c.cookies.items()}
            jar.update(auth.extra_cookies)
            if not jar:
                reason = "the server set no session cookie (wrong login URL, or the form was rejected)"
                log("login: " + reason)
                return {}, False, reason
            cookie = "; ".join(f"{k}={v}" for k, v in jar.items())
            if ok:
                log(f"login: succeeded; captured {len(jar)} cookie(s)")
                return {"Cookie": cookie}, True, ""
            # We have cookies but the success check failed — say precisely why.
            if auth.success_contains:
                reason = (f"login attempted but the success indicator {auth.success_contains!r} was not found "
                          f"in the response (likely wrong credentials"
                          + (", or a required CSRF token was missing" if hidden else "") + ")")
            else:
                reason = (f"login attempted but the response still looks like the login page "
                          f"(contains {auth.login_marker!r}); likely wrong credentials"
                          + (" or a stale CSRF token" if hidden else ""))
            log("login: " + reason)
            return {"Cookie": cookie}, False, reason
    except httpx.HTTPError as e:
        reason = f"login request failed ({e.__class__.__name__}: {e})"
        log("login: " + reason)
        return {}, False, reason
