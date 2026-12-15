"""Single-destination HTTP acquisition; redirects and ambient credentials are disabled."""

import re
from urllib.parse import unquote, urlsplit

import requests

from cerbi.models import utc_now

from .registry import _Approval
from .types import AcquiredEvidence, AcquisitionError, AcquisitionLimits


def _safe_filename(url: str, source_id: str) -> str:
    name = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
    name = re.sub(r"[^a-zA-Z0-9._-]", "_", name)[:120].strip(". ")
    if not name:
        return f"{source_id}.bin"
    if re.fullmatch(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", name.split(".")[0], re.IGNORECASE):
        name = "evidence-" + name
    return name


def _reject_redirect(response: requests.Response, **kwargs: object) -> None:
    # Requests prepares Response.next even with allow_redirects=False, which can
    # consume a redirect body. Reject in the response hook before that happens.
    if 300 <= response.status_code < 400:
        response.close()
        raise AcquisitionError("DisallowedRedirect", "HTTP redirects are not authorized.")


def _download(approval: _Approval, limits: AcquisitionLimits) -> AcquiredEvidence:
    try:
        with requests.Session() as session:
            # Avoid implicit proxies, .netrc authentication, or environment CA overrides.
            session.trust_env = False
            with session.get(
                approval.location, stream=True, allow_redirects=False, verify=True,
                timeout=(limits.connect_timeout, limits.read_timeout),
                headers={"Accept-Encoding": "identity"},
                hooks={"response": _reject_redirect},
            ) as response:
                if not 200 <= response.status_code < 300:
                    raise AcquisitionError("HTTPStatusError", f"HTTP status {response.status_code} is unsuccessful.")
                if response.headers.get("Content-Encoding", "identity").lower().strip() != "identity":
                    raise AcquisitionError("UnsupportedEncoding", "Encoded HTTP bodies are unsupported; identity is required.")
                declared = response.headers.get("Content-Length")
                if declared is not None:
                    if re.fullmatch(r"[0-9]+", declared.strip()) is None:
                        raise AcquisitionError("InvalidResponse", "Content-Length must be a nonnegative integer.")
                    # Compare as decimal text first, avoiding unbounded integer conversion.
                    digits = declared.strip().lstrip("0") or "0"
                    maximum = str(limits.max_artifact_size)
                    if len(digits) > len(maximum) or (len(digits) == len(maximum) and digits > maximum):
                        raise AcquisitionError("OversizedEvidence", "Content-Length exceeds the artifact size limit.")
                content = bytearray()
                for chunk in response.iter_content(chunk_size=min(64 * 1024, limits.max_artifact_size + 1)):
                    if len(content) + len(chunk) > limits.max_artifact_size:
                        raise AcquisitionError("OversizedEvidence", "Downloaded bytes exceed the artifact size limit.")
                    content.extend(chunk)
        return AcquiredEvidence(
            approval.source.source_id, _safe_filename(approval.location, approval.source.source_id),
            approval.location, bytes(content), utc_now(),
        )
    except requests.exceptions.Timeout:
        raise AcquisitionError("HTTPTimeout", "The HTTP request timed out.") from None
    except requests.exceptions.ConnectionError:
        raise AcquisitionError("HTTPConnectionFailure", "The HTTP connection failed or timed out while streaming.") from None
    except requests.exceptions.RequestException:
        raise AcquisitionError("HTTPTransportFailure", "The HTTP transfer failed.") from None
