"""The Docker Engine API over the local unix socket, for the reads the panel repeats.

Every ``docker`` CLI call pays the Go binary's startup: ``docker version``
costs 31-35 ms of child CPU to print seven bytes, and ``docker ps -a`` 28 ms
on this host (42-47 ms wall).  The dashboard's container listing alone spent
49 ms of CPU a minute on it.  The same listing over the socket is 10-13 ms of
wall time and no child process at all.

Used only where it provably answers for the same engine the CLI would reach:
no ``DOCKER_HOST`` other than a unix socket, no selected context, and the
socket present on disk.  Anything unexpected -- a missing socket, a status
that is not 200, a payload of the wrong shape, an image reference this module
cannot format exactly as the CLI prints it -- answers None, and the caller
spawns the CLI as before.  ``SERVERHUB_NO_DOCKER_API`` turns it off; the test
bootstrap sets it so stubbed CLI answers still reach the parsers.
"""
from __future__ import annotations

import errno
import http.client
import json
import os
import re
import socket
import threading

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)

#: Sockets the CLI uses when nothing is configured, in its own order.
_DEFAULT_SOCKETS = ("/var/run/docker.sock",)
#: Contexts that mean "the local engine on the default socket".
_LOCAL_CONTEXTS = frozenset({"", "default", "desktop-linux", "orbstack", "colima"})
#: A docker image reference's path: lower-case components, no empty ones.
_PATH_RE = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*"
                      r"(?:/[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*)*$")
_TAG_RE = re.compile(r"^[\w][\w.-]{0,127}$")
_DIGEST_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,}$")
#: Docker's own defaults (distribution/reference): the registry that needs no
#: name, its legacy spelling, and the namespace official images live in.
_DEFAULT_DOMAIN = "docker.io"
_LEGACY_DOMAIN = "index.docker.io"
_OFFICIAL_PREFIX = "library/"

_endpoint_lock = threading.Lock()
_endpoint_cache: dict = {}


def _socket_from_env():
    """``(path, ok)``: the configured socket, or ok False to leave it to the CLI."""
    host = (os.environ.get("DOCKER_HOST") or "").strip()
    if host:
        if not host.startswith("unix://"):
            # tcp:// or ssh:// is another engine; only the CLI speaks those.
            return None, False
        return host[len("unix://"):] or None, True
    if (os.environ.get("DOCKER_CONTEXT") or "").strip().lower() not in _LOCAL_CONTEXTS:
        return None, False
    return None, True


def _context_is_local() -> bool:
    """Whether ~/.docker/config.json leaves the CLI on the local socket.

    An unreadable or unparseable config is not evidence either way, and the
    panel must not query an engine the CLI would not: unknown reads as not
    local, so the caller keeps spawning.
    """
    path = os.path.join(os.path.expanduser("~"), ".docker", "config.json")
    try:
        if not os.path.exists(path):
            return True
        with open(path, "rb") as fh:
            data = json.loads(fh.read(1 << 20) or b"{}")
    except FileNotFoundError:
        return True
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return False
    if type(data) is not dict:
        return False
    current = data.get("currentContext")
    if current is None:
        return True
    return type(current) is str and current.strip().lower() in _LOCAL_CONTEXTS


def endpoint() -> str | None:
    """The unix socket to ask, or None when the CLI must answer instead.

    Which socket the CLI would use is worked out once -- the environment and
    ~/.docker/config.json are an operator's choice, not something that moves
    under a running panel -- but whether that socket is there is checked on
    every call: a panel that started before the container engine did would
    otherwise keep spawning the CLI for the rest of its life.
    """
    if os.environ.get("SERVERHUB_NO_DOCKER_API"):
        return None
    with _endpoint_lock:
        if "path" not in _endpoint_cache:
            path = None
            try:
                configured, ok = _socket_from_env()
                if ok and configured is None and _context_is_local():
                    configured = _DEFAULT_SOCKETS[0]
                path = configured if ok else None
            except _CONTROL_FLOW:
                raise
            except BaseException:
                path = None
            _endpoint_cache["path"] = path
        path = _endpoint_cache["path"]
    return path if path and _is_socket(path) else None


def _is_socket(path: str) -> bool:
    try:
        import stat

        return stat.S_ISSOCK(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def forget_endpoint() -> None:
    """Resolve the socket again (tests, and an operator's context change)."""
    with _endpoint_lock:
        _endpoint_cache.clear()


class _UnixConnection(http.client.HTTPConnection):
    """``HTTPConnection`` over a unix socket."""

    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def get_json(path: str, timeout: float = 5.0):
    """Parsed body of ``GET path`` on the engine socket, or None.

    None for every failure, including a status that is not 200: the caller's
    CLI path then produces both the answer and its own error classification,
    so this never turns an engine problem into a different-looking one.
    """
    sock_path = endpoint()
    if sock_path is None:
        return None
    conn = None
    try:
        conn = _UnixConnection(sock_path, timeout)
        conn.request("GET", path, headers={"Host": "docker", "Accept": "application/json"})
        response = conn.getresponse()
        body = response.read(16 << 20)
        if response.status != 200:
            return None
        return json.loads(body or b"null")
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except BaseException:
                pass


def ping(timeout: float = 4.0) -> bool | None:
    """True when the engine answers, False when nothing is listening, else None.

    ``docker info`` succeeds exactly when the CLI reaches the daemon, and a
    socket that refuses the connection or is not there is the same state it
    reports as a failure.  Anything else -- a timeout, a status that is not
    200, a reply that makes no sense -- is no evidence at all: None, and the
    caller's own ``docker info`` decides, keeping its timeout tolerance.
    """
    sock_path = endpoint()
    if sock_path is None:
        return None
    conn = None
    try:
        conn = _UnixConnection(sock_path, timeout)
        conn.request("GET", "/_ping", headers={"Host": "docker"})
        response = conn.getresponse()
        response.read(4096)
        return True if response.status == 200 else None
    except (ConnectionRefusedError, FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        # socket.timeout is an OSError subclass with no errno; a refused or
        # absent socket is the engine being down, the rest is unknown.
        return False if exc.errno in (errno.ECONNREFUSED, errno.ENOENT) else None
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except BaseException:
                pass


def truncate_id(image_id: str) -> str:
    """``stringid.TruncateID``: the first twelve hex digits, ``sha256:`` dropped."""
    text = image_id or ""
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    return text[:12]


def _split_reference(image: str):
    """``(path, tag, digest)`` of a docker reference, or None if it is not one."""
    rest, digest = image, ""
    if "@" in rest:
        rest, _, digest = rest.partition("@")
        if "@" in digest or not _DIGEST_RE.match(digest):
            return None
    tag = ""
    colon = rest.rfind(":")
    if colon > rest.rfind("/"):
        rest, tag = rest[:colon], rest[colon + 1:]
        if not _TAG_RE.match(tag):
            return None
    if not rest:
        return None
    # The path itself is validated after the domain is split off: a domain may
    # carry a port and upper case, a path may not.
    return rest, tag, digest


def _split_domain(name: str):
    """``(domain, remainder)`` the way docker's ``splitDockerDomain`` does."""
    slash = name.find("/")
    head = name[:slash] if slash >= 0 else ""
    if slash < 0 or ("." not in head and ":" not in head
                     and head != "localhost" and head.lower() == head):
        domain, remainder = _DEFAULT_DOMAIN, name
    else:
        domain, remainder = head, name[slash + 1:]
    if domain == _LEGACY_DOMAIN:
        domain = _DEFAULT_DOMAIN
    if domain == _DEFAULT_DOMAIN and "/" not in remainder:
        remainder = _OFFICIAL_PREFIX + remainder
    return domain, remainder


def familiar_image(image: str, image_id: str = "") -> str | None:
    """The image string ``docker ps`` prints, or None when that is not certain.

    ``docker ps`` (and any ``--format`` of it, unless ``--no-trunc``) prints
    the image ID when the container's image *is* that ID, and otherwise the
    reference's familiar form with the digest dropped -- but only when the
    reference carries a tag.  Everything else it prints verbatim, which is
    what the Engine API already hands over.
    """
    if type(image) is not str or type(image_id) is not str:
        return None
    if not image:
        return "<no image>"
    short = truncate_id(image_id)
    if short and short == truncate_id(image):
        return short
    parsed = _split_reference(image)
    if parsed is None:
        return None
    path, tag, _digest = parsed
    if not tag:
        # Docker trims nothing without a tag: the raw reference is printed.
        return image
    domain, remainder = _split_domain(path)
    if not _PATH_RE.match(remainder):
        return None  # not a reference docker would have parsed; let the CLI print it
    if domain != _DEFAULT_DOMAIN:
        return f"{domain}/{remainder}:{tag}"
    if remainder.startswith(_OFFICIAL_PREFIX) and "/" not in remainder[len(_OFFICIAL_PREFIX):]:
        remainder = remainder[len(_OFFICIAL_PREFIX):]
    return f"{remainder}:{tag}"


#: What docker accepts as a container name or id.  The name goes into the
#: request path, so anything else -- a slash above all -- must never be sent:
#: ``../images/json`` would address a different endpoint entirely.
_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


def inspect_containers(names, timeout: float = 10.0):
    """The documents ``docker inspect <names>`` prints, or None.

    ``docker inspect`` of a container marshals this endpoint's body and adds
    nothing: on this host the two were equal document for document, and the
    CLI cost 33 ms of child CPU where four socket reads cost none.  None when
    any name is not plainly a container name, or any read does not answer a
    document, so the caller's single spawn still answers for all of them.
    """
    if type(names) not in (list, tuple) or not names:
        return None
    docs = []
    for name in names:
        if type(name) is not str or not _NAME_RE.match(name):
            return None
        doc = get_json(f"/containers/{name}/json", timeout)
        if type(doc) is not dict:
            return None
        docs.append(doc)
    return docs


def _names(raw) -> str | None:
    """The container names ``docker ps`` prints, or None for an odd payload."""
    if type(raw) is not list or not raw:
        return None
    names = []
    for item in raw:
        if type(item) is not str or not item:
            return None
        names.append(item[1:] if item.startswith("/") else item)
    for name in names:
        if "/" not in name:
            # Docker shows only the first unlinked name.
            return name
    return ",".join(names)


def container_rows(all_containers: bool = True, timeout: float = 5.0):
    """``(names, state, status, image, compose project)`` per container, or None.

    The fields and their formatting of
    ``docker ps -a --format '{{.Names}}\\t{{.State}}\\t{{.Status}}\\t{{.Image}}\\t{{.Label "com.docker.compose.project"}}'``.
    None when the socket cannot answer or any row is not exactly the shape
    this understands, so the caller falls back to that very command.
    """
    data = get_json("/containers/json?all=1" if all_containers else "/containers/json", timeout)
    if type(data) is not list:
        return None
    rows = []
    for item in data:
        if type(item) is not dict:
            return None
        names = _names(item.get("Names"))
        state, status = item.get("State"), item.get("Status")
        image, image_id = item.get("Image"), item.get("ImageId") or item.get("ImageID") or ""
        labels = item.get("Labels")
        if labels is None:
            labels = {}
        if (names is None or type(state) is not str or type(status) is not str
                or type(image) is not str or type(image_id) is not str
                or type(labels) is not dict):
            return None
        shown = familiar_image(image, image_id)
        if shown is None:
            return None
        project = labels.get("com.docker.compose.project", "")
        if type(project) is not str:
            return None
        row = (names, state, status, shown, project)
        # A caller may lay these out as the CLI's tab-separated lines, and a
        # label is an arbitrary string: a row carrying the separators cannot
        # survive that round trip, so leave it to the CLI.  A tab in the last
        # column is fine -- it is the last field of the line.
        if any("\n" in field or "\r" in field for field in row):
            return None
        if any("\t" in field for field in row[:4]):
            return None
        rows.append(row)
    return rows
