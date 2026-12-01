import contextlib
import functools
import importlib.util
import json
import logging
import socket
import threading
import time
from abc import ABC
from dataclasses import dataclass
from typing import Any, Generator, Literal

import websocket
from kubernetes.stream import ws_client  # type: ignore
from kubernetes.stream.stream import _websocket_request  # type: ignore
from kubernetes.stream.ws_client import RESIZE_CHANNEL, WSClient  # type: ignore

from k8s_sandbox._kubernetes_api import k8s_client
from k8s_sandbox._pod.error import ContainerRestartedError, PodReplacedError
from k8s_sandbox._pod.snapshot import read_pod

# The duration to wait for an initial response from the k8s API server.
# The initial response is received before the command is necessarily complete, so
# long-running commands will not be affected by this timeout.
# https://github.com/kubernetes-client/python/blob/master/examples/watch/timeout-settings.md
API_TIMEOUT = 60


class _ConnectsInTime(websocket.WebSocket):
    """kubernetes' websocket, whose connect and upgrade it gives no timeout at all."""

    _deadline = float("inf")  # its connect's, on the monotonic clock
    _gate = threading.RLock()  # one for all: held for an assignment, or a close

    @property
    def sock(self) -> Any:
        return self._sock

    @sock.setter
    def sock(self, sock: Any) -> None:
        with self._gate:
            if sock is not None and time.monotonic() > self._deadline:
                sock.close()  # the upgrade is the exec: not sent
                raise TimeoutError("connected after its deadline")
            self._sock = sock

    def connect(self, url: str, **options: Any) -> None:
        connect = super().connect
        over = threading.Event()
        failed: list[BaseException] = []
        self._deadline = time.monotonic() + API_TIMEOUT

        def attempt() -> None:  # in a thread: a resolver can't be interrupted
            try:
                connect(url, **{"timeout": API_TIMEOUT, **options})
            except BaseException as e:
                failed.append(e)
            with self._gate:
                if not failed and time.monotonic() > self._deadline:
                    self.shutdown()  # upgraded late: closed, not used
                    failed.append(TimeoutError("upgraded after its deadline"))
                over.set()

        threading.Thread(target=attempt, daemon=True).start()
        over.wait(self._deadline - time.monotonic())
        with self._gate:
            if not over.is_set():
                self._deadline = float("-inf")  # its caller leaves: the rest is late
                if self._sock is not None:
                    # A read's timeout is per byte of the answer: a server can drip.
                    with contextlib.suppress(OSError):
                        # Not ssl's, which drops TLS first; close need not wake a read.
                        socket.socket.shutdown(self._sock, socket.SHUT_RDWR)
                raise TimeoutError(
                    f"no websocket {API_TIMEOUT} s after its connect began"
                )
        if failed:
            raise failed[0]
        self.settimeout(None)  # as kubernetes leaves it: each read sets its own


# kubernetes' stream() over a copy of its module: its other users keep their websocket.
_ws_client: Any = importlib.util.module_from_spec(ws_client.__spec__)
ws_client.__spec__.loader.exec_module(_ws_client)
_ws_client.WebSocket = _ConnectsInTime  # the name create_websocket() reads at each exec
# Still kubernetes' WSClient, but for the copy's __init__, which opens the websocket.
_ws_client.WSClient = type(
    "WSClient", (ws_client.WSClient,), {"__init__": _ws_client.WSClient.__init__}
)
stream = functools.partial(_websocket_request, _ws_client.websocket_call, None)

# Interval between WebSocket keepalive frames. Containerd's CRI streaming server
# enforces a stream_idle_timeout (default 4h [1]) that closes connections with no
# data activity. Sending a resize-channel data frame resets the idle timer via
# resetTimeout() in the server's wsstream conn.go read loop [2]. 30 seconds is well
# under any realistic idle timeout while adding negligible overhead.
#
# [1] https://github.com/kubernetes/kubernetes/blob/db9fcfeed29b860d8dd7188bc1903c4709977890/staging/src/k8s.io/kubelet/pkg/cri/streaming/server.go#L100-L105
# [2] https://github.com/kubernetes/kubernetes/blob/77b02b7ad40d36cd803856de5ba5922c947cb0aa/staging/src/k8s.io/apimachinery/pkg/util/httpstream/wsstream/conn.go#L348-L356
_KEEPALIVE_INTERVAL_SECONDS = 30
# Maximum size of a single WebSocket stdin frame. Larger single writes (tens of
# MiB) make the kubelet/API-server/TLS layer reset the connection
# (ConnectionResetError / ssl.SSLEOFError), so stdin is written in chunks.
STDIN_CHUNK_SIZE = 1024**2  # 1 MiB
# Helpers run as the container's user: found here, never through the image's PATH.
SYSTEM_PATH = "/usr/bin:/bin"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PodInfo:
    """
    Information required to interact with a Kubernetes pod.

    This class is immutable and thread-safe.
    """

    name: str
    namespace: str
    context_name: str | None
    """The name of the kubeconfig context. If None, use the current context."""
    default_container_name: str
    uid: str
    initial_restart_count: int
    restarted_container_behavior: Literal["warn", "raise"]
    node_name: str | None = None
    """Its node when first seen, for a restart error raised without reading the pod."""
    runtime_class_name: str | None = None


class PodOperation(ABC):
    """
    A base class for a synchronous operation on a pod.

    The purpose of splitting these operations into separate classes is to encapsulate
    and isolate their respective behaviour.
    """

    _failed_to_discard_duplicate_channel = False

    def __init__(self, pod: PodInfo):
        self._pod = pod

    def _write_stdin_chunked(self, ws_client: WSClient, data: str | bytes) -> None:
        """Write ``data`` to the stdin channel in ``STDIN_CHUNK_SIZE`` frames.

        Used by both exec and write_file (see ``STDIN_CHUNK_SIZE`` for why we
        chunk). The slice type is preserved: ``str`` -> text frames, ``bytes``
        -> binary frames.
        """
        for i in range(0, len(data), STDIN_CHUNK_SIZE):
            ws_client.write_stdin(data[i : i + STDIN_CHUNK_SIZE])

    def create_websocket_client_for_exec(
        self, send_keepalive: bool = True, **kwargs
    ) -> Generator[WSClient, None, None]:
        client = k8s_client(self._pod.context_name)
        # Note: ApiException is intentionally not caught; it should fail the eval.
        ws_client: WSClient = stream(
            client.connect_get_namespaced_pod_exec,
            name=self._pod.name,
            namespace=self._pod.namespace,
            container=self._pod.default_container_name,
            _preload_content=False,
            # This is the timeout for the API request, not the command itself.
            _request_timeout=API_TIMEOUT,
            **kwargs,
        )
        stop_keepalive = threading.Event()
        keepalive = threading.Thread(
            target=_send_keepalive,
            args=(ws_client, stop_keepalive),
            daemon=True,
            name="ws-keepalive",
        )
        try:
            self._discard_duplicate_channel(ws_client)
            if send_keepalive:
                keepalive.start()
            yield ws_client
        finally:
            stop_keepalive.set()
            ws_client.close()
            # close() leaves the socket open once the server has closed the connection.
            if ws_client.sock:
                ws_client.sock.shutdown()

    def _discard_duplicate_channel(self, ws_client: WSClient) -> None:
        # Avoid issuing a warning multiple times.
        if PodOperation._failed_to_discard_duplicate_channel:
            return
        # WSClient stores all stdout and stderr in WSClient._all in addition to the
        # relevant channels. Set the _all channel to IgnoredIO to reduce memory usage.
        # https://github.com/kubernetes-client/python/issues/2302
        # Handle ImportError as we're importing a private class.
        try:
            from kubernetes.stream.ws_client import _IgnoredIO  # type: ignore
        except ImportError as e:
            logger.warning(
                f"Failed to set Kubernetes' WSClient._all channel to _IgnoredIO: {e}"
            )
            PodOperation._failed_to_discard_duplicate_channel = True
            return
        # Whilst we can set the _all attribute whether it exists or not, we should
        # log a warning if it doesn't exist as this may indicate a change in the
        # Kubernetes library.
        if not hasattr(ws_client, "_all"):
            logger.warning(
                "Failed to set Kubernetes' WSClient._all channel to _IgnoredIO: there "
                "was no _all attribute on the WSClient object."
            )
            PodOperation._failed_to_discard_duplicate_channel = True
            return
        ws_client._all = _IgnoredIO()


def check_for_pod_restart(pod: PodInfo) -> None:
    """Check whether the pod has been replaced or its container has restarted.

    Always raises a typed exception when a change is detected; callers
    (typically ``Pod._check_for_pod_restart_sync``) are responsible for
    applying the ``restarted_container_behavior`` policy and refreshing any
    cached identity.

    Raises:
        PodReplacedError: the pod's UID has changed since ``pod.uid``.
        ContainerRestartedError: the default container's restart count has
            increased since ``pod.initial_restart_count``, or, in ``"raise"``
            mode, it is not running.
        RuntimeError: the named container is no longer present on the pod
            (treated as a permanent misconfiguration).
    """
    api = k8s_client(pod.context_name)
    snapshot = read_pod(
        api, name=pod.name, namespace=pod.namespace, request_timeout=API_TIMEOUT
    )
    if snapshot.uid != pod.uid:
        # Capture the new pod's restart count for the default container so the
        # caller can refresh its full cached identity atomically.
        raise PodReplacedError(
            pod_name=pod.name,
            old_uid=pod.uid,
            new_uid=snapshot.uid,
            new_restart_count=snapshot.restart_count_for(pod.default_container_name),
        )
    if snapshot.container_statuses is None:
        # Kubelet hasn't published container statuses yet (briefly possible
        # right after pod scheduling). Nothing to compare against — skip the
        # restart-count check.
        return
    status = snapshot.status_for(pod.default_container_name)
    if status is None:
        raise RuntimeError(
            f"Pod '{snapshot.name}' does not have a container named "
            f"'{pod.default_container_name}'"
        )
    if status.restart_count > pod.initial_restart_count:
        raise ContainerRestartedError(
            pod_name=pod.name,
            container_name=status.name,
            restart_count=status.restart_count,
            last_reason=status.last_terminated_reason or "unknown",
            last_exit_code=status.last_exit_code,
            node_name=snapshot.node_name,
            runtime_class_name=snapshot.runtime_class_name,
        )
    if not status.running and pod.restarted_container_behavior == "raise":
        # Stopped: an operation could reach its replacement before the count moves.
        raise ContainerRestartedError(
            pod_name=pod.name,
            container_name=status.name,
            restart_count=status.restart_count + 1,
            last_reason=status.last_terminated_reason or "unknown",
            last_exit_code=status.last_exit_code,
            node_name=snapshot.node_name,
            runtime_class_name=snapshot.runtime_class_name,
        )


def _send_keepalive(ws_client: WSClient, stop: threading.Event) -> None:
    """Send periodic resize-channel frames to prevent idle timeout.

    Containerd's CRI streaming server closes WebSocket connections that receive no
    data frames within stream_idle_timeout (default 4h). Standard WebSocket pings do
    NOT reset this timer because the Python kubernetes client negotiates the
    v4.channel.k8s.io subprotocol [1], whose server-side handler uses
    golang.org/x/net/websocket. That library's Receive() silently consumes ping/pong
    control frames in an internal loop [2][3] without returning to the caller, so the
    resetTimeout() call in wsstream/conn.go (which sits *before* Receive()) is never
    re-executed.

    Writing to the resize channel (channel 4) sends a real data frame that causes
    Receive() to return, triggering resetTimeout() [4]. The resize handler silently
    ignores the payload since no TTY is allocated for non-interactive exec sessions.

    [1] https://github.com/kubernetes-client/python/blob/6fb1fd723eeb8880626118aeb95ebb1a7c73d5ad/kubernetes/base/stream/ws_client.py#L468-L472
    [2] https://github.com/golang/net/blob/2914f46773171f4fa13e276df1135bafef677801/websocket/websocket.go#L339-L349
    [3] https://github.com/golang/net/blob/2914f46773171f4fa13e276df1135bafef677801/websocket/hybi.go#L290-L302
    [4] https://github.com/kubernetes/kubernetes/blob/77b02b7ad40d36cd803856de5ba5922c947cb0aa/staging/src/k8s.io/apimachinery/pkg/util/httpstream/wsstream/conn.go#L348-L356

    Nothing is sent on v5.channel.k8s.io, where a resize frame stops stdin being read.
    """
    if getattr(ws_client, "subprotocol", None) == "v5.channel.k8s.io":
        return
    payload = json.dumps({"Width": 80, "Height": 24}).encode()  # Size is arbitrary
    while not stop.wait(_KEEPALIVE_INTERVAL_SECONDS):
        try:
            if ws_client.is_open():
                ws_client.write_channel(RESIZE_CHANNEL, payload)
            else:
                break
        except Exception:
            logger.debug(
                "Failed to send k8s websocket keepalive frame, bailing out",
                exc_info=True,
            )
            break


def raise_for_known_read_write_errors(stderr: str) -> None:
    # The Inspect Sandbox interface asks us to raise specific exceptions for recognised
    # error messages.
    casefolded = stderr.casefold()
    if "no such file or directory" in casefolded:
        raise FileNotFoundError(stderr)
    if "permission denied" in casefolded:
        raise PermissionError(stderr)
    if "is a directory" in casefolded:
        raise IsADirectoryError(stderr)
