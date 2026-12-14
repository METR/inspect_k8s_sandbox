import asyncio
import contextlib
import io
import json
import pathlib
import threading
import traceback
from unittest.mock import MagicMock, patch

import pytest
from inspect_ai.util import ExecResult

from k8s_sandbox._pod.error import (
    ContainerRestartedError,
    ContainerStoppedError,
    PodReplacedError,
)
from k8s_sandbox._pod.op import API_TIMEOUT, PodInfo, check_for_pod_restart
from k8s_sandbox._pod.pod import Pod


def _raw_pod_response(body: dict) -> MagicMock:
    """Mimic the raw urllib3 response returned by ``_preload_content=False``."""
    response = MagicMock()
    response.data = json.dumps(body).encode()
    return response


def _k8s_pod(uid: str, container_name: str, restart_count: int) -> MagicMock:
    return _raw_pod_response(
        {
            "metadata": {"uid": uid, "name": "agent-env-abc-default-0"},
            "spec": {"nodeName": "node-1", "runtimeClassName": "gvisor"},
            "status": {
                "containerStatuses": [
                    {
                        "name": container_name,
                        "restartCount": restart_count,
                        "state": {"running": {}},
                        "lastState": {
                            "terminated": {"reason": "OOMKilled", "exitCode": 137}
                        },
                    }
                ]
            },
        }
    )


def _pod_info(uid: str = "uid-1", restart_count: int = 0) -> PodInfo:
    return PodInfo(
        name="agent-env-abc-default-0",
        namespace="ns",
        context_name=None,
        default_container_name="default",
        uid=uid,
        initial_restart_count=restart_count,
        restarted_container_behavior="raise",
    )


def test_no_change_does_not_raise():
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-1", container_name="default", restart_count=0
        )
        # Should not raise
        check_for_pod_restart(_pod_info())
    # A stalled read must give up; the kubernetes client ignores a non-int timeout.
    read = mock_client.return_value.read_namespaced_pod.call_args
    assert read.kwargs["_request_timeout"] == API_TIMEOUT
    assert isinstance(API_TIMEOUT, int)


def test_missing_container_statuses_skips_restart_check():
    # Briefly possible right after pod scheduling: same UID but kubelet
    # hasn't published container_statuses yet. Must not raise.
    pod = _raw_pod_response(
        {"metadata": {"uid": "uid-1", "name": "agent-env-abc-default-0"}, "status": {}}
    )
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = pod
        check_for_pod_restart(_pod_info(uid="uid-1"))


def test_pod_replaced_raises_typed_with_new_restart_count():
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-NEW", container_name="default", restart_count=2
        )
        with pytest.raises(PodReplacedError) as excinfo:
            check_for_pod_restart(_pod_info(uid="uid-OLD", restart_count=0))
    err = excinfo.value
    assert err.old_uid == "uid-OLD"
    assert err.new_uid == "uid-NEW"
    assert err.new_restart_count == 2
    assert err.pod_name == "agent-env-abc-default-0"


def test_container_restarted_raises_typed():
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-1", container_name="default", restart_count=3
        )
        with pytest.raises(ContainerRestartedError) as excinfo:
            check_for_pod_restart(_pod_info(uid="uid-1", restart_count=1))
    err = excinfo.value
    assert err.restart_count == 3
    assert err.container_name == "default"
    assert err.last_reason == "OOMKilled"
    assert (err.last_exit_code, err.node_name, err.runtime_class_name) == (
        137,
        "node-1",
        "gvisor",
    )
    assert "(last reason: OOMKilled, exit code 137)" in str(err)
    # The message can reach the agent under evaluation, so it names neither.
    assert "node-1" not in str(err) and "gvisor" not in str(err)


def _restarted(last_exit_code: int | None) -> ContainerRestartedError:
    return ContainerRestartedError(
        pod_name="pod",
        container_name="default",
        restart_count=1,
        last_reason="Error",
        last_exit_code=last_exit_code,
    )


@pytest.mark.parametrize("last_exit_code", [137, 0])
def test_container_restarted_error_gives_a_known_exit_code(last_exit_code):
    message = str(_restarted(last_exit_code))
    assert f"(last reason: Error, exit code {last_exit_code})" in message
    assert f'"last_exit_code": "{last_exit_code}"' in message


def test_container_restarted_error_leaves_out_an_unknown_exit_code():
    message = str(_restarted(None))
    assert "(last reason: Error)" in message
    assert "exit_code" not in message


@pytest.mark.parametrize(
    ("state", "last_state", "restart_count", "reason", "exit_code"),
    [
        pytest.param(
            {"terminated": {"reason": "Error", "exitCode": 255}},
            {},
            0,
            "Error",
            255,
            id="stopped",
        ),
        # Its own reason, not its previous instance's.
        pytest.param(
            {"terminated": {"reason": "Error", "exitCode": 255}},
            {"terminated": {"reason": "OOMKilled", "exitCode": 137}},
            2,
            "Error",
            255,
            id="stopped-after-restarts",
        ),
        pytest.param(
            {"waiting": {"reason": "ContainerCreating"}},
            {"terminated": {"reason": "OOMKilled", "exitCode": 137}},
            0,
            "OOMKilled",
            137,
            id="starting-again",
        ),
        pytest.param(
            {"waiting": {"reason": "ContainerCreating"}},
            {},
            0,
            "unknown",
            None,
            id="no-history",
        ),
    ],
)
def test_container_not_running_raises_before_its_restart_count_moves(
    state: dict,
    last_state: dict,
    restart_count: int,
    reason: str,
    exit_code: int | None,
):
    # After a Kata VM dies, the pod shows the container stopped at its old count.
    pod = _raw_pod_response(
        {
            "metadata": {"uid": "uid-1", "name": "agent-env-abc-default-0"},
            "spec": {"nodeName": "node-1", "runtimeClassName": "kata"},
            "status": {
                "containerStatuses": [
                    {
                        "name": "default",
                        "restartCount": restart_count,
                        "state": state,
                        "lastState": last_state,
                    }
                ]
            },
        }
    )
    with patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = pod
        with pytest.raises(ContainerRestartedError) as excinfo:
            check_for_pod_restart(_pod_info(uid="uid-1", restart_count=restart_count))
    assert excinfo.value.restart_count == restart_count + 1
    assert excinfo.value.last_reason == reason
    err = excinfo.value
    facts = (err.last_exit_code, err.node_name, err.runtime_class_name)
    assert facts == (exit_code, "node-1", "kata")


def _make_pod(restarted_container_behavior: str = "raise") -> Pod:
    return Pod(
        name="agent-env-abc-default-0",
        namespace="ns",
        context_name=None,
        default_container_name="default",
        uid="uid-OLD",
        initial_restart_count=0,
        restarted_container_behavior=restarted_container_behavior,  # type: ignore[arg-type]
        node_name="node-OLD",
        runtime_class_name="kata",
    )


def test_raise_mode_logs_the_node_and_runtime_class_of_a_restart_once(caplog):
    pod = _make_pod()
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        with caplog.at_level("WARNING"):
            for _ in range(2):
                with pytest.raises(ContainerRestartedError):
                    pod._check_for_pod_restart_sync()
    assert caplog.text.count("(node node-1, runtime class gvisor)") == 1


def test_warn_mode_refreshes_uid_after_replacement():
    pod = _make_pod(restarted_container_behavior="warn")
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-NEW", container_name="default", restart_count=2
        )
        assert isinstance(pod._check_for_pod_restart_sync(), PodReplacedError)
        # The cached identity is refreshed, so the new pod is not reported again.
        assert pod.info.uid == "uid-NEW"
        assert pod.info.initial_restart_count == 2
        # The node it was first seen on was the replaced pod's.
        assert (pod.info.node_name, pod.info.runtime_class_name) == (None, None)
        assert pod._check_for_pod_restart_sync() is None


@pytest.mark.parametrize(
    ("uid", "restart_count", "error_type"),
    [
        pytest.param("uid-NEW", 0, PodReplacedError, id="replaced"),
        pytest.param("uid-OLD", 1, ContainerRestartedError, id="restarted"),
    ],
)
def test_raise_mode_raises_again_without_reading_the_pod(
    uid: str, restart_count: int, error_type: type[Exception]
):
    pod = _make_pod()
    with patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid=uid, container_name="default", restart_count=restart_count
        )
        with pytest.raises(error_type) as first:
            asyncio.run(pod.check_for_pod_restart())
        depths = []
        for _ in range(2):
            with pytest.raises(error_type) as again:
                asyncio.run(pod.check_for_pod_restart())
            # A fresh copy each time, so concurrent raises don't share one.
            assert again.value is not first.value
            assert vars(again.value) == vars(first.value)
            assert str(again.value) == str(first.value)
            depths.append(len(traceback.extract_tb(again.value.__traceback__)))
        assert mock_client.return_value.read_namespaced_pod.call_count == 1
    # Each raise starts a fresh traceback rather than adding to the last one's.
    assert depths[0] == depths[1]
    # What it keeps holds no operation's frames.
    assert pod._restart_error is not None
    assert pod._restart_error.__traceback__ is None
    # The identity stays the one the sample had.
    assert pod.info.uid == "uid-OLD"
    assert pod.info.initial_restart_count == 0


def test_warn_mode_logs_and_does_not_raise_but_still_refreshes(caplog):
    pod = _make_pod(restarted_container_behavior="warn")
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-NEW", container_name="default", restart_count=0
        )
        with caplog.at_level("WARNING"):
            pod._check_for_pod_restart_sync()
    assert pod.info.uid == "uid-NEW"
    assert any("has been replaced" in r.message for r in caplog.records)


def test_warn_mode_logs_the_node_and_runtime_class_of_a_restart(caplog):
    pod = _make_pod(restarted_container_behavior="warn")
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        with caplog.at_level("WARNING"):
            pod._check_for_pod_restart_sync()
    assert "(node node-1, runtime class gvisor)" in caplog.text


def test_warn_mode_refreshes_restart_count_after_container_restart():
    pod = _make_pod(restarted_container_behavior="warn")
    with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=4
        )
        assert isinstance(pod._check_for_pod_restart_sync(), ContainerRestartedError)
        assert pod.info.initial_restart_count == 4
        # Same restart_count next time → nothing to report.
        assert pod._check_for_pod_restart_sync() is None


# --- INSPECT_POD_RESTART_CHECK gating (METR-private; not upstream) -----------


def _make_replaced_pod_response() -> MagicMock:
    return _k8s_pod(uid="uid-NEW", container_name="default", restart_count=0)


def test_env_var_skips_file_op_check_but_not_exec(monkeypatch):
    # Sandbox provider: Pod.read_file / Pod.write_file must skip the pre-op
    # restart check when INSPECT_POD_RESTART_CHECK=false, while Pod.exec must
    # always run it. Gate the file-op API hammer; keep the high-signal exec
    # check unconditional.
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")

    # Patch the executor to run callables inline so we don't need a real
    # threadpool / event loop boundary here.
    with patch(
        "k8s_sandbox._pod.executor.PodOpExecutor.get_instance"
    ) as mock_get_instance:
        executor = MagicMock()

        async def queue(callable, discard=None):
            return callable()

        executor.queue_operation = queue
        mock_get_instance.return_value = executor

        with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
            mock_client.return_value.read_namespaced_pod.return_value = (
                _make_replaced_pod_response()
            )
            # Patch the actual file ops so they don't try to hit a real pod.
            with (
                patch("k8s_sandbox._pod.pod.ReadFileOperation"),
                patch("k8s_sandbox._pod.pod.WriteFileOperation"),
                patch("k8s_sandbox._pod.pod.ExecuteOperation"),
            ):
                pod = _make_pod()

                # read_file: env var should suppress the check entirely.
                asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
                assert mock_client.return_value.read_namespaced_pod.call_count == 0

                # write_file: same.
                asyncio.run(pod.write_file(b"", pathlib.Path("/x")))
                assert mock_client.return_value.read_namespaced_pod.call_count == 0

                # exec: must always check, env var notwithstanding.
                with pytest.raises(PodReplacedError):
                    asyncio.run(pod.exec(["true"], None, None, {}, None, None))
                assert mock_client.return_value.read_namespaced_pod.call_count == 1


def test_env_var_default_keeps_file_op_check(monkeypatch):
    monkeypatch.delenv("INSPECT_POD_RESTART_CHECK", raising=False)

    with patch(
        "k8s_sandbox._pod.executor.PodOpExecutor.get_instance"
    ) as mock_get_instance:
        executor = MagicMock()

        async def queue(callable, discard=None):
            return callable()

        executor.queue_operation = queue
        mock_get_instance.return_value = executor

        with patch("k8s_sandbox._pod.op.k8s_client") as mock_client:
            mock_client.return_value.read_namespaced_pod.return_value = (
                _make_replaced_pod_response()
            )
            with patch("k8s_sandbox._pod.pod.ReadFileOperation"):
                pod = _make_pod()
                with pytest.raises(PodReplacedError):
                    asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
                assert mock_client.return_value.read_namespaced_pod.call_count == 1


@pytest.mark.parametrize(
    ("uid", "restart_count", "error_type"),
    [
        pytest.param("uid-NEW", 0, PodReplacedError, id="replaced"),
        pytest.param("uid-OLD", 1, ContainerRestartedError, id="restarted"),
    ],
)
def test_raise_mode_fails_every_later_operation_with_the_check_off(
    monkeypatch, uid: str, restart_count: int, error_type: type[Exception]
):
    # With the check off, file operations too must not carry on in the new container.
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    with patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid=uid, container_name="default", restart_count=restart_count
        )
        with (
            patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
            patch("k8s_sandbox._pod.pod.WriteFileOperation", autospec=True) as write_op,
            patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
        ):
            pod = _make_pod()
            with pytest.raises(error_type):
                asyncio.run(pod.exec(["true"], None, None, {}, None, None))
            with pytest.raises(error_type):
                asyncio.run(pod.exec(["true"], None, None, {}, None, None))
            with pytest.raises(error_type):
                asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
            with pytest.raises(error_type):
                asyncio.run(pod.write_file(b"", pathlib.Path("/x")))
            assert mock_client.return_value.read_namespaced_pod.call_count == 1
            exec_op.return_value.exec.assert_not_called()
            read_op.return_value.read_file.assert_not_called()
            write_op.return_value.write_file.assert_not_called()


def _healthy_pod_response() -> MagicMock:
    return _k8s_pod(uid="uid-OLD", container_name="default", restart_count=0)


def test_raise_mode_keeps_a_container_that_stopped_under_a_command(monkeypatch, caplog):
    # Kata's 255, the container still shown running: later operations must fail.
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    caplog.set_level("WARNING")
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = (
            _healthy_pod_response()
        )
        exec_op.return_value.exec.side_effect = ContainerStoppedError("stopped")
        pod = _make_pod()
        with pytest.raises(ContainerRestartedError) as excinfo:
            asyncio.run(pod.exec(["sleep", "300"], None, None, {}, None, None))
        assert isinstance(excinfo.value.__cause__, ContainerStoppedError)
        assert excinfo.value.restart_count == 1
        # No pod is read on this path: where it ran is what the pod was first seen with.
        stopped = ("node-OLD", "kata", None)
        err = excinfo.value
        assert (err.node_name, err.runtime_class_name, err.last_exit_code) == stopped
        exec_op.return_value.exec.reset_mock()
        with pytest.raises(ContainerRestartedError) as again:
            asyncio.run(pod.exec(["true"], None, None, {}, None, None))
        err = again.value
        assert (err.node_name, err.runtime_class_name, err.last_exit_code) == stopped
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
        exec_op.return_value.exec.assert_not_called()
        read_op.return_value.read_file.assert_not_called()
    # Once, for the operator: the message leaves the node out.
    assert caplog.text.count("(node node-OLD, runtime class kata)") == 1


def test_warn_mode_reports_a_container_that_stopped_under_a_command():
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = (
            _healthy_pod_response()
        )
        exec_op.return_value.exec.side_effect = [
            ContainerStoppedError("stopped"),
            ExecResult(success=True, returncode=0, stdout="", stderr=""),
        ]
        pod = _make_pod(restarted_container_behavior="warn")
        with pytest.raises(ContainerStoppedError):
            asyncio.run(pod.exec(["sleep", "300"], None, None, {}, None, None))
        assert asyncio.run(pod.exec(["true"], None, None, {}, None, None)).success


def test_raise_mode_drops_a_result_got_while_a_restart_was_found():
    # A restart found while this one ran: its result may be the new container's.
    pod = _make_pod()
    restart = ContainerRestartedError(
        pod_name="p", container_name="default", restart_count=1, last_reason="Error"
    )

    def exec_found_meanwhile(*_args):
        pod._restart_error = restart
        return ExecResult(success=True, returncode=0, stdout="", stderr="")

    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = (
            _healthy_pod_response()
        )
        exec_op.return_value.exec.side_effect = exec_found_meanwhile
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec(["true"], None, None, {}, None, None))


def test_warn_mode_reports_a_stopped_container_when_its_count_moves():
    stopped = _raw_pod_response(
        {
            "metadata": {"uid": "uid-OLD", "name": "agent-env-abc-default-0"},
            "status": {
                "containerStatuses": [
                    {
                        "name": "default",
                        "restartCount": 0,
                        "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                    }
                ]
            },
        }
    )
    pod = _make_pod(restarted_container_behavior="warn")
    with patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = stopped
        assert pod._check_for_pod_restart_sync() is None
        assert pod.info.initial_restart_count == 0


def test_raise_mode_keeps_a_container_that_stopped_under_a_file_operation(monkeypatch):
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        read_op.return_value.read_file.side_effect = ContainerStoppedError("stopped")
        pod = _make_pod()
        with pytest.raises(ContainerRestartedError) as excinfo:
            asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
        assert isinstance(excinfo.value.__cause__, ContainerStoppedError)
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec(["true"], None, None, {}, None, None))
        mock_client.return_value.read_namespaced_pod.assert_not_called()
        exec_op.return_value.exec.assert_not_called()


def test_a_stopped_sidecar_is_not_a_restart_of_the_sample():
    pod = _raw_pod_response(
        {
            "metadata": {"uid": "uid-1", "name": "agent-env-abc-default-0"},
            "status": {
                "containerStatuses": [
                    {"name": "default", "restartCount": 0, "state": {"running": {}}},
                    {
                        "name": "coredns",
                        "restartCount": 0,
                        "state": {"terminated": {"reason": "Error"}},
                    },
                ]
            },
        }
    )
    with patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = pod
        check_for_pod_restart(_pod_info(uid="uid-1", restart_count=0))


def test_warn_mode_carries_on_after_a_restart():
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        exec_op.return_value.exec.return_value = ExecResult(
            success=True, returncode=0, stdout="", stderr=""
        )
        pod = _make_pod(restarted_container_behavior="warn")
        for _ in range(2):
            assert asyncio.run(pod.exec(["true"], None, None, {}, None, None)).success
        assert exec_op.return_value.exec.call_count == 2


def test_a_file_read_that_fails_in_a_restarted_container_raises_the_restart(
    monkeypatch,
):
    # With the check off: the replacement has none of the sample's files.
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        read_op.return_value.read_file.side_effect = FileNotFoundError("/x")
        pod = _make_pod()
        for _ in range(2):
            with pytest.raises(ContainerRestartedError):
                asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
        assert mock_client.return_value.read_namespaced_pod.call_count == 1


def test_a_file_read_that_fails_in_a_healthy_container_keeps_its_error(monkeypatch):
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=0
        )
        read_op.return_value.read_file.side_effect = FileNotFoundError("/x")
        pod = _make_pod()
        with pytest.raises(FileNotFoundError):
            asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
        read_op.return_value.read_file.side_effect = None
        asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
        # One read, after the failure; none for the read that succeeded.
        assert mock_client.return_value.read_namespaced_pod.call_count == 1


def test_an_operation_that_fails_while_a_restart_is_found_raises_the_restart():
    pod = _make_pod()
    restart = ContainerRestartedError(
        pod_name="p", container_name="default", restart_count=1, last_reason="Error"
    )

    def times_out_meanwhile(*_args):
        pod._restart_error = restart
        raise TimeoutError("Command timed out")

    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = (
            _healthy_pod_response()
        )
        exec_op.return_value.exec.side_effect = times_out_meanwhile
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec(["true"], None, None, {}, None, None))


def test_the_first_restart_found_is_the_one_kept():
    pod = _make_pod()

    def stopped():
        # Another operation found the pod replaced while this one ran.
        pod._restart_error = PodReplacedError(
            pod_name="p", old_uid="uid-OLD", new_uid="uid-NEW", new_restart_count=0
        )
        raise ContainerStoppedError("stopped")

    with pytest.raises(PodReplacedError):
        asyncio.run(pod._run_async(stopped))


@contextlib.contextmanager
def _restart_found(pod: Pod, turn: int = 0, returned: bool = False):
    """A healthy pod, until find(): then another operation finds it restarted."""
    turns = 0

    def find() -> None:
        client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        with pytest.raises(ContainerRestartedError):
            pod._check_for_pod_restart_sync()

    @contextlib.asynccontextmanager
    async def waits_its_turn(*_args):
        # Inspect's limiter. Found as the TURN-th operation queues, or has RETURNED.
        nonlocal turns
        turns += 1
        mine = turns == turn
        if mine and not returned:
            find()
        try:
            yield
        finally:
            if mine and returned:
                find()

    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as client,
        patch("k8s_sandbox._pod.executor.concurrency", waits_its_turn),
    ):
        client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=0
        )
        yield find


def test_a_result_got_before_a_restart_was_found_but_returned_after_it_is_dropped():
    pod = _make_pod()
    with _restart_found(pod, turn=1, returned=True):
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod._run_async(lambda: "replacement's output"))


def _restart(restart_count: int = 1) -> ContainerRestartedError:
    return ContainerRestartedError(
        pod_name="p",
        container_name="default",
        restart_count=restart_count,
        last_reason="Error",
    )


def test_a_failure_got_before_a_restart_was_found_but_raised_after_it_raises_it():
    pod = _make_pod()

    def times_out():
        raise TimeoutError("Command timed out")

    with _restart_found(pod, turn=1, returned=True):
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod._run_async(times_out))


def test_an_operation_after_a_restart_was_found_is_not_queued():
    pod = _make_pod()
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as client,
        # Inspect's limiter, which an operation enters to be queued.
        patch("k8s_sandbox._pod.executor.concurrency", autospec=True) as queued,
    ):
        client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        with pytest.raises(ContainerRestartedError):
            pod._check_for_pod_restart_sync()
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod._run_async(lambda: None))
    queued.assert_not_called()


def test_an_operation_after_a_restart_was_found_lets_other_tasks_run_first():
    # A caller retrying in a loop must not hold the event loop.
    pod = _make_pod()
    pod._restart_error = _restart()
    ran: list[bool] = []

    async def operation() -> list[bool]:
        asyncio.get_running_loop().call_soon(ran.append, True)
        with pytest.raises(ContainerRestartedError):
            await pod._run_async(lambda: None)
        return list(ran)

    assert asyncio.run(operation()) == [True]


# Whether the check before it warned of the restart, or the check after it would.
@pytest.mark.parametrize("check", ["true", "false"])
@pytest.mark.parametrize(
    "error",
    [
        # One the provider retries.
        pytest.param(ConnectionResetError(), id="connection-reset"),
        pytest.param(FileNotFoundError("/x"), id="file-not-found"),
    ],
)
def test_warn_mode_leaves_a_failed_file_operations_error_as_it_was(
    monkeypatch, check: str, error: Exception
):
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", check)
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        read_op.return_value.read_file.side_effect = error
        pod = _make_pod(restarted_container_behavior="warn")
        with pytest.raises(type(error)):
            asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))


def test_warn_mode_raises_the_restart_a_user_probe_was_warned_of_when_it_stops():
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        exec_op.return_value.probe_switch.side_effect = ContainerStoppedError("stopped")
        pod = _make_pod(restarted_container_behavior="warn")
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec(["true"], None, None, {}, "agent", None))
        exec_op.return_value.exec.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(ConnectionResetError(), id="connection-reset"),
        pytest.param(FileNotFoundError("/x"), id="file-not-found"),
    ],
)
def test_raise_mode_checks_a_failed_file_operation_also_after_a_connection_error(
    monkeypatch, error: Exception
):
    # Unchecked, the provider would retry a connection error into the new container.
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        read_op.return_value.read_file.side_effect = error
        pod = _make_pod()
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))


@pytest.mark.parametrize("check_fails", [False, True], ids=["healthy", "check-fails"])
def test_raise_mode_leaves_a_failed_file_operations_error_if_its_check_finds_nothing(
    monkeypatch, check_fails: bool
):
    # For the provider to retry.
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
    ):
        read_pod = mock_client.return_value.read_namespaced_pod
        if check_fails:
            read_pod.side_effect = ConnectionRefusedError()
        else:
            read_pod.return_value = _k8s_pod(
                uid="uid-OLD", container_name="default", restart_count=0
            )
        read_op.return_value.read_file.side_effect = ConnectionResetError()
        pod = _make_pod()
        with pytest.raises(ConnectionResetError):
            asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))
        read_pod.assert_called_once()


def test_a_check_that_gives_up_still_raises_a_restart_kept_meanwhile(monkeypatch):
    monkeypatch.setenv("INSPECT_POD_RESTART_CHECK", "false")
    pod = _make_pod()

    async def gives_up() -> None:
        pod._restart_error = _restart()
        raise TimeoutError()

    with (
        patch("k8s_sandbox._pod.pod.ReadFileOperation", autospec=True) as read_op,
        patch.object(pod, "check_for_pod_restart", gives_up),
    ):
        read_op.return_value.read_file.side_effect = FileNotFoundError("/x")
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.read_file(pathlib.Path("/x"), io.BytesIO()))


def test_a_later_detection_does_not_replace_the_first_kept():
    pod = _make_pod()
    with patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client:
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-NEW", container_name="default", restart_count=0
        )
        with pytest.raises(PodReplacedError):
            pod._check_for_pod_restart_sync()
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        with pytest.raises(ContainerRestartedError):
            pod._check_for_pod_restart_sync()
    assert isinstance(pod._restart_error, PodReplacedError)


def test_exec_stdio_after_a_restart_was_found_raises_it_without_starting():
    pod = _make_pod()
    pod._restart_error = _restart()
    with patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op:
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec_stdio(["inspect-sandbox-tools", "bridge"], None))
    exec_op.return_value.open_stdio.assert_not_called()


def test_exec_stdio_raises_a_restart_kubernetes_shows_without_starting():
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=1
        )
        with pytest.raises(ContainerRestartedError):
            asyncio.run(
                _make_pod().exec_stdio(["inspect-sandbox-tools", "bridge"], None)
            )
    exec_op.return_value.open_stdio.assert_not_called()


def test_exec_stdio_closes_a_stream_opened_as_a_restart_was_found():
    pod = _make_pod()
    stack = MagicMock()

    def open_stdio(*_args):
        # Another operation finds the restart meanwhile.
        pod._restart_error = _restart()
        return stack, MagicMock()

    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=0
        )
        exec_op.return_value.open_stdio.side_effect = open_stdio
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec_stdio(["inspect-sandbox-tools", "bridge"], None))
    stack.close.assert_called_once()


@pytest.mark.parametrize(("mode", "kept"), [("raise", True), ("warn", False)])
def test_exec_stdio_keeps_a_restart_when_its_stream_says_the_container_stopped(
    mode: str, kept: bool
):
    with (
        patch("k8s_sandbox._pod.op.k8s_client", autospec=True) as mock_client,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
        patch("k8s_sandbox._pod.pod.PodStdio", autospec=True) as stdio,
    ):
        mock_client.return_value.read_namespaced_pod.return_value = _k8s_pod(
            uid="uid-OLD", container_name="default", restart_count=0
        )
        exec_op.return_value.open_stdio.return_value = (MagicMock(), MagicMock())
        pod = _make_pod(mode)
        asyncio.run(pod.exec_stdio(["inspect-sandbox-tools", "bridge"], None))
        # The stream ended with 255 after the command wrote stdout.
        stdio.call_args.kwargs["stopped"]()

    assert isinstance(pod._restart_error, ContainerRestartedError) is kept


@contextlib.contextmanager
def _opening_stdio(pod: Pod, turn: int = 0, returned: bool = False):
    """Pod.exec_stdio on a pod as _restart_found() has it: its operation, and find()."""
    with (
        _restart_found(pod, turn, returned) as find,
        patch("k8s_sandbox._pod.pod.ExecuteOperation", autospec=True) as exec_op,
    ):
        yield exec_op, find


def test_exec_stdio_whose_turn_comes_after_a_restart_was_found_does_not_start():
    pod = _make_pod()
    # Found while its open, its second operation, waited its turn.
    with _opening_stdio(pod, turn=2) as (exec_op, _):
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec_stdio(["inspect-sandbox-tools", "bridge"], None))
    exec_op.return_value.open_stdio.assert_not_called()


def test_exec_stdio_whose_open_fails_as_a_restart_is_found_raises_the_restart():
    pod = _make_pod()
    with _opening_stdio(pod) as (exec_op, find):

        def open_stdio(*_args):
            find()
            raise TimeoutError("the open timed out")

        exec_op.return_value.open_stdio.side_effect = open_stdio
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec_stdio(["inspect-sandbox-tools", "bridge"], None))


def test_exec_stdio_closes_a_stream_off_the_event_loop_if_a_restart_came_with_it():
    # Closing waits for the server's answer, which the event loop must not.
    pod = _make_pod()
    closed = threading.Event()
    closed_on: list[threading.Thread] = []

    def close():
        closed_on.append(threading.current_thread())
        closed.set()

    stack = MagicMock()
    stack.close.side_effect = close

    # Found after the open, its second operation, returned but before this resumed.
    with _opening_stdio(pod, turn=2, returned=True) as (exec_op, _):
        exec_op.return_value.open_stdio.return_value = (stack, MagicMock())
        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod.exec_stdio(["inspect-sandbox-tools", "bridge"], None))

    assert closed.wait(30)
    assert closed_on[0] is not threading.main_thread()


@pytest.mark.parametrize(
    "returned", [False, True], ids=["in-the-worker", "after-the-worker-returned"]
)
def test_a_result_rejected_at_its_last_check_is_discarded(returned: bool):
    pod = _make_pod()
    discarded = threading.Event()

    with _restart_found(pod, turn=1 if returned else 0, returned=True) as find:

        def opens() -> str:
            if not returned:
                find()  # by another operation, while this one ran
            return "a stream"

        with pytest.raises(ContainerRestartedError):
            asyncio.run(pod._run_async(opens, discard=lambda _: discarded.set()))

    assert discarded.wait(30)


def test_exec_stdio_streams_see_a_restart_kept_after_they_opened():
    pod = _make_pod()
    with (
        _opening_stdio(pod) as (exec_op, find),
        patch("k8s_sandbox._pod.pod.PodStdio", autospec=True) as stdio,
    ):
        exec_op.return_value.open_stdio.return_value = (MagicMock(), MagicMock())
        asyncio.run(pod.exec_stdio(["inspect-sandbox-tools", "bridge"], None))
        restarted = stdio.call_args.kwargs["restarted"]

        assert restarted() is None
        find()
        assert isinstance(restarted(), ContainerRestartedError)
