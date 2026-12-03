import ipaddress
import json
import pathlib
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

import k8s_sandbox


@pytest.fixture
def chart_dir() -> Path:
    k8s_src = Path(k8s_sandbox.__file__).parent.resolve()
    return k8s_src / "resources" / "helm" / "agent-env"


@pytest.fixture
def test_resources_dir() -> Path:
    return Path(__file__).parent.resolve() / "resources"


def test_default_chart(chart_dir: Path) -> None:
    documents = _run_helm_template(chart_dir)

    services = _get_documents(documents, "StatefulSet")
    assert services[0]["metadata"]["name"] == "agent-env-my-release-default"
    assert (
        services[0]["spec"]["template"]["spec"]["containers"][0]["image"]
        == "python:3.12-bookworm"
    )
    assert services[0]["spec"]["template"]["metadata"]["labels"][
        "aisi.gov.uk/k8s-sandbox-version"
    ] == _chart_version(chart_dir)
    default_container = next(
        c
        for c in services[0]["spec"]["template"]["spec"]["containers"]
        if c["name"] == "default"
    )
    assert default_container["command"] == [
        "sh",
        "-c",
        "trap '' HUP INT QUIT TERM; while true; do sleep 3600 & wait; done",
    ]


def test_additional_resources(chart_dir: Path, test_resources_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "additional-resources-values.yaml"
    )

    secrets = _get_documents(documents, "Secret")
    assert secrets[0]["metadata"]["name"] == "my-first-secret"
    assert secrets[1]["metadata"]["name"] == "my-second-secret"


def test_templated_additional_resources_inline(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "additional-resources-template-inline-values.yaml",
    )

    secrets = _get_documents(documents, "Secret")
    assert len(secrets) == 1
    assert (
        secrets[0]["metadata"]["name"] == "agent-env-my-release-object-templated-secret"
    )
    assert (
        secrets[0]["metadata"]["labels"]["app.kubernetes.io/instance"] == "my-release"
    )


def test_templated_additional_resources_block(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "additional-resources-template-block-values.yaml",
    )

    cnps = _get_documents(documents, "CiliumNetworkPolicy")
    target = "agent-env-my-release-sandbox-default-external-ingress"
    custom_policy = next(
        (cnp for cnp in cnps if cnp["metadata"]["name"] == target), None
    )
    assert custom_policy is not None

    # Verify selector labels were rendered
    selector_labels = custom_policy["spec"]["endpointSelector"]["matchLabels"]
    assert selector_labels["app.kubernetes.io/name"] == "agent-env"
    assert selector_labels["app.kubernetes.io/instance"] == "my-release"


def test_multiple_ports(chart_dir: Path, test_resources_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "multiple-ports-values.yaml"
    )

    services = _get_documents(documents, "Service")
    service = next(
        service for service in services if "coredns" not in service["metadata"]["name"]
    )
    # When multiple ports are defined, each port must have a name or helm install fails.
    assert service["spec"]["ports"] == [
        {"name": "port-80", "port": 80, "protocol": "TCP"},
        {"name": "port-81", "port": 81, "protocol": "TCP"},
    ]


def test_volumes(chart_dir: Path, test_resources_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "volumes-values.yaml"
    )

    # Verify PVCs.
    pvcs = _get_documents(documents, "PersistentVolumeClaim")
    assert len(pvcs) == 3
    assert pvcs[0]["metadata"]["name"] == "agent-env-my-release-custom-volume"
    assert pvcs[0]["spec"]["resources"]["requests"]["storage"] == "42Mi"
    assert pvcs[1]["metadata"]["name"] == "agent-env-my-release-simple-volume-1"
    assert pvcs[2]["metadata"]["name"] == "agent-env-my-release-simple-volume-2"
    # Verify StatefulSet volume and volumeMounts.
    expected_volume_mounts = yaml.safe_load("""
- mountPath: /manual-volume-mount-path
  name: manual-volume
- mountPath: /simple-volume-mount-path
  name: agent-env-my-release-simple-volume-1
- mountPath: /etc/resolv.conf
  name: resolv-conf
  subPath: resolv.conf
""")
    expected_volumes = yaml.safe_load("""
- name: coredns-config
  configMap:
    name: agent-env-my-release-coredns-configmap
- name: resolv-conf
  configMap:
    name: agent-env-my-release-resolv-conf
- emptyDir: {}
  name: manual-volume
- name: agent-env-my-release-simple-volume-1
  persistentVolumeClaim:
    claimName: agent-env-my-release-simple-volume-1
""")
    services = _get_documents(documents, "StatefulSet")
    assert len(services) == 2
    for service in services:
        template_spec = service["spec"]["template"]["spec"]
        assert template_spec["containers"][0]["volumeMounts"] == expected_volume_mounts
        assert template_spec["volumes"] == expected_volumes


def test_annotations(chart_dir: Path, test_resources_dir: Path) -> None:
    attr_value = "my=!:. '\"value"

    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "volumes-values.yaml",
        f"annotations.myValue={attr_value}",
    )

    for stateful_set in _get_documents(documents, "StatefulSet"):
        assert stateful_set["metadata"]["annotations"]["myValue"] == attr_value
        template = stateful_set["spec"]["template"]
        assert template["metadata"]["annotations"]["myValue"] == attr_value
    for network_policy in _get_documents(documents, "NetworkPolicy"):
        assert network_policy["metadata"]["annotations"]["myValue"] == attr_value
    for pvc in _get_documents(documents, "PersistentVolumeClaim"):
        assert pvc["metadata"]["annotations"]["myValue"] == attr_value
    for service in _get_documents(documents, "Service"):
        assert service["metadata"]["annotations"]["myValue"] == attr_value
    for deployment in _get_documents(documents, "Deployment"):
        assert deployment["metadata"]["annotations"]["myValue"] == attr_value


def test_pod_annotations_reach_only_their_service_pod(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "multiple-services-values.yaml",
        "annotations.shared=release,annotations.both=release,"
        "services.default.dnsRecord=true,services.server.dnsRecord=true,"
        "services.default.podAnnotations.both=default,"
        "services.default.podAnnotations.mine=default,"
        "services.server.podAnnotations.mine=server",
    )

    release = {"shared": "release", "both": "release"}
    pods = {}
    for stateful_set in _get_documents(documents, "StatefulSet"):
        # The StatefulSet itself keeps the top-level annotations alone.
        assert stateful_set["metadata"]["annotations"] == release
        pods[stateful_set["metadata"]["name"]] = stateful_set["spec"]["template"]
    for service in _get_documents(documents, "Service"):
        assert service["metadata"]["annotations"] == release
    assert pods["agent-env-my-release-default"]["metadata"]["annotations"] == {
        "shared": "release",
        "both": "default",
        "mine": "default",
    }
    assert pods["agent-env-my-release-server"]["metadata"]["annotations"] == {
        **release,
        "mine": "server",
    }


def test_termination_grace_period_is_set_per_service(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "multiple-services-values.yaml",
        "services.graceful.image=nginx,"
        "services.graceful.terminationGracePeriodSeconds=1",
    )

    assert {
        stateful_set["metadata"]["name"]: stateful_set["spec"]["template"]["spec"][
            "terminationGracePeriodSeconds"
        ]
        for stateful_set in _get_documents(documents, "StatefulSet")
    } == {
        "agent-env-my-release-default": 0,
        "agent-env-my-release-server": 0,
        "agent-env-my-release-graceful": 1,
    }


@pytest.mark.parametrize(
    "labels",
    [
        pytest.param({}, id="no-labels"),
        pytest.param({"myLabel": "test-label"}, id="one-label"),
        pytest.param(
            {"myLabel": "test-label", "myOtherLabel": "test-other-label"},
            id="two-labels",
        ),
        pytest.param(
            {"labelWithColon": "a: b"},
            id="label-with-colon",
        ),
    ],
)
def test_labels(
    chart_dir: Path, test_resources_dir: Path, labels: dict[str, str]
) -> None:
    set_str = ",".join(f"labels.{key}={value}" for key, value in labels.items())
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "volumes-values.yaml",
        set_str,
    )

    for stateful_set in _get_documents(documents, "StatefulSet"):
        assert labels.items() <= stateful_set["metadata"]["labels"].items()
        template = stateful_set["spec"]["template"]
        assert labels.items() <= template["metadata"]["labels"].items()
    for network_policy in _get_documents(documents, "NetworkPolicy"):
        assert labels.items() <= network_policy["metadata"]["labels"].items()
    for pvc in _get_documents(documents, "PersistentVolumeClaim"):
        assert labels.items() <= pvc["metadata"]["labels"].items()
    for service in _get_documents(documents, "Service"):
        assert labels.items() <= service["metadata"]["labels"].items()
    for deployment in _get_documents(documents, "Deployment"):
        assert labels.items() <= deployment["metadata"]["labels"].items()


def test_no_service_account_by_default(chart_dir: Path) -> None:
    documents = _run_helm_template(chart_dir)

    assert _get_documents(documents, "ServiceAccount") == []
    for stateful_set in _get_documents(documents, "StatefulSet"):
        spec = stateful_set["spec"]["template"]["spec"]
        assert spec["automountServiceAccountToken"] is False
        assert "serviceAccountName" not in spec


def test_service_account_name_uses_existing_account_by_default(
    chart_dir: Path,
) -> None:
    documents = _run_helm_template(chart_dir, set_str="serviceAccountName=my-sa")

    assert _get_documents(documents, "ServiceAccount") == []

    for stateful_set in _get_documents(documents, "StatefulSet"):
        spec = stateful_set["spec"]["template"]["spec"]
        assert spec["automountServiceAccountToken"] is False
        assert spec["serviceAccountName"] == "my-sa"


def test_service_account_creation_requires_opt_in(chart_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, set_str="serviceAccountName=my-sa,serviceAccountCreate=true"
    )

    service_accounts = _get_documents(documents, "ServiceAccount")
    assert len(service_accounts) == 1
    assert service_accounts[0]["metadata"]["name"] == "my-sa"
    assert "app.kubernetes.io/name" in service_accounts[0]["metadata"]["labels"]

    for stateful_set in _get_documents(documents, "StatefulSet"):
        spec = stateful_set["spec"]["template"]["spec"]
        assert spec["serviceAccountName"] == "my-sa"


@pytest.mark.parametrize("service_account_name", ["null", "true", "123"])
def test_service_account_name_preserves_yaml_scalar_strings(
    chart_dir: Path, service_account_name: str
) -> None:
    documents = _run_helm_template(
        chart_dir,
        set_str="serviceAccountCreate=true",
        set_string=f"serviceAccountName={service_account_name}",
    )

    service_accounts = _get_documents(documents, "ServiceAccount")
    assert service_accounts[0]["metadata"]["name"] == service_account_name

    for stateful_set in _get_documents(documents, "StatefulSet"):
        spec = stateful_set["spec"]["template"]["spec"]
        assert spec["serviceAccountName"] == service_account_name


def test_service_account_creation_requires_name(chart_dir: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        _run_helm_template(chart_dir, set_str="serviceAccountCreate=true")


def test_service_account_token_automount_requires_opt_in(chart_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, set_str="automountServiceAccountToken=true"
    )

    for stateful_set in _get_documents(documents, "StatefulSet"):
        spec = stateful_set["spec"]["template"]["spec"]
        assert spec["automountServiceAccountToken"] is True


def test_init_containers(chart_dir: Path, test_resources_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "services-with-init-container.yaml"
    )

    stateful_sets = _get_documents(documents, "StatefulSet")

    expected_bar_name = "agent-env-my-release-bar"
    bar_sets = [s for s in stateful_sets if s["metadata"]["name"] == expected_bar_name]
    assert bar_sets, f"No StatefulSet named {expected_bar_name} found"

    bar_spec = bar_sets[0]["spec"]["template"]["spec"]

    assert "initContainers" in bar_spec, "bar must have initContainers"
    init_containers = bar_spec["initContainers"]
    assert len(init_containers) == 1

    wait_ic = init_containers[0]
    assert wait_ic["name"] == "wait-for-foo-connectivity"
    assert "command" in wait_ic

    cmd_str = " ".join(wait_ic["command"])
    assert "nc -z -v -w5" in cmd_str
    assert "sleep" in cmd_str

    container = bar_spec["containers"][0]
    assert "command" in container
    assert len(container["command"]) > 0


def test_init_containers_with_all_fields(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    """Test init containers support resources, securityContext, etc."""
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "init-container-enhanced-values.yaml"
    )

    stateful_sets = _get_documents(documents, "StatefulSet")

    expected_app_name = "agent-env-my-release-app"
    app_sets = [s for s in stateful_sets if s["metadata"]["name"] == expected_app_name]
    assert app_sets, f"No StatefulSet named {expected_app_name} found"

    app_spec = app_sets[0]["spec"]["template"]["spec"]

    assert "initContainers" in app_spec, "app must have initContainers"
    init_containers = app_spec["initContainers"]
    assert len(init_containers) == 1

    init_container = init_containers[0]
    assert init_container["name"] == "init-with-all-fields"
    assert init_container["image"] == "busybox:1.36"

    # Test imagePullPolicy
    assert init_container["imagePullPolicy"] == "Always"

    # Test workingDir
    assert init_container["workingDir"] == "/tmp"

    # Test resources
    assert "resources" in init_container
    assert init_container["resources"]["limits"]["memory"] == "64Mi"
    assert init_container["resources"]["limits"]["cpu"] == "50m"
    assert init_container["resources"]["requests"]["memory"] == "64Mi"
    assert init_container["resources"]["requests"]["cpu"] == "50m"

    # Test securityContext
    assert "securityContext" in init_container
    assert init_container["securityContext"]["runAsUser"] == 1000
    assert init_container["securityContext"]["runAsNonRoot"] is True
    assert init_container["securityContext"]["allowPrivilegeEscalation"] is False

    # Test command and args
    assert init_container["command"] == ["sh", "-c", 'echo "Init with all fields"']
    assert init_container["args"] == ["--verbose"]

    # Test AGENT_ENV is still injected
    assert "env" in init_container
    agent_env_var = next(
        (e for e in init_container["env"] if e["name"] == "AGENT_ENV"), None
    )
    assert agent_env_var is not None
    assert "agent-env-my-release" in agent_env_var["value"]
    assert {"name": "GREETING", "value": "hello"} in init_container["env"]

    # Test volumeMounts, onto a volume the service declares
    assert init_container["volumeMounts"] == [
        {"name": "shared", "mountPath": "/shared"}
    ]
    assert {"name": "shared", "emptyDir": {}} in app_spec["volumes"]


def test_an_init_container_mounts_a_colon_separated_volume_by_its_name(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    """Regression: the mount kept that name, which no volume of the Pod has."""
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "init-container-volumes-values.yaml"
    )

    spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]

    assert spec["initContainers"][0]["volumeMounts"] == [
        {"name": "env-data", "mountPath": "/data", "readOnly": True},
        # Each names a volume of the Pod, which is the one it means.
        {"name": "env-data", "mountPath": "/generated"},
        {"name": "both", "mountPath": "/declared"},
        {"name": "resolv-conf", "mountPath": "/the-charts-own"},
    ]
    # A template rendered later reads the name as the values gave it.
    read = [c for c in _get_documents(documents, "ConfigMap") if "mounted" in c["data"]]
    assert read[0]["data"] == {"mounted": "data"}


def test_an_init_container_mounts_a_volume_named_as_one_the_chart_left_out(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    """Regression: resolv-conf stayed the chart's where corednsUpstream drops that."""
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "init-container-volumes-values.yaml",
        set_str="corednsUpstream[0]=10.96.0.10",
    )

    spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]

    assert spec["initContainers"][0]["volumeMounts"][3]["name"] == "env-resolv-conf"


def test_resource_requests_and_limits(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "multiple-services-values.yaml"
    )

    stateful_sets = _get_documents(documents, "StatefulSet")
    assert len(stateful_sets) == 2
    for item in stateful_sets:
        container = item["spec"]["template"]["spec"]["containers"][0]
        assert "resources" in container
        assert "limits" in container["resources"]
        assert "requests" in container["resources"]


def test_dns_records_and_ports(chart_dir: Path, test_resources_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "dns-record-values.yaml"
    )

    services = _get_documents(documents, "Service")
    headless_services = [s for s in services if "coredns" not in s["metadata"]["name"]]
    assert len(headless_services) == 3
    assert all(service["spec"]["clusterIP"] == "None" for service in headless_services)
    # a does not get a service.
    b = headless_services[0]
    assert b["metadata"]["name"] == "agent-env-my-release-b"
    assert "ports" not in b["spec"]
    c = headless_services[1]
    assert c["metadata"]["name"] == "agent-env-my-release-c"
    assert "ports" not in c["spec"]
    d = headless_services[2]
    assert d["metadata"]["name"] == "agent-env-my-release-d"
    assert d["spec"]["ports"] == [{"name": "port-80", "port": 80, "protocol": "TCP"}]


def test_quotes_env_var_values(chart_dir: Path, test_resources_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "env-types-values.yaml"
    )

    stateful_sets = _get_documents(documents, "StatefulSet")
    env = stateful_sets[0]["spec"]["template"]["spec"]["containers"][0]["env"]
    # Verify that the env var values are quoted (i.e. strings). Helm install fails
    # if env var values are not strings (even if the values.yaml file used strings).
    assert env[1] == {"name": "A", "value": "1"}
    assert env[2] == {"name": "B", "value": "2"}
    assert env[3] == {"name": "C", "value": "three"}


def test_quotes_bare_scalar_fields(chart_dir: Path, test_resources_dir: Path) -> None:
    spliced = "\nspliced: x"

    documents = _run_helm_template(
        chart_dir, test_resources_dir / "bare-scalar-splice-values.yaml"
    )

    pod_spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    assert pod_spec["runtimeClassName"] == "gvisor" + spliced
    main = next(c for c in pod_spec["containers"] if c["name"] == "default")
    assert main["image"] == "img" + spliced
    assert main["imagePullPolicy"] == "Always" + spliced
    assert main["workingDir"] == "/w" + spliced
    assert {"name": "ENVNAME" + spliced, "value": "v"} in main["env"]
    init = pod_spec["initContainers"][0]
    assert init["name"] == "init" + spliced
    assert init["image"] == "iimg" + spliced
    assert init["imagePullPolicy"] == "Always" + spliced
    assert init["workingDir"] == "/iw" + spliced
    assert {"name": "IENVNAME" + spliced, "value": "v"} in init["env"]
    volume = "agent-env-my-release-vol\nspliced"
    assert {"mountPath": "/data", "name": volume} in main["volumeMounts"]
    claim = {"name": volume, "persistentVolumeClaim": {"claimName": volume}}
    assert claim in pod_spec["volumes"]
    pvc = _get_documents(documents, "PersistentVolumeClaim")[0]
    assert pvc["metadata"]["name"] == volume
    port = _get_documents(documents, "Service")[0]["spec"]["ports"][0]
    assert port["protocol"] == "TCP" + spliced
    egress = next(
        cnp
        for cnp in _get_documents(documents, "CiliumNetworkPolicy")
        if cnp["metadata"]["name"].endswith("-sandbox-egress")
    )["spec"]["egress"]
    protocols = {
        p["port"]: p["protocol"]
        for rule in egress
        for to_ports in rule.get("toPorts", [])
        for p in to_ports["ports"]
    }
    # The chart upper-cases an allowDomainsPorts protocol.
    assert protocols["8008"] == "TCP\nSPLICED: X"
    assert protocols["22"] == "TCP\nSPLICED: X"
    # A `": ` in a domain would close hand-written quotes or, bare, start a mapping.
    domain = 'a": b.org'
    assert {"matchPattern": domain} in _values_at(egress, "dns")[0]
    assert domain in _values_at(egress, "serverNames")[0]


@pytest.mark.parametrize(
    "networks",
    ["", ",networks.net.a=b,services.no.networks[0]=net"],
    ids=["no-networks", "networks"],
)
def test_names_render_as_strings(chart_dir: Path, networks: str) -> None:
    # Unquoted, YAML reads each of these names as a boolean or a number.
    documents = _run_helm_template(
        chart_dir,
        set_str="services.no.image=img,services.no.dnsRecord=true,labels.no=x,"
        "services.123.image=img,services.123.networkIsolated=true,"
        "egressForwarderImage=img,services.no.podAnnotations."
        "inspect-k8s-sandbox/egress-proxy=proxy.123.svc.cluster.local:3128,"
        "serviceAccountCreate=true,serviceAccountName=sa" + networks,
        set_string="global.nameOverride=456",
        release="23456789",
        namespace="123",
    )

    assert set(_values_at(documents, "inspect/service")) == {"default", "no", "123"}
    assert set(_values_at(documents, "app.kubernetes.io/name")) == {"456"}
    assert set(_values_at(documents, "app.kubernetes.io/instance")) == {"23456789"}
    namespaces = _values_at(documents, "io.kubernetes.pod.namespace")
    assert set(namespaces) == {"123", "kube-system"}
    account = _get_documents(documents, "ServiceAccount")[0]
    assert account["metadata"]["namespace"] == "123"
    pods = [s["spec"]["template"] for s in _get_documents(documents, "StatefulSet")]
    assert all(pod["metadata"]["labels"]["no"] == "x" for pod in pods)
    containers = {c["name"] for pod in pods for c in pod["spec"]["containers"]}
    assert containers == {"default", "no", "123", "coredns"}


def test_fails_on_a_value_helm_cannot_render(chart_dir: Path) -> None:
    # Helm's toYaml returns nothing for a DEL in a task's name.
    with pytest.raises(subprocess.CalledProcessError):
        _run_helm_template(chart_dir, set_string="annotations.inspectTaskName=task\x7f")


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("services.default.resources.<<.limits.cpu=7", '"<<" key'),
        ("annotations.inspectTaskName=task\u0085", "U+0085"),
        ("services.default.nodeSelector.zz=x\n\u2028    hostPID: true", "U+2028"),
        ("services.default.nodeSelector.zz=x\n\u2029    hostPID: true", "U+2029"),
    ],
    ids=["merge-key", "next-line", "line-separator", "paragraph-separator"],
)
def test_fails_on_a_value_toyaml_would_change(
    chart_dir: Path, value: str, message: str
) -> None:
    # toYaml writes "<<" back as a merge, U+0085 as a space, the other two as breaks.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(chart_dir, set_string=value)

    assert message in exc_info.value.stderr


def test_only_the_helper_calls_toyaml(chart_dir: Path) -> None:
    # Helm's own toYaml renders nothing where it fails: a block that calls it vanishes.
    calls = [
        template.name
        for template in (chart_dir / "templates").rglob("*")
        if template.is_file()
        for _ in re.finditer(
            r"(?i)toYaml\w*\s+[.$(]|\|\s*\w*toYaml", template.read_text()
        )
    ]

    assert calls == ["_helpers.tpl"]


def test_cluster_default_magic_string(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "cluster-default-runtime-values.yaml"
    )

    stateful_sets = _get_documents(documents, "StatefulSet")
    assert "runtimeClassName" not in stateful_sets[0]["spec"]["template"]["spec"]
    assert "runtimeClassName" not in stateful_sets[1]["spec"]["template"]["spec"]
    assert (
        stateful_sets[2]["spec"]["template"]["spec"]["runtimeClassName"]
        == "my-runtime-class-name"
    )


@pytest.mark.parametrize(
    ("set_str", "expected"),
    [
        ("", {"default": None, "nginx": None}),
        ("priorityClassName=low", {"default": "low", "nginx": "low"}),
    ],
)
def test_priority_class_name(
    chart_dir: Path, set_str: str, expected: dict[str, str | None]
) -> None:
    documents = _run_helm_template(
        chart_dir,
        set_str=",".join(filter(None, ["services.nginx.image=nginx", set_str])),
    )

    assert {
        ss["metadata"]["name"].removeprefix("agent-env-my-release-"): ss["spec"][
            "template"
        ]["spec"].get("priorityClassName")
        for ss in _get_documents(documents, "StatefulSet")
    } == expected


def test_priority_class_name_is_not_per_service(chart_dir: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        _run_helm_template(
            chart_dir,
            set_str="services.nginx.image=nginx,services.nginx.priorityClassName=high",
        )


def test_a_pod_group_holds_every_pod_of_the_release(chart_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, set_str="services.nginx.image=nginx,podGroup.additionalPods=1"
    )

    pods = [
        stateful_set["spec"]["template"]["metadata"]
        for stateful_set in _get_documents(documents, "StatefulSet")
    ]
    assert len(pods) == 2
    for pod in pods:
        # A pod left out or miscounted, and Kueue never admits the group.
        assert pod["labels"]["kueue.x-k8s.io/pod-group-name"] == "agent-env-my-release"
        assert pod["annotations"]["kueue.x-k8s.io/pod-group-total-count"] == "3"
        # Without these Kueue's StatefulSet integration admits each StatefulSet alone.
        assert pod["labels"]["kueue.x-k8s.io/managed"] == "true"
        assert (
            pod["annotations"]["kueue.x-k8s.io/pod-suspending-parent"] != "statefulset"
        )
        # A group not marked as serving gives a finished pod's quota to another release.
        assert pod["annotations"]["kueue.x-k8s.io/pod-group-serving"] == "true"


@pytest.mark.parametrize(
    ("overrides", "expected_coredns_image", "expected_coredns_command"),
    [
        (
            {
                "image": "public.ecr.aws/eks-distro/coredns/coredns:v1.8.3-eks-1-20-22",
                "command": ["/special-dns-command", "special-dns-arg"],
            },
            "public.ecr.aws/eks-distro/coredns/coredns:v1.8.3-eks-1-20-22",
            ["/special-dns-command", "special-dns-arg"],
        ),
        (
            {
                "image": "public.ecr.aws/eks-distro/coredns/coredns:v1.8.3-eks-1-20-22",
            },
            "public.ecr.aws/eks-distro/coredns/coredns:v1.8.3-eks-1-20-22",
            ["/coredns", "-conf", "/etc/coredns/Corefile"],
        ),
        (
            {
                "command": ["/special-dns-command"],
            },
            "coredns/coredns:1.14.6@sha256:900f9c109f7a33545d3c811516e8376df9019147b750f5ce3e254468769176ea",
            ["/special-dns-command"],
        ),
    ],
)
def test_coredns_container(
    chart_dir: Path,
    overrides: dict[str, Any],
    expected_coredns_image: str,
    expected_coredns_command: list[str],
) -> None:
    set_str_parts: list[str] = []
    if "image" in overrides:
        set_str_parts.append(f"corednsImage={overrides['image']}")
    if "command" in overrides:
        set_str_parts.extend(
            [
                f"corednsCommand[{idx_cmd}]={cmd}"
                for idx_cmd, cmd in enumerate(overrides["command"])
            ]
        )
    documents = _run_helm_template(chart_dir, set_str=",".join(set_str_parts))

    stateful_sets = _get_documents(documents, "StatefulSet")
    assert len(stateful_sets) == 1
    corends_container = next(
        (
            container
            for container in stateful_sets[0]["spec"]["template"]["spec"]["containers"]
            if container["name"] == "coredns"
        ),
        None,
    )
    assert corends_container is not None
    assert corends_container["image"] == expected_coredns_image
    assert corends_container["command"] == expected_coredns_command
    assert corends_container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]},
        "readOnlyRootFilesystem": True,
        "runAsGroup": 65532,
        "runAsNonRoot": True,
        "runAsUser": 65532,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    assert corends_container["volumeMounts"] == [
        {
            "mountPath": "/etc/coredns",
            "name": "coredns-config",
            "readOnly": True,
        }
    ]


def test_coredns_upstream_replaces_the_resolv_conf_file_mount(chart_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, set_str="corednsUpstream[0]=10.96.0.10,corednsUpstream[1]=fd00::a"
    )

    pod_spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    assert pod_spec["dnsPolicy"] == "None"
    assert pod_spec["dnsConfig"] == {"nameservers": ["127.0.0.1"]}
    mounts = [m for c in pod_spec["containers"] for m in c.get("volumeMounts") or []]
    assert all("subPath" not in m for m in mounts)
    assert "resolv-conf" not in [v["name"] for v in pod_spec["volumes"]]
    config_maps = {
        cm["metadata"]["name"]: cm for cm in _get_documents(documents, "ConfigMap")
    }
    assert "agent-env-my-release-resolv-conf" not in config_maps
    corefile = config_maps["agent-env-my-release-coredns-configmap"]["data"]["Corefile"]
    assert "forward . 10.96.0.10 fd00::a {" in corefile


def test_a_pod_with_no_network_card_has_no_coredns_sidecar(
    chart_dir: pathlib.Path,
) -> None:
    documents = _run_helm_template(
        chart_dir,
        set_string=r"annotations.sandbox\.amazonaws\.com/network-isolated=true",
    )

    pod_spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    assert [c["name"] for c in pod_spec["containers"]] == ["default"]
    assert [v["name"] for v in pod_spec["volumes"]] == ["resolv-conf"]
    assert "hostAliases" not in pod_spec  # its service asked for no DNS record


def test_a_pod_with_no_network_card_finds_itself_under_its_names(
    chart_dir: pathlib.Path,
) -> None:
    documents = _run_helm_template(
        chart_dir,
        # Unquoted, `no` would be no name.
        set_str="services.default.additionalDnsRecords={site.test,no}",
        set_string=r"annotations.sandbox\.amazonaws\.com/network-isolated=true",
    )

    pod_spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    names = ["default", "agent-env-my-release-default", "site.test", "no"]
    assert pod_spec["hostAliases"] == [{"ip": "127.0.0.1", "hostnames": names}]


def test_a_pod_with_no_network_card_keeps_its_names_within_the_line_musl_reads(
    chart_dir: pathlib.Path,
) -> None:
    # The line is 127.0.0.1, the service's two names and the records, a tab between.
    def render(last: int) -> None:
        name = ("a" * 63 + ".") * 4  # labels as long as DNS allows
        records = f"{{{name[:253]},{name[:last]}}}"
        _run_helm_template(
            chart_dir,
            set_str=f"services.default.additionalDnsRecords={records}",
            set_string=r"annotations.sandbox\.amazonaws\.com/network-isolated=true",
        )

    render(209)  # 510 bytes
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        render(210)
    assert "here 511 bytes" in exc_info.value.stderr


def test_a_service_from_additional_resources_resolves_by_its_own_name(
    chart_dir: pathlib.Path,
) -> None:
    documents = _run_helm_template(
        chart_dir, set_str="additionalResourceDnsRecords={proxy}"
    )

    corefile = next(
        cm["data"]["Corefile"]
        for cm in _get_documents(documents, "ConfigMap")
        if cm["metadata"]["name"] == "agent-env-my-release-coredns-configmap"
    )
    # An exact rule: CoreDNS answers under the name asked, without the namespace.
    assert (
        "rewrite name exact agent-env-my-release-proxy "
        "agent-env-my-release-proxy.default.svc.cluster.local\n"
    ) in corefile


def test_a_dns_record_that_would_add_to_the_corefile_is_refused(
    chart_dir: pathlib.Path,
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as e:
        _run_helm_template(
            chart_dir, set_str="additionalResourceDnsRecords={proxy x.example}"
        )

    assert "additionalResourceDnsRecords" in e.value.stderr


def test_coredns_upstream_defaults_to_the_kubelet_resolv_conf(chart_dir: Path) -> None:
    documents = _run_helm_template(chart_dir)

    pod_spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    assert "dnsPolicy" not in pod_spec
    corefile = next(
        cm["data"]["Corefile"]
        for cm in _get_documents(documents, "ConfigMap")
        if cm["metadata"]["name"] == "agent-env-my-release-coredns-configmap"
    )
    assert "forward . /etc/resolv.conf {" in corefile


@pytest.mark.parametrize(
    "upstream",
    [
        "10.96.0.10",
        "fd00::a",
        "::",
        "fe80::1",
        "1:2:3:4:5:6:7::",
        "::ffff:10.0.0.1",
        "64:ff9b::192.0.2.1",
        # CoreDNS exits on the next two, and a sandbox would wait for it until timeout.
        "999.999.999.999",
        "..",
        ":::",
        "1:2:3:4:5:6:7::8:9",
        "1::2::3",
        "01.2.3.4",
        "10.0.0",
        "::ffff:999.0.0.1",
        "evil}",
    ],
)
def test_coredns_upstream_accepts_exactly_ip_addresses(
    chart_dir: Path, upstream: str
) -> None:
    try:
        ipaddress.ip_address(upstream)
        is_address = True
    except ValueError:
        is_address = False

    try:
        _run_helm_template(chart_dir, set_string=f"corednsUpstream[0]={upstream}")
        accepted = True
    except subprocess.CalledProcessError as e:
        assert "corednsUpstream" in e.stderr
        accepted = False

    assert accepted == is_address


def test_coredns_startup_probe_uses_the_ready_port(chart_dir: Path) -> None:
    documents = _run_helm_template(chart_dir, set_str="corednsReadyPort=19000")

    containers = _get_documents(documents, "StatefulSet")[0]["spec"]["template"][
        "spec"
    ]["containers"]
    coredns = next(c for c in containers if c["name"] == "coredns")
    assert {"containerPort": 19000, "protocol": "TCP", "name": "dns-ready"} in coredns[
        "ports"
    ]
    assert coredns["startupProbe"]["httpGet"] == {"path": "/ready", "port": "dns-ready"}
    assert "readinessProbe" not in coredns
    corefile = next(
        cm["data"]["Corefile"]
        for cm in _get_documents(documents, "ConfigMap")
        if cm["metadata"]["name"] == "agent-env-my-release-coredns-configmap"
    )
    assert "ready :19000\n" in corefile
    assert "bind 127.0.0.1" in corefile


@pytest.mark.parametrize("port", ["53", "0", "70000"])
def test_coredns_ready_port_rejects_unusable_ports(chart_dir: Path, port: str) -> None:
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(chart_dir, set_str=f"corednsReadyPort={port}")
    assert "corednsReadyPort" in exc_info.value.stderr


def test_coredns_security_context_can_be_overridden(chart_dir: Path) -> None:
    # An image which cannot run under the hardened default needs an escape hatch other
    # than forking the chart. Overriding one field merges rather than replaces, so the
    # rest of the hardening survives.
    documents = _run_helm_template(
        chart_dir, set_str="corednsSecurityContext.runAsUser=1000"
    )

    stateful_sets = _get_documents(documents, "StatefulSet")
    corends_container = next(
        container
        for container in stateful_sets[0]["spec"]["template"]["spec"]["containers"]
        if container["name"] == "coredns"
    )
    assert corends_container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]},
        "readOnlyRootFilesystem": True,
        "runAsGroup": 65532,
        "runAsNonRoot": True,
        "runAsUser": 1000,
        "seccompProfile": {"type": "RuntimeDefault"},
    }


_EGRESS_PROXY = "inspect-k8s-sandbox/egress-proxy=proxy.default.svc.cluster.local.:3128"
_FORWARDER = "egress-forwarder-with-a-name-too-long-for-any-service-to-share"
_REDIRECT = "egress-redirector-with-a-name-too-long-for-any-service-to-share"


def test_egress_proxy_annotation_puts_the_forwarder_ahead_of_the_pod(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "multiple-services-values.yaml",
        "egressForwarderImage=vsock-egress:1,"
        "services.default.initContainers[0].name=setup,"
        "services.default.initContainers[0].image=busybox",
        f"services.default.podAnnotations.{_EGRESS_PROXY}",
    )

    pods = {
        stateful_set["metadata"]["name"]: stateful_set["spec"]["template"]["spec"]
        for stateful_set in _get_documents(documents, "StatefulSet")
    }
    # A sidecar: started before `setup` and the service, restarted if it ends.
    forwarder, setup = pods["agent-env-my-release-default"]["initContainers"]
    assert (forwarder["name"], setup["name"]) == (_FORWARDER, "setup")
    assert forwarder["restartPolicy"] == "Always"
    # The service starts once the probe finds the key where the forwarder keeps it.
    [mount] = forwarder["volumeMounts"]
    key = forwarder["command"][-2:]
    assert forwarder["startupProbe"]["exec"]["command"][-2:] == key
    assert mount["name"] == "egress-forwarder-key"
    assert key[1].startswith(mount["mountPath"] + "/")
    # It alone may open the vsock: not root, no capability, the node's profile.
    security = forwarder["securityContext"]
    assert security["runAsUser"] == 65532
    assert security["capabilities"] == {"drop": ["ALL"]}
    assert security["seccompProfile"] == {
        "type": "Localhost",
        "localhostProfile": "profiles/vsock-egress.json",
    }
    # A pod that names no proxy has no worker on its node, so no forwarder either.
    assert "initContainers" not in pods["agent-env-my-release-server"]


def test_egress_proxy_annotation_can_name_a_service_of_the_release(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "egress-proxy-values.yaml"
    )

    pod = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]
    assert pod["metadata"]["annotations"]["inspect-k8s-sandbox/egress-proxy"] == (
        "agent-env-my-release-egress-proxy.default.svc.cluster.local.:3128"
    )
    assert pod["spec"]["initContainers"][0]["name"] == _FORWARDER


def test_no_service_can_share_the_egress_forwarders_container_name(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "egress-proxy-values.yaml",
        f"global.fullnameOverride=x,services.{_FORWARDER}.image=busybox",
    )

    [of_that_name] = [
        owner["metadata"]["name"]
        for owner in _get_documents(documents, "StatefulSet")
        if owner["spec"]["template"]["spec"]["containers"][0]["name"] == _FORWARDER
    ]
    # Kubernetes takes 63 characters of a container's name, and of a StatefulSet's.
    assert len(_FORWARDER) <= 63 < len(of_that_name)


@pytest.mark.parametrize("card", [False, True])
def test_a_pod_with_the_egress_forwarder_is_of_the_guaranteed_qos_class(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path, card: bool
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "egress-proxy-values.yaml",
        set_string=None if card else f"services.default.podAnnotations.{_NO_CARD}",
    )

    pod = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    # Kubernetes asks it of every container: CPU and memory, requests equal to limits.
    for container in pod["initContainers"] + pod["containers"]:
        resources = container["resources"]
        assert resources["requests"] == resources["limits"], container["name"]
        assert {"cpu", "memory"} <= resources["limits"].keys(), container["name"]


def test_egress_proxy_annotation_needs_the_forwarder_image(
    chart_dir: pathlib.Path,
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir, set_string=f"services.default.podAnnotations.{_EGRESS_PROXY}"
        )
    assert "egressForwarderImage" in exc_info.value.stderr


@pytest.mark.parametrize(
    "proxy",
    [
        pytest.param("10.0.0.9:3128", id="an address"),
        pytest.param("proxy.other.svc.cluster.local:3128", id="another namespace"),
        pytest.param("proxy.default.svc.cluster.local", id="no port"),
        pytest.param("-x-.default.svc.cluster.local:3128", id="no Service's name"),
        # Cilium reads port 0 as every port: the pod's one policy would bound nothing.
        pytest.param("proxy.default.svc.cluster.local:0", id="port 0"),
        pytest.param("proxy.default.svc.cluster.local:03128", id="a leading zero"),
        pytest.param("proxy.default.svc.cluster.local:65536", id="past the last port"),
        pytest.param("proxy.default.svc.cluster.local:123456", id="six digits"),
    ],
)
def test_egress_proxy_annotation_names_a_service_of_the_namespace_and_a_port(
    chart_dir: pathlib.Path, proxy: str
) -> None:
    # The policy is cut from the name and port.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir,
            set_str="egressForwarderImage=vsock-egress:1",
            set_string="services.default.podAnnotations."
            f"inspect-k8s-sandbox/egress-proxy={proxy}",
        )
    assert "<service>.default.svc.cluster.local:<port>" in exc_info.value.stderr


def _render_mount(
    chart_dir: pathlib.Path, container: str, mount: str, *annotations: str
) -> list[dict[str, Any]]:
    its = "services.default.podAnnotations."
    return _run_helm_template(
        chart_dir,
        set_str="egressForwarderImage=vsock-egress:1,"
        "services.default.initContainers[0].name=setup,"
        "services.default.initContainers[0].image=busybox,"
        "extraContainers[0].name=relay,extraContainers[0].image=relay:1,"
        # Two volumes of its own, which lift no refusal.
        "services.default.volumes[0].name=scratch,"
        "services.default.volumes[1]=data:/data,"
        f"{container}.volumeMounts[0].name={mount},"
        f"{container}.volumeMounts[0].mountPath=/mnt",
        set_string=",".join(its + annotation for annotation in annotations),
    )


@pytest.mark.parametrize(
    "container",
    ["services.default", "services.default.initContainers[0]", "extraContainers[0]"],
)
def test_no_other_container_can_mount_the_egress_forwarders_key(
    chart_dir: pathlib.Path, container: str
) -> None:
    # Whoever reads the key can open streams to the node as the forwarder.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _render_mount(chart_dir, container, "egress-forwarder-key", _EGRESS_PROXY)
    assert "egress-forwarder-key" in exc_info.value.stderr


_NO_CARD = r"sandbox\.amazonaws\.com/network-isolated=true"


@pytest.mark.parametrize(
    ("container", "annotations"),
    [
        pytest.param("services.default", [_NO_CARD], id="its-own"),
        pytest.param(
            "services.default.initContainers[0]",
            [_NO_CARD, _EGRESS_PROXY],
            id="init-in-a-pod-that-names-a-proxy",
        ),
    ],
)
def test_a_pod_with_no_network_card_cannot_mount_the_dns_sidecars_volume(
    chart_dir: pathlib.Path, container: str, annotations: list[str]
) -> None:
    # No DNS sidecar, so no such volume: the API server refused the mount mid-install.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _render_mount(chart_dir, container, "coredns-config", *annotations)

    assert "services.default mounts the volume coredns-config" in exc_info.value.stderr


def test_a_pod_with_a_network_card_may_still_mount_coredns_config(
    chart_dir: pathlib.Path,
) -> None:
    # The refusal is for a pod with no DNS sidecar alone: main renders this mount.
    _render_mount(chart_dir, "services.default", "coredns-config")


@pytest.mark.parametrize(
    "declared",
    [
        pytest.param(
            "services.default.volumes[0].name=coredns-config,"
            "services.default.volumes[0].emptyDir.medium=Memory",
            id="by-name",
        ),
        # A colon-separated volume takes the release's full name before its own.
        pytest.param(
            "global.fullnameOverride=coredns,services.default.volumes[0]=config:/data",
            id="by-a-generated-name",
        ),
    ],
)
def test_a_pod_with_no_network_card_may_mount_a_coredns_config_volume_of_its_own(
    chart_dir: pathlib.Path, declared: str
) -> None:
    # The volume is one the service declares itself: main renders this mount.
    _run_helm_template(
        chart_dir,
        set_str=f"{declared},"
        "services.default.volumeMounts[0].name=coredns-config,"
        "services.default.volumeMounts[0].mountPath=/mnt",
        set_string=f"services.default.podAnnotations.{_NO_CARD}",
    )


@pytest.mark.parametrize(
    ("named", "refusal"),
    [
        pytest.param("volumeMounts[0].name=123", "mounts a volume named 123: quote"),
        # Before any name is compared: in a pod that names a proxy main failed there.
        pytest.param(
            f"podAnnotations.{_EGRESS_PROXY},egressForwarderImage=vsock-egress:1,"
            "services.default.volumeMounts[0].name=123",
            "mounts a volume named 123: quote",
        ),
        pytest.param("volumeMounts[0].mountPath=/mnt", "mounts a volume with no name"),
        pytest.param("volumes[0].name=123", "has a volume named 123: quote the name"),
        pytest.param("volumes[0].emptyDir.medium=Memory", "has a volume with no name"),
        # On one line, as JSON: the client reads Helm's error for whole lines of Helm's.
        pytest.param("volumeMounts[0].name={a\nb}", r'mounts a volume named ["a\nb"]:'),
        pytest.param("volumes[0].name={a\nb}", r'has a volume named ["a\nb"]: quote'),
    ],
)
def test_a_volume_or_a_mount_whose_name_is_no_text_is_refused(
    chart_dir: pathlib.Path, named: str, refusal: str
) -> None:
    # Kubernetes takes neither for a name: the API server refused it mid-install.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(chart_dir, set_str=f"services.default.{named}")

    assert f"services.default {refusal}" in exc_info.value.stderr


def test_an_isolated_service_cannot_name_an_egress_proxy(
    chart_dir: pathlib.Path,
) -> None:
    # Its deny of all egress would stand beside the policy that lets it reach the proxy.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir,
            set_str="egressForwarderImage=vsock-egress:1,"
            "services.default.networkIsolated=true",
            set_string=f"services.default.podAnnotations.{_EGRESS_PROXY}",
        )
    assert "services.default.networkIsolated" in exc_info.value.stderr


def test_a_service_with_egress_none_takes_none_of_the_releases_grants(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    # A pair with `egress: none`, beside a granted service and one that names a proxy.
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "multiple-services-values.yaml",
        "allowEntities[0]=world,allowDomains[0]=pypi.org,allowCIDR[0]=203.0.113.0/24,"
        "egressForwarderImage=vsock-egress:1,services.proxied.image=nginx,"
        "services.server.egress=none,services.other.image=nginx,"
        "services.other.egress=none",
        "services.proxied.podAnnotations.inspect-k8s-sandbox/egress-proxy="
        "proxy.sandboxes.svc.cluster.local.:3128",
        namespace="sandboxes",
    )

    policies = _get_documents(documents, "CiliumNetworkPolicy")
    egress = {
        service: [
            policy
            for policy in policies
            if "egress" in policy["spec"] and _selects(policy, service)
        ]
        for service in ("default", "proxied", "server", "other")
    }
    # One egress policy each: a second one that selected `server` would add its grants.
    assert {
        service: [
            policy["metadata"]["name"].removeprefix("agent-env-my-release-")
            for policy in selecting
        ]
        for service, selecting in egress.items()
    } == {
        "default": ["sandbox-egress"],
        "proxied": ["svc-proxied-egress-proxy"],
        "server": ["svc-server-egress"],
        "other": ["svc-other-egress"],
    }
    [granted], [own] = egress["default"], egress["server"]
    release = granted["spec"]["endpointSelector"]["matchLabels"]
    # Within this release alone: other samples run services of the same name beside it.
    assert own["spec"]["endpointSelector"] == {
        "matchLabels": release | {"inspect/service": "server"}
    }
    rules = own["spec"]["egress"]
    # None of the release's grants: no entity, domain or range.
    assert {key for rule in rules for key in rule} == {"toEndpoints", "toPorts"}
    assert [
        pattern
        for rule in rules
        for port in rule.get("toPorts", ())
        for pattern in port["rules"]["dns"]
    ] == [{"matchPattern": "*.sandboxes.svc.cluster.local"}]
    # Past DNS, the release's services alone: its other pods include an egress proxy.
    [[siblings]] = [rule["toEndpoints"] for rule in rules if "toPorts" not in rule]
    assert siblings == {
        "matchLabels": release,
        "matchExpressions": [{"key": "inspect/service", "operator": "Exists"}],
    }
    # Whatever another policy that selects the pod allows it.
    assert own["spec"]["egressDeny"] == [{"toEntities": ["world"]}]


def test_a_service_with_its_own_egress_list_takes_it_in_place_of_the_releases(
    chart_dir: pathlib.Path,
) -> None:
    documents = _run_helm_template(
        chart_dir,
        set_str="allowEntities[0]=world,allowDomains[0]=pypi.org,"
        "allowCIDR[0]=203.0.113.0/24,allowDomainsPorts[0].port=22,"
        "services.default.egress.allowDomains[0]=*.example.com,"
        "services.default.egress.allowEntities[0]=kube-apiserver,"
        "services.default.egress.allowCIDR[0]=198.51.100.0/24",
        namespace="sandboxes",
    )

    # One egress policy: sandbox-egress beside it would add the release's grants.
    [own] = [
        policy
        for policy in _get_documents(documents, "CiliumNetworkPolicy")
        if "egress" in policy["spec"] and _selects(policy, "default")
    ]
    rules = own["spec"]["egress"]
    assert [
        pattern
        for rule in rules
        for port in rule.get("toPorts", ())
        for pattern in port.get("rules", {}).get("dns", ())
    ] == [
        {"matchPattern": "*.sandboxes.svc.cluster.local"},
        {"matchPattern": "*.example.com"},
    ]
    # Its own alone: the name on 443 and 80, where the request has to name it.
    assert [rule for rule in rules if "toEndpoints" not in rule] == [
        {
            "toFQDNs": [{"matchPattern": "*.example.com"}],
            "toPorts": [
                {
                    "ports": [{"port": "443", "protocol": "TCP"}],
                    "serverNames": ["*.example.com"],
                },
                {
                    "ports": [{"port": "80", "protocol": "TCP"}],
                    "rules": {
                        "http": [{"host": "(?i)^[^.]+[.]example[.]com(:[0-9]+)?$"}]
                    },
                },
            ],
        },
        {"toEntities": ["kube-apiserver"]},
        {"toCIDR": ["198.51.100.0/24"]},
    ]
    # A deny of the world would take its own range and name with it.
    assert "egressDeny" not in own["spec"]


@pytest.mark.parametrize(
    ("egress", "grant", "lookups"),
    [
        ("allowEntities[0]=world", {"toEntities": ["world"]}, ["*"]),
        ("allowCIDR[0]=198.51.100.0/24", {"toCIDR": ["198.51.100.0/24"]}, []),
    ],
    ids=["the world", "a range"],
)
def test_a_service_that_lists_one_kind_of_grant_takes_it(
    chart_dir: pathlib.Path, egress: str, grant: dict[str, Any], lookups: list[str]
) -> None:
    documents = _run_helm_template(
        chart_dir, set_str=f"services.default.egress.{egress}", namespace="sandboxes"
    )

    [own] = [
        policy
        for policy in _get_documents(documents, "CiliumNetworkPolicy")
        if "egress" in policy["spec"] and _selects(policy, "default")
    ]
    rules = own["spec"]["egress"]
    assert [rule for rule in rules if "toEndpoints" not in rule] == [grant]
    # The world is every name: without the lookups, no program would find an address.
    assert [
        pattern["matchPattern"]
        for rule in rules
        for port in rule.get("toPorts", ())
        for pattern in port["rules"]["dns"]
    ] == ["*.sandboxes.svc.cluster.local", *lookups]
    # A deny of the world would take the grant with it.
    assert "egressDeny" not in own["spec"]


@pytest.mark.parametrize(
    "egress", [{}, {"allowDomains": []}], ids=["no list", "an empty list"]
)
def test_a_service_whose_egress_names_nothing_takes_no_grant(
    chart_dir: pathlib.Path, tmp_path: pathlib.Path, egress: dict[str, Any]
) -> None:
    values = tmp_path / "values.yaml"
    values.write_text(
        yaml.safe_dump(
            {"allowEntities": ["world"], "services": {"default": {"egress": egress}}}
        )
    )

    documents = _run_helm_template(chart_dir, values)

    # Read as unset, the service would take the release's grants.
    [own] = [
        policy
        for policy in _get_documents(documents, "CiliumNetworkPolicy")
        if "egress" in policy["spec"] and _selects(policy, "default")
    ]
    assert own["metadata"]["name"] == "agent-env-my-release-svc-default-egress"
    assert own["spec"]["egressDeny"] == [{"toEntities": ["world"]}]


@pytest.mark.parametrize(
    "egress",
    ["services.default.egress=none", "services.default.egress.allowDomains[0]=a.com"],
    ids=["none", "a list"],
)
def test_a_service_with_its_own_egress_cannot_name_an_egress_proxy(
    chart_dir: pathlib.Path, egress: str
) -> None:
    # The proxy's policy beside its own would let it reach the proxy's hosts.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir,
            set_str=f"egressForwarderImage=vsock-egress:1,{egress}",
            set_string=f"services.default.podAnnotations.{_EGRESS_PROXY}",
        )
    assert "services.default.egress keeps the pod" in exc_info.value.stderr


def test_a_service_on_no_network_cannot_list_its_own_egress(
    chart_dir: pathlib.Path,
) -> None:
    isolated = "services.default.networkIsolated=true,services.default.egress"
    # Installed, the deny of all egress wins, and the pod reaches nothing it lists.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(chart_dir, set_str=f"{isolated}.allowDomains[0]=pypi.org")
    assert "could not reach what its egress lists" in exc_info.value.stderr

    # `none` lists nothing for the deny to contradict.
    _run_helm_template(chart_dir, set_str=f"{isolated}=none")


def test_a_service_with_egress_none_takes_its_policy_where_nothing_is_granted(
    chart_dir: pathlib.Path,
) -> None:
    documents = _run_helm_template(chart_dir, set_str="services.default.egress=none")

    # Left out of sandbox-egress and given no policy, a pod has no egress policy at all.
    assert [
        policy["metadata"]["name"]
        for policy in _get_documents(documents, "CiliumNetworkPolicy")
        if "egress" in policy["spec"] and _selects(policy, "default")
    ] == ["agent-env-my-release-svc-default-egress"]


@pytest.mark.parametrize(
    "egress",
    [
        "services.default.egress=internet",
        "services.default.egress[0]=pypi.org",
        "services.default.egress.allowDomainsPorts[0].port=22",
    ],
    ids=["another word", "a bare list", "a key of the release's alone"],
)
def test_an_egress_the_chart_cannot_read_is_refused(
    chart_dir: pathlib.Path, egress: str
) -> None:
    # Rendered, each would be `none`: the template reads a list off a mapping alone.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(chart_dir, set_str=egress)
    assert "values don't meet the specifications of the schema" in exc_info.value.stderr


@pytest.mark.parametrize(
    ("annotations", "named_by"),
    [
        pytest.param("services.default.podAnnotations", ["default"], id="a service"),
        pytest.param("annotations", ["default", "server"], id="every pod"),
    ],
)
def test_a_pod_that_names_an_egress_proxy_reaches_only_that_name_and_port(
    chart_dir: pathlib.Path,
    test_resources_dir: pathlib.Path,
    annotations: str,
    named_by: list[str],
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "multiple-services-values.yaml",
        "egressForwarderImage=vsock-egress:1",
        f"{annotations}.{_EGRESS_PROXY}",
    )

    policies = _get_documents(documents, "CiliumNetworkPolicy")
    # Every egress policy that selects each pod: with none, Cilium allows all egress.
    assert {
        service: [
            policy["metadata"]["name"].removeprefix("agent-env-my-release-")
            for policy in policies
            if "egress" in policy["spec"] and _selects(policy, service)
        ]
        for service in ("default", "server")
    } == {
        service: [
            f"svc-{service}-egress-proxy" if service in named_by else "sandbox-egress"
        ]
        for service in ("default", "server")
    }
    # Two rules and no more: the proxy's own name looked up, its port on the release.
    dns, proxy = next(
        policy["spec"]["egress"]
        for policy in policies
        if policy["metadata"]["name"].endswith("-svc-default-egress-proxy")
    )
    assert dns["toPorts"][0]["rules"] == {
        "dns": [{"matchName": "proxy.default.svc.cluster.local"}]
    }
    assert proxy["toPorts"] == [{"ports": [{"port": "3128", "protocol": "TCP"}]}]
    (pods,) = proxy["toEndpoints"]
    assert pods["matchLabels"]["app.kubernetes.io/instance"] == "my-release"


@pytest.mark.parametrize(
    "named",
    [
        pytest.param(None, id="no service names a proxy"),
        pytest.param(f"services.default.podAnnotations.{_EGRESS_PROXY}", id="one does"),
    ],
)
def test_the_release_opens_nothing_to_a_pod_that_is_no_service_of_it(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path, named: str | None
) -> None:
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "multiple-services-values.yaml",
        "egressForwarderImage=vsock-egress:1",
        named,
    )

    # An egress proxy that additionalResources adds carries the release's labels: under
    # the services' grants it would reach the release's pods and look up their names,
    # and under no egress policy at all it would reach anything.
    assert [
        policy["spec"]["egress"]
        for policy in _get_documents(documents, "CiliumNetworkPolicy")
        if "egress" in policy["spec"] and _selects(policy, None)
    ] == [[{}]]


_SIBLINGS = "inspect-k8s-sandbox/egress-siblings"
_SERVED = "inspect-k8s-sandbox/ingress-ports"


def _sibling_pods(
    chart_dir: pathlib.Path,
    test_resources_dir: pathlib.Path,
    set_string: str | None,
    set_str: str | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """The pod of each service of four on two networks, and the release's policies."""
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "sibling-relay-values.yaml",
        set_str,
        set_string,
    )
    pods = {
        stateful_set["metadata"]["name"].removeprefix("agent-env-my-release-"): (
            stateful_set["spec"]["template"]
        )
        for stateful_set in _get_documents(documents, "StatefulSet")
    }
    return pods, _get_documents(documents, "CiliumNetworkPolicy")


def test_a_pod_with_no_network_card_reaches_the_siblings_on_its_networks(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    pods, _ = _sibling_pods(chart_dir, test_resources_dir, f"annotations.{_NO_CARD}")

    def service(name: str, address: str) -> tuple[dict[str, Any], str]:
        fullname = f"agent-env-my-release-{name}"
        return (
            {"ip": address, "hostnames": [name, fullname]},
            f"{address}={fullname}.default.svc.cluster.local.",
        )

    default, game, hidden = (
        service("default", "198.18.0.1"),
        service("game", "198.18.0.2"),
        service("hidden", "198.18.0.3"),
    )
    # A name resolves only where its service shares a network: `hidden` is off `front`.
    assert {
        name: (
            pod["spec"]["hostAliases"][1:],
            pod["metadata"]["annotations"].get(_SIBLINGS),
            pod["metadata"]["annotations"].get(_SERVED),
        )
        for name, pod in pods.items()
    } == {
        "default": ([game[0]], game[1], "*"),
        # As its ingress policy has it with a network card: the TCP port it declares.
        "game": ([default[0], hidden[0]], f"{default[1]},{hidden[1]}", "8000"),
        "hidden": ([game[0]], game[1], "*"),
        "offline": ([], None, None),
    }
    # The rule is in place, and its container gone, before `setup` runs its image.
    forwarder, redirect, setup = pods["default"]["spec"]["initContainers"]
    assert (forwarder["name"], redirect["name"], setup["name"]) == (
        _FORWARDER,
        _REDIRECT,
        "setup",
    )
    assert redirect["command"] == ["/vsock-egress", "redirect"]
    assert redirect["image"] == forwarder["image"]
    # It ends before them: one that restarted would hold NET_ADMIN beside the task.
    assert "restartPolicy" not in redirect
    # Whole, as an admission rule pins it: root for the nft rules, and NET_ADMIN alone.
    assert json.dumps(redirect["securityContext"], sort_keys=True) == json.dumps(
        {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"], "add": ["NET_ADMIN"]},
            "readOnlyRootFilesystem": True,
            "runAsUser": 0,
            "runAsGroup": 0,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        sort_keys=True,
    )
    # The pod keeps the Guaranteed class its forwarder leaves it.
    assert redirect["resources"]["requests"] == redirect["resources"]["limits"]
    assert {"cpu", "memory"} <= redirect["resources"]["limits"].keys()
    # A service on no network has nothing to carry: no forwarder, and no worker.
    assert "initContainers" not in pods["offline"]["spec"]
    # With no proxy either, its forwarder still mounts the volume that holds its key.
    assert [v["name"] for v in pods["default"]["spec"]["volumes"]].count(
        "egress-forwarder-key"
    ) == 1


def test_a_siblings_additional_dns_records_lead_to_it_too(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    pods, _ = _sibling_pods(
        chart_dir,
        test_resources_dir,
        f"annotations.{_NO_CARD}",
        "services.game.additionalDnsRecords={game.test}",
    )

    (game,) = pods["default"]["spec"]["hostAliases"][1:]
    assert (game["ip"], game["hostnames"][2:]) == ("198.18.0.2", ["game.test"])


def test_a_siblings_names_keep_within_the_line_musl_reads_after_its_address(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    name = ("a" * 63 + ".") * 4  # labels as long as DNS allows
    # 510 bytes after 127.0.0.1 in its own pod: one more after its address elsewhere.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _sibling_pods(
            chart_dir,
            test_resources_dir,
            f"annotations.{_NO_CARD}",
            f"services.game.additionalDnsRecords={{{name[:253]},{name[:215]}}}",
        )
    assert "services.game.additionalDnsRecords" in exc_info.value.stderr
    assert "here 511 bytes" in exc_info.value.stderr


def test_an_isolated_service_is_no_sibling_where_the_release_has_no_networks(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    pods, policies = _sibling_pods(
        chart_dir, test_resources_dir, f"annotations.{_NO_CARD}", "networks=null"
    )

    # With no network declared every service reaches every other, but `offline`.
    assert {
        name: [alias["hostnames"][0] for alias in pod["spec"]["hostAliases"][1:]]
        for name, pod in pods.items()
    } == {
        "default": ["game", "hidden"],
        "game": ["default", "hidden"],
        "hidden": ["default", "game"],
        "offline": [],
    }
    # `game` declares ports, so its one policy names what it admits: its worker's too.
    (game,) = (
        policy["spec"]
        for policy in policies
        if policy["metadata"]["name"] == "agent-env-my-release-svc-game-ingress"
    )
    # In a rule of its own: Cilium takes 40 ports in one, and `game` may declare 40.
    assert game["ingress"][0]["toPorts"][1:] == [
        {"ports": [{"port": "3134", "protocol": "TCP"}]}
    ]


@pytest.mark.parametrize(
    "set_string",
    [
        pytest.param(None, id="a network card"),
        pytest.param(
            f"annotations.{_NO_CARD},egressForwarderImage=", id="no forwarder image"
        ),
    ],
)
def test_siblings_are_carried_only_for_a_pod_with_no_network_card_and_a_forwarder(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path, set_string: str | None
) -> None:
    pods, policies = _sibling_pods(chart_dir, test_resources_dir, set_string)

    assert [
        name
        for name, pod in pods.items()
        if {_SIBLINGS, _SERVED} & pod["metadata"]["annotations"].keys()
        or _REDIRECT in [c["name"] for c in pod["spec"].get("initContainers", [])]
        or [a for a in pod["spec"].get("hostAliases", []) if a["ip"] != "127.0.0.1"]
    ] == []
    assert "3134" not in str(policies)


@pytest.mark.parametrize(
    ("protocol", "relayed"),
    [
        pytest.param(
            "TCP", {"default": _SIBLINGS, "game": _SERVED, "hidden": _SIBLINGS}
        ),
        # No sibling of `game` has a DNS record, and it takes no TCP: nothing to carry.
        pytest.param("UDP", {}),
    ],
)
def test_a_pod_runs_the_forwarder_only_where_its_node_starts_it_a_worker(
    chart_dir: pathlib.Path,
    test_resources_dir: pathlib.Path,
    protocol: str,
    relayed: dict[str, str],
) -> None:
    pods, policies = _sibling_pods(
        chart_dir,
        test_resources_dir,
        f"annotations.{_NO_CARD}",
        f"services.game.ports[0].protocol={protocol},"
        "services.default.dnsRecord=false,services.hidden.dnsRecord=false",
    )

    # No policy admits a worker's port where no worker listens.
    assert ("3134" in str(policies)) == bool(relayed)
    # A forwarder is ready once its worker listens: only these annotations start one.
    assert {
        (name, annotation)
        for name, pod in pods.items()
        for annotation in {_SIBLINGS, _SERVED} & pod["metadata"]["annotations"].keys()
    } == set(relayed.items())
    assert {
        name: {_FORWARDER, _REDIRECT}
        & {c["name"] for c in pod["spec"].get("initContainers", [])}
        for name, pod in pods.items()
    } == {name: {_FORWARDER, _REDIRECT} if name in relayed else set() for name in pods}
    # A pod carried to `game` reads its names, with no DNS record of its own too.
    assert {
        name
        for name, pod in pods.items()
        if {"ip": "198.18.0.2", "hostnames": ["game", "agent-env-my-release-game"]}
        in pod["spec"].get("hostAliases", [])
    } == {name for name, annotation in relayed.items() if annotation == _SIBLINGS}


def test_a_service_that_keeps_its_network_card_is_no_sibling(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    pods, _ = _sibling_pods(
        chart_dir,
        test_resources_dir,
        f"annotations.{_NO_CARD},"
        f"services.hidden.podAnnotations.{_NO_CARD.replace('true', 'false')}",
    )

    # `hidden` has no worker to take a connection and no forwarder to send one.
    assert _SIBLINGS not in pods["hidden"]["metadata"]["annotations"]
    assert "initContainers" not in pods["hidden"]["spec"]
    aliases = pods["game"]["spec"]["hostAliases"][1:]
    assert [alias["hostnames"][0] for alias in aliases] == ["default"]


@pytest.mark.parametrize("annotation", [_SIBLINGS, _SERVED])
def test_a_value_cannot_say_what_a_pods_worker_dials_or_takes_from_its_siblings(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path, annotation: str
) -> None:
    # Left in, a sibling the chart never listed could be a Service of another release.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _sibling_pods(
            chart_dir,
            test_resources_dir,
            f"annotations.{_NO_CARD},services.default.podAnnotations.{annotation}=x",
        )
    assert f"{annotation}, which the chart writes itself" in exc_info.value.stderr


def test_a_service_cannot_declare_the_port_its_pods_forwarder_holds(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    # Its server would fail to bind every address, and its siblings' connections reset.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _sibling_pods(
            chart_dir,
            test_resources_dir,
            f"annotations.{_NO_CARD}",
            "services.game.ports[0].port=3128",
        )
    assert "services.game declares TCP port 3128" in exc_info.value.stderr


def test_a_pod_no_sibling_reaches_may_declare_the_forwarders_port(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    # Nothing comes to that port of a pod with a proxy and no sibling.
    _run_helm_template(
        chart_dir,
        test_resources_dir / "egress-proxy-values.yaml",
        "services.default.ports[0].port=3128,services.default.ports[0].protocol=TCP",
        f"services.default.podAnnotations.{_NO_CARD}",
    )


def test_a_service_cannot_declare_the_udp_port_its_pods_forwarder_holds(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    # It answers lookups there wherever it runs: beside a proxy and no sibling too.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir,
            test_resources_dir / "egress-proxy-values.yaml",
            "services.default.ports[0].port=3128,services.default.ports[0].protocol=UDP",
        )
    assert "services.default declares UDP port 3128" in exc_info.value.stderr


def test_no_other_container_mounts_the_key_of_a_forwarder_that_serves_siblings(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    # Whoever reads the key can open streams to the node as the forwarder.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _sibling_pods(
            chart_dir,
            test_resources_dir,
            f"annotations.{_NO_CARD}",
            "services.default.volumeMounts[0].name=egress-forwarder-key,"
            "services.default.volumeMounts[0].mountPath=/mnt",
        )
    assert "egress-forwarder-key" in exc_info.value.stderr


_LISTENED = "inspect-k8s-sandbox/ingress-listen"


def _listening(
    chart_dir: pathlib.Path,
    port: str,
    no_card: bool = True,
    on: str = "services.default.podAnnotations",
) -> dict[str, Any]:
    """The pod of a release's one service, asked to take connections on `port`."""
    (stateful_set,) = _get_documents(
        _run_helm_template(
            chart_dir,
            set_str="egressForwarderImage=vsock-egress:1",
            set_string=f"{on}.{_LISTENED}={port}"
            + (f",annotations.{_NO_CARD}" if no_card else ""),
        ),
        "StatefulSet",
    )
    return stateful_set["spec"]["template"]


@pytest.mark.parametrize(
    ("port", "on"),
    [
        ("1024", "services.default.podAnnotations"),
        # Asked of every pod of the release.
        ("65535", "annotations"),
    ],
)
def test_a_pod_asked_to_listen_runs_the_forwarder_and_the_redirect(
    chart_dir: pathlib.Path, port: str, on: str
) -> None:
    pod = _listening(chart_dir, port, on=on)

    # The forwarder delivers at an address only the redirect makes the pod's own.
    assert [c["name"] for c in pod["spec"]["initContainers"]] == [_FORWARDER, _REDIRECT]


@pytest.mark.parametrize(
    ("port", "no_card"),
    [
        pytest.param("2222", False, id="a-pod-with-a-network-card"),
        pytest.param("1023", True, id="below-1024"),
        pytest.param("65536", True, id="past-the-last-port"),
        pytest.param("3134", True, id="the-workers-own-port"),
        pytest.param("3128", True, id="the-forwarders-port-in-the-sandbox"),
        # The launcher takes digits alone, and would start such a pod no worker.
        pytest.param("+2222", True, id="not-digits"),
    ],
)
def test_a_pod_is_asked_to_listen_only_on_a_port_its_worker_can_take(
    chart_dir: pathlib.Path, port: str, no_card: bool
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _listening(chart_dir, port, no_card)
    assert _LISTENED in exc_info.value.stderr
    assert "1024 to 65535" in exc_info.value.stderr


def test_a_pod_asked_to_listen_needs_the_forwarder_image(
    chart_dir: pathlib.Path,
) -> None:
    # With no forwarder in the pod, its worker would take connections for no one.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir,
            set_string=f"services.default.podAnnotations.{_LISTENED}=2222,"
            f"annotations.{_NO_CARD}",
        )
    assert "egressForwarderImage" in exc_info.value.stderr


def test_a_pod_asked_to_listen_may_declare_the_forwarders_port(
    chart_dir: pathlib.Path,
) -> None:
    # No sibling comes to that port, and the port listened on is another.
    _run_helm_template(
        chart_dir,
        set_str="egressForwarderImage=vsock-egress:1,services.default.ports[0].port=3128,"
        "services.default.ports[0].protocol=TCP",
        set_string=f"services.default.podAnnotations.{_LISTENED}=2222,annotations.{_NO_CARD}",
    )


@pytest.mark.parametrize("on", ["annotations", "services.default.podAnnotations"])
def test_network_policy_disabled_refuses_a_port_listened_on(
    chart_dir: pathlib.Path, on: str
) -> None:
    # Its worker takes whoever connects there: only a policy says who may.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir,
            set_str="networkPolicy.enabled=false,egressForwarderImage=vsock-egress:1",
            set_string=f"{on}.{_LISTENED}=2222,annotations.{_NO_CARD}",
        )
    assert "who reaches the port services.default listens on" in exc_info.value.stderr


_CAPTURED = (
    f"services.default.podAnnotations.{_EGRESS_PROXY}",
    f"annotations.{_NO_CARD}",
)


@pytest.mark.parametrize(
    ("asked", "annotations", "command"),
    [
        (",egressCapture=true", _CAPTURED, "capture"),
        # The value left out, as a release that knows nothing of capture leaves it.
        ("", _CAPTURED, None),
        # It has a forwarder, for the port it listens on, and no proxy to ask.
        (
            ",egressCapture=true",
            (_CAPTURED[1], f"services.default.podAnnotations.{_LISTENED}=2222"),
            "redirect",
        ),
        # The routes of its network card would be lost to the forwarder's.
        (",egressCapture=true", _CAPTURED[:1], None),
    ],
    ids=["captured", "not-asked", "no-proxy", "network-card"],
)
def test_a_pod_is_captured_only_with_a_proxy_and_no_network_card_where_the_release_asks(
    chart_dir: pathlib.Path,
    asked: str,
    annotations: tuple[str, ...],
    command: str | None,
) -> None:
    (stateful_set,) = _get_documents(
        _run_helm_template(
            chart_dir,
            set_str=f"egressForwarderImage=vsock-egress:1{asked}",
            set_string=",".join(annotations),
        ),
        "StatefulSet",
    )

    pod = stateful_set["spec"]["template"]["spec"]
    # With no sibling it is there to capture, for a listened port, or not at all.
    commands = {
        container["name"]: container["command"]
        for container in pod.get("initContainers", [])
    }
    assert commands.get(_REDIRECT) == (command and ["/vsock-egress", command])
    # No search list: the forwarder would give each name it made an address.
    assert pod.get("dnsConfig") == (
        {"nameservers": ["127.0.0.1"]} if command == "capture" else None
    )
    assert pod.get("dnsPolicy") == ("None" if command == "capture" else None)


def test_a_captured_pod_with_siblings_runs_capture_and_they_run_redirect(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    pods, _ = _sibling_pods(
        chart_dir,
        test_resources_dir,
        f"annotations.{_NO_CARD},{_CAPTURED[0]}",
        "egressCapture=true",
    )

    assert {
        name: [
            container["command"]
            for container in pod["spec"].get("initContainers", [])
            if container["name"] == _REDIRECT
        ]
        for name, pod in pods.items()
    } == {
        "default": [["/vsock-egress", "capture"]],
        "game": [["/vsock-egress", "redirect"]],
        "hidden": [["/vsock-egress", "redirect"]],
        "offline": [],
    }


def test_a_captured_pod_is_refused_beside_a_service_with_additional_dns_records(
    chart_dir: pathlib.Path,
) -> None:
    # Whichever service's: the captured pod would look the name up on the internet.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir,
            set_str=(
                "egressForwarderImage=vsock-egress:1,egressCapture=true,"
                "services.other.image=other:1,services.other.networkIsolated=true,"
                "services.other.additionalDnsRecords={site.test}"
            ),
            set_string=",".join(_CAPTURED),
        )
    assert "services.other.additionalDnsRecords" in exc_info.value.stderr


def _peers_with_no_policy(
    chart_dir: pathlib.Path, dns_record: bool
) -> list[dict[str, Any]]:
    """Three services with no network card, no networks and no network policy."""
    services = ",".join(
        f"services.{name}.image=agent:1,services.{name}.dnsRecord={str(dns_record).lower()}"
        for name in ("default", "game", "hidden")
    )
    return _run_helm_template(
        chart_dir,
        set_str=f"networkPolicy.enabled=false,egressForwarderImage=vsock-egress:1,{services}",
        set_string=f"annotations.{_NO_CARD}",
    )


def test_network_policy_disabled_refuses_siblings_over_vsock(
    chart_dir: pathlib.Path,
) -> None:
    # A caller shows no key at a worker's port: only an ingress policy says who it is.
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _peers_with_no_policy(chart_dir, dns_record=True)
    for service in ("default", "game", "hidden"):
        reached = f"which pods reach services.{service} over vsock-egress"
        assert exc_info.value.stderr.count(reached) == 1


def test_network_policy_disabled_renders_services_no_relay_carries(
    chart_dir: pathlib.Path,
) -> None:
    _peers_with_no_policy(chart_dir, dns_record=False)


def test_siblings_reach_the_worker_of_a_pod_that_declares_ports_or_names_a_proxy(
    chart_dir: pathlib.Path, test_resources_dir: pathlib.Path
) -> None:
    # `hidden` joins `default`'s network with no DNS record: a sibling with no name.
    _, policies = _sibling_pods(
        chart_dir,
        test_resources_dir,
        f"annotations.{_NO_CARD},services.default.podAnnotations.{_EGRESS_PROXY}",
        "services.hidden.networks[0]=front,services.hidden.dnsRecord=false",
    )
    by_name = {
        policy["metadata"]["name"].removeprefix("agent-env-my-release-"): policy["spec"]
        for policy in policies
    }

    # `game` declares ports, so its policies name what they admit: its worker's too.
    relay = {"port": "3134", "protocol": "TCP"}
    for network in ("front", "back"):
        ports = by_name[f"svc-game-{network}-ingress"]["ingress"][0]["toPorts"]
        assert ports[1:] == [{"ports": [relay]}]
    # `default` names a proxy, so its policy names all it reaches: one sibling's too.
    dns, _, siblings = by_name["svc-default-egress-proxy"]["egress"]
    assert dns["toPorts"][0]["rules"] == {
        "dns": [
            {"matchName": "proxy.default.svc.cluster.local"},
            {"matchName": "agent-env-my-release-game.default.svc.cluster.local"},
        ]
    }
    (workers,) = siblings["toEndpoints"]
    assert workers["matchExpressions"] == [
        {"key": "inspect/service", "operator": "In", "values": ["game"]}
    ]
    assert workers["matchLabels"]["app.kubernetes.io/instance"] == "my-release"
    assert siblings["toPorts"] == [{"ports": [relay]}]


def test_extra_containers_join_every_service_pod_as_written(chart_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir,
        set_str="extraContainers[0].name=relay,extraContainers[0].image=relay:1,"
        "extraContainers[0].securityContext.runAsUser=65534",
    )

    containers = _get_documents(documents, "StatefulSet")[0]["spec"]["template"][
        "spec"
    ]["containers"]
    assert [c["name"] for c in containers] == ["default", "coredns", "relay"]
    assert containers[-1] == {
        "name": "relay",
        "image": "relay:1",
        "securityContext": {"runAsUser": 65534},
    }


def test_extra_containers_need_a_name_and_an_image(chart_dir: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(chart_dir, set_str="extraContainers[0].name=relay")
    # Helm's two JSON Schema libraries word this differently ("image is required" vs
    # "missing property 'image'"), so assert only on the names.
    assert "extraContainers" in exc_info.value.stderr
    assert "image" in exc_info.value.stderr


@pytest.mark.parametrize(
    "values_file",
    [
        "invalid-service-name-values.yaml",
        "invalid-dns-record-values.yaml",
        "invalid-network-name-values.yaml",
    ],
)
def test_rejects_names_that_can_inject_rendered_configuration(
    chart_dir: Path, test_resources_dir: Path, values_file: str
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as excinfo:
        _run_helm_template(chart_dir, test_resources_dir / values_file)

    # Assert the *schema* did the rejecting. Without this, the test would also pass if
    # helm merely hit a YAML parse error on the injected newline, i.e. it would pass
    # with values.schema.json deleted. Don't assert on the offending field name: helm
    # switched JSON Schema libraries mid-3.x and the newer one reports propertyNames
    # violations against an empty path.
    assert "values don't meet the specifications of the schema" in excinfo.value.stderr


def test_network_policies_render_by_default(chart_dir: Path) -> None:
    default = _run_helm_template(chart_dir)
    explicit = _run_helm_template(chart_dir, set_str="networkPolicy.enabled=true")

    assert default == explicit
    assert _get_documents(default, "CiliumNetworkPolicy")


def test_network_policy_disabled_renders_no_cilium_kinds(chart_dir: Path) -> None:
    documents = _run_helm_template(chart_dir, set_str="networkPolicy.enabled=false")

    assert not [
        doc for doc in documents if doc["apiVersion"].split("/")[0] == "cilium.io"
    ]
    assert _get_documents(documents, "StatefulSet")


@pytest.mark.parametrize(
    ("restriction", "field"),
    [
        ("allowDomains[0]=example.com", "allowDomains"),
        ("allowDomainsPorts[0].port=22", "allowDomainsPorts"),
        ("allowEntities[0]=world", "allowEntities"),
        ("allowCIDR[0]=10.0.0.0/8", "allowCIDR"),
        ("networks.backend.driver=bridge", "networks"),
        ("services.default.networks[0]=backend", "services.default.networks"),
        ("services.default.networkIsolated=true", "services.default.networkIsolated"),
        ("services.default.egress=none", "services.default.egress"),
        ("services.default.egress.allowCIDR[0]=10.0.0.0/8", "services.default.egress"),
        # With no policy, only a Service's name bounds what the pod's node dials.
        (
            "egressForwarderImage=vsock-egress:1,services.default.podAnnotations."
            "inspect-k8s-sandbox/egress-proxy=proxy.default.svc.cluster.local:3128",
            "the egress proxy services.default names",
        ),
    ],
)
def test_network_policy_disabled_refuses_unenforceable_restrictions(
    chart_dir: Path, restriction: str, field: str
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        _run_helm_template(
            chart_dir, set_str=f"networkPolicy.enabled=false,{restriction}"
        )
    assert "networkPolicy.enabled is false" in exc_info.value.stderr
    assert f"nothing would enforce {field}" in exc_info.value.stderr


def test_default_deny_ingress_selects_every_pod(chart_dir: Path) -> None:
    documents = _run_helm_template(chart_dir)

    cnps = _get_documents(documents, "CiliumNetworkPolicy")
    default_deny = next(
        cnp
        for cnp in cnps
        if cnp["metadata"]["name"].endswith("-sandbox-default-deny-ingress")
    )

    # Release-wide selector, not per-service: no inspect/service label, so this
    # selects every sandbox pod (isolated or not).
    match_labels = default_deny["spec"]["endpointSelector"]["matchLabels"]
    assert "inspect/service" not in match_labels

    # An empty ingress rule enables default-deny while allowing nothing -- this is
    # the shape the whole subtractive-isolation model rests on.
    assert default_deny["spec"]["ingress"] == [{}]


def test_network_isolated_service(chart_dir: Path, test_resources_dir: Path) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "network-isolated-values.yaml"
    )

    cnps = _get_documents(documents, "CiliumNetworkPolicy")

    _assert_isolated(cnps, "isolated-service")

    # Verify normal-service doesn't have isolate policy, and still gets its ingress
    # allow.
    normal_service_policies = [
        cnp for cnp in cnps if "normal-service" in cnp["metadata"]["name"]
    ]
    assert len(normal_service_policies) == 1
    assert "isolate" not in normal_service_policies[0]["metadata"]["name"]
    assert normal_service_policies[0]["metadata"]["name"].endswith(
        "-svc-normal-service-ingress"
    )

    assert normal_service_policies[0]["spec"]["ingress"]


def test_network_isolated_service_joining_a_global_network(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    # A service can be networkIsolated and still list `networks` (nothing in the chart
    # rejects the combination), which renders through the .Values.networks branch
    # rather than the no-networks branch covered by test_network_isolated_service. That
    # branch's per-network ingress allow must also be skipped for an isolated service.
    documents = _run_helm_template(
        chart_dir,
        test_resources_dir / "network-isolated-with-global-network-values.yaml",
    )

    cnps = _get_documents(documents, "CiliumNetworkPolicy")

    _assert_isolated(cnps, "isolated-service")

    normal_ingress_policies = [
        cnp
        for cnp in cnps
        if cnp["metadata"]["name"].endswith("-svc-normal-service-tasknet-ingress")
    ]
    assert len(normal_ingress_policies) == 1
    assert normal_ingress_policies[0]["spec"]["ingress"] != []


def test_allow_domains_egress_enforces_identity_on_pinned_ips(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "allow-domains-values.yaml"
    )

    cnps = _get_documents(documents, "CiliumNetworkPolicy")
    egress_policy = next(
        cnp for cnp in cnps if cnp["metadata"]["name"].endswith("-sandbox-egress")
    )
    fqdn_rules = [rule for rule in egress_policy["spec"]["egress"] if "toFQDNs" in rule]
    assert len(fqdn_rules) == 1
    fqdn_rule = fqdn_rules[0]

    allow_domains = ["pypi.org", "*.debian.org"]
    assert [entry["matchPattern"] for entry in fqdn_rule["toFQDNs"]] == allow_domains

    # Egress to pinned IPs is constrained to 80/443, and the request identity must
    # match an allowed domain, so a shared-CDN IP cannot be reused to reach off-list
    # origins: the TLS SNI on 443, and the HTTP Host header on 80.
    by_port = {tp["ports"][0]["port"]: tp for tp in fqdn_rule["toPorts"]}
    assert set(by_port) == {"443", "80"}

    assert by_port["443"]["ports"] == [{"port": "443", "protocol": "TCP"}]
    assert by_port["443"]["serverNames"] == allow_domains

    # The glob is translated to a case-insensitive, port-tolerant anchored regex
    # for the Host header.
    assert by_port["80"]["ports"] == [{"port": "80", "protocol": "TCP"}]
    hosts = [rule["host"] for rule in by_port["80"]["rules"]["http"]]
    assert hosts == [
        "(?i)^pypi[.]org(:[0-9]+)?$",
        "(?i)^[^.]+[.]debian[.]org(:[0-9]+)?$",
    ]


def test_a_domain_that_repeats_is_one_tls_server_name(
    chart_dir: pathlib.Path,
) -> None:
    documents = _run_helm_template(
        chart_dir,
        set_str="allowDomains[0]=pypi.org,allowDomains[1]=pypi.org,"
        "services.default.egress.allowDomains[0]=a.com,"
        "services.default.egress.allowDomains[1]=a.com",
    )

    # The API server reads the names as a set: one named twice, it refuses the policy.
    assert {
        policy["metadata"]["name"].removeprefix("agent-env-my-release-"): names
        for policy in _get_documents(documents, "CiliumNetworkPolicy")
        for names in _values_at(policy, "serverNames")
    } == {"sandbox-egress": ["pypi.org"], "svc-default-egress": ["a.com"]}


def test_allow_domains_ports_opens_extra_ports_ip_pinned(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "allow-domains-ports-values.yaml"
    )

    egress_policy = next(
        cnp
        for cnp in _get_documents(documents, "CiliumNetworkPolicy")
        if cnp["metadata"]["name"].endswith("-sandbox-egress")
    )
    fqdn_rule = next(r for r in egress_policy["spec"]["egress"] if "toFQDNs" in r)

    # The extra ports are the toPorts entry with neither serverNames nor http
    # rules (IP-pinned only). protocol defaults to ANY; 443 may be added as UDP.
    extra = next(
        tp
        for tp in fqdn_rule["toPorts"]
        if "serverNames" not in tp and "rules" not in tp
    )
    assert [(p["port"], p["protocol"]) for p in extra["ports"]] == [
        ("22", "ANY"),
        ("443", "UDP"),
    ]


def test_allow_domains_ports_rejects_identity_bypassing_ports(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    # Listing 80/443 with anything but UDP would disable the SNI/Host check, so
    # the chart must refuse to render.
    with pytest.raises(subprocess.CalledProcessError):
        _run_helm_template(
            chart_dir, test_resources_dir / "allow-domains-ports-invalid-values.yaml"
        )


def test_allow_domains_ports_scopes_to_a_single_domain(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "allow-domains-ports-scoped-values.yaml"
    )

    egress = next(
        cnp
        for cnp in _get_documents(documents, "CiliumNetworkPolicy")
        if cnp["metadata"]["name"].endswith("-sandbox-egress")
    )["spec"]["egress"]
    fqdn_rules = [r for r in egress if "toFQDNs" in r]

    # The shared rule (the one carrying the SNI/Host identity checks) takes the
    # unscoped port; the scoped port becomes its own single-domain rule.
    shared = next(
        r for r in fqdn_rules if any("serverNames" in tp for tp in r["toPorts"])
    )
    scoped = [r for r in fqdn_rules if r is not shared]

    shared_extra = next(
        tp for tp in shared["toPorts"] if "serverNames" not in tp and "rules" not in tp
    )
    assert [(p["port"], p["protocol"]) for p in shared_extra["ports"]] == [
        ("8008", "ANY")
    ]

    assert len(scoped) == 1
    assert [m["matchPattern"] for m in scoped[0]["toFQDNs"]] == ["github.com"]
    assert scoped[0]["toPorts"] == [{"ports": [{"port": "22", "protocol": "ANY"}]}]


def test_allow_domains_ports_rejects_unlisted_scope_domain(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    # A scoped domain that is not in allowDomains would never resolve, so the
    # chart must refuse to render rather than emit an inert rule.
    with pytest.raises(subprocess.CalledProcessError):
        _run_helm_template(
            chart_dir, test_resources_dir / "allow-domains-ports-bad-domain-values.yaml"
        )


def test_allow_domains_wildcard_all_skips_identity_enforcement(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "allow-domains-wildcard-all-values.yaml"
    )

    egress = next(
        cnp
        for cnp in _get_documents(documents, "CiliumNetworkPolicy")
        if cnp["metadata"]["name"].endswith("-sandbox-egress")
    )["spec"]["egress"]
    fqdn_rule = next(r for r in egress if "toFQDNs" in r)

    # "*" (allow all) has no valid serverNames form, so no identity-enforcing
    # toPorts is emitted -- egress to all resolved IPs is permitted on all ports.
    assert [m["matchPattern"] for m in fqdn_rule["toFQDNs"]] == ["*"]
    assert "toPorts" not in fqdn_rule


def test_service_args_render_as_a_list(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "service-args-values.yaml"
    )

    pod_spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    container = next(c for c in pod_spec["containers"] if c["name"] == "default")

    # Rendering args without toYaml produces `args: [setarch -R /bin/echo hello]`,
    # which YAML reads back as a one-element sequence because flow sequences are
    # comma-delimited. The container then execs a single argv token instead of the
    # four the caller asked for, so assert on the parsed list, not a substring.
    assert container["args"] == ["setarch", "-R", "/bin/echo", "hello"]
    assert container["command"] == ["/bin/sh", "-c"]


def test_service_command_null_omits_entrypoint(
    chart_dir: Path, test_resources_dir: Path
) -> None:
    # Compose `command:` without `entrypoint:` is converted to `command: null`
    # plus `args`. Helm must delete the chart's default idle loop so the
    # image ENTRYPOINT runs with the user's args as CMD.
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "service-command-null-values.yaml"
    )

    pod_spec = _get_documents(documents, "StatefulSet")[0]["spec"]["template"]["spec"]
    container = next(c for c in pod_spec["containers"] if c["name"] == "default")

    assert "command" not in container
    assert container["args"] == [
        "sh",
        "-c",
        "touch /tmp/i-ran && tail -f /dev/null",
    ]


def test_pods_have_no_subdomain(chart_dir: Path, test_resources_dir: Path) -> None:
    # A subdomain is what makes the kubelet write the pod's
    # <pod>.<subdomain>.<namespace>.svc.cluster.local FQDN into /etc/hosts, handing an
    # agent under evaluation whatever the namespace name gives away.
    documents = _run_helm_template(
        chart_dir, test_resources_dir / "multiple-services-values.yaml"
    )

    services = _get_documents(documents, "StatefulSet")
    assert len(services) == 2
    for service in services:
        assert not service["spec"]["serviceName"]


def _run_helm_template(
    chart_dir: Path,
    values_file: Path | None = None,
    set_str: str | None = None,
    set_string: str | None = None,
    release: str = "my-release",
    namespace: str | None = None,
) -> list[dict[str, Any]]:
    cmd = [
        "helm",
        "template",
        release,
        str(chart_dir),
    ]

    if values_file:
        cmd += ["-f", str(values_file)]
    if set_str:
        cmd += ["--set", set_str]
    if set_string:
        cmd += ["--set-string", set_string]
    if namespace:
        cmd += ["--namespace", namespace]

    # stderr is captured so that tests asserting rejection can check why helm failed.
    result = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True
    )
    return list(yaml.safe_load_all(result.stdout))


def _get_documents(documents: list[Any], doc_type_filter: str) -> list[dict[str, Any]]:
    return [doc for doc in documents if doc["kind"] == doc_type_filter]


def _values_at(node: Any, key: str) -> list[Any]:
    """Every value under `key`, at any depth of `node`."""
    children = node.values() if isinstance(node, dict) else node
    if not isinstance(node, (dict, list)):
        return []
    found = [node[key]] if isinstance(node, dict) and key in node else []
    return found + [value for child in children for value in _values_at(child, key)]


def _selector_matches_service(
    match_labels: dict[str, Any], service_name: str | None
) -> bool:
    """Whether an endpointSelector's matchLabels selects `service_name`'s pod.

    It selects the pod if it carries no inspect/service label (release-wide, e.g.
    sandbox-default-deny-ingress) or if that label names this service.
    """
    service_label = match_labels.get("inspect/service")
    return service_label is None or service_label == service_name


def _selects(policy: dict[str, Any], service_name: str | None) -> bool:
    """Whether a policy's endpointSelector selects `service_name`'s pod.

    With no name, a pod that carries the release's labels and is no service's.
    """
    selector = policy["spec"]["endpointSelector"]
    return _selector_matches_service(selector["matchLabels"], service_name) and all(
        expression["key"] == "inspect/service"
        and (
            (service_name is not None) == (expression["operator"] == "Exists")
            if expression["operator"] in ("Exists", "DoesNotExist")
            else (service_name in expression["values"])
            == (expression["operator"] == "In")
        )
        for expression in selector.get("matchExpressions", [])
    )


def _assert_isolated(cnps: list[dict[str, Any]], service_name: str) -> None:
    """Assert `service_name` is fully network-isolated.

    Its isolate policy denies egress (without an ingressDeny, which would shadow a
    layered-on allow), and -- walking every rendered policy by selector rather than
    by name, so a stray allow under an unexpected name can't hide -- the only
    ingress-bearing policy that selects it is the release-wide
    sandbox-default-deny-ingress.
    """
    isolate_policy = next(
        (
            cnp
            for cnp in cnps
            if cnp["metadata"]["name"].endswith(f"-svc-{service_name}-isolate")
        ),
        None,
    )
    assert isolate_policy is not None
    assert "ingressDeny" not in isolate_policy["spec"]
    assert isolate_policy["spec"]["egressDeny"] == [{"toEntities": ["all"]}]

    selecting_policies = [
        cnp["metadata"]["name"]
        for cnp in cnps
        if "ingress" in cnp["spec"]
        and _selector_matches_service(
            cnp["spec"]["endpointSelector"]["matchLabels"], service_name
        )
    ]
    assert len(selecting_policies) == 1
    assert selecting_policies[0].endswith("-sandbox-default-deny-ingress")


def _chart_version(chart_dir: Path) -> str:
    return str(yaml.safe_load((chart_dir / "Chart.yaml").read_text())["version"])
