import yaml

def resources(profile):
    with open("/tmp/" + profile + ".yaml") as stream:
        return [obj for obj in yaml.safe_load_all(stream) if obj]

internal = resources("internal")
external = resources("external")
portal = resources("portal")
assert sum(x["kind"] == "StatefulSet" for x in internal) == 1
assert all(x["kind"] not in ("StatefulSet","PersistentVolumeClaim","Secret") for x in external)
for doc in external:
    if doc["kind"] == "Deployment":
        pod = doc["spec"]["template"]["spec"]
        for container in pod.get("initContainers",[]) + pod["containers"]:
            env = {e["name"]:e for e in container["env"]}
            assert env["HASHSERVER_DB"]["value"] == "postgres://pg.example.org:5432/hashserv?sslmode=verify-full&sslrootcert=/db-ca/ca.crt"
            assert env["HASHSERVER_DB_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"] == "hashserv-database"
assert len([d for d in portal if d["kind"]=="Deployment"]) == 3
ingress = next(d for d in portal if d["kind"]=="Ingress")
assert "writer" not in str(ingress)
reader = next(d for d in portal if d["kind"]=="Deployment" and d["metadata"]["name"].endswith("-reader"))
assert "--managed-only" in reader["spec"]["template"]["spec"]["containers"][0]["args"]
rpc = {e["name"]: e for e in reader["spec"]["template"]["spec"]["containers"][0]["env"]}
assert rpc["HS_MAX_PENDING_HANDSHAKES"]["value"] == "256"
assert rpc["HS_MAX_PENDING_HANDSHAKES_PER_IP"]["value"] == "128"
assert rpc["HS_MAX_PENDING_PROXY_HANDSHAKES"]["value"] == "32"
assert rpc["HS_HANDSHAKE_TIMEOUT_SECONDS"]["value"] == "10"
assert "HS_PORTAL_MAX_CONNECTIONS" not in rpc
for profile, days in (("portal", "90"), ("portal100", "100")):
    pod = next(d for d in resources(profile) if d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-portal"))
    env = {e["name"]: e for e in pod["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["HS_TOKEN_TTL_DAYS"]["value"] == days
    assert "HS_TOKEN_TTL" not in env
    assert "HS_MAX_PENDING_HANDSHAKES" not in env
    assert env["HS_PORTAL_BODY_TIMEOUT_SECONDS"]["value"] == ("7" if days == "100" else "10")
    assert env["HS_PORTAL_MAX_BODY_BYTES"]["value"] == "4096"
    assert env["HS_PORTAL_MAX_CONNECTIONS_PER_IP"]["value"] == "32"
    assert env["HS_PORTAL_MAX_CONCURRENT_REQUESTS"]["value"] == "128"
    assert env["HS_TOTAL_BYTES"]["value"] == "5368709120"
    assert env["HS_WRITER_ROWS"]["value"] == ("9" if days == "100" else "1000000")
    assert env["HS_PRIVATE_STATS"]["value"] == ("true" if days == "100" else "false")
    assert env["HS_TRUSTED_PROXY_IPS"]["value"] == ('["192.0.2.1"]' if days == "100" else '["192.0.2.10"]')


def deployments(profile):
    return {d["metadata"]["labels"]["app.kubernetes.io/component"]:d["spec"]
            for d in resources(profile) if d["kind"] == "Deployment"}


def args(spec):
    return spec["template"]["spec"]["containers"][0]["args"]


personal = deployments("personal")
assert set(personal) == {"portal", "builds"}
assert "--managed-only" in args(personal["builds"]) and "--read-only" not in args(personal["builds"])
settings = personal["portal"]["template"]["spec"]["containers"][0]["env"]
assert next(e["value"] for e in settings if e["name"] == "HS_ADMIN_SUBJECTS") == '["replace-with-oidc-subject"]'
assert set(deployments("single")) == {"shared"}
assert set(deployments("readonly")) == {"mirror"}
assert "--read-only" in args(deployments("readonly")["mirror"])
assert any(d["kind"] == "Job" for d in resources("readonly"))
mixed = deployments("mixed")
assert set(mixed) == {"portal", "shared"} and "--mixed-auth" in args(mixed["shared"])
assert "HS_READER_GROUP" not in str(mixed["portal"])
split = deployments("split")
assert set(split) == {"portal", "developers", "automation"}
assert split["developers"]["replicas"] == split["automation"]["replicas"] == 1
scaled = deployments("scaled")
assert set(scaled) == {"portal", "automation", "developers", "mirror"}
assert scaled["developers"]["replicas"] == 2
assert set(deployments("portalonly")) == {"portal"}
assert len(next(d for d in resources("portalonly") if d["kind"] == "Ingress")["spec"]["rules"]) == 1
assert "--managed-only" in args(split["developers"])
assert "--read-only" not in args(split["automation"])
assert "HS_DEVICE_KEY" not in str(split["automation"])
routes = str(next(d for d in resources("split") if d["kind"] == "Ingress"))
assert "demo-hashserv-developers" in routes and "automation" not in routes

# The container tested in kind must be selectable by digest everywhere.
with open("charts/hashserv-rs/values.yaml") as values:
    release = yaml.safe_load(values)["image"]["tag"]
for profile in ("portal", "digest", "migrate"):
    suffix = ":" + release if profile == "portal" else "@sha256:" + "a" * 64
    seen = set()
    for resource in resources(profile):
        if resource["kind"] not in ("Deployment", "Job"):
            continue
        pod = resource["spec"]["template"]["spec"]
        for container in pod.get("initContainers", []) + pod["containers"]:
            seen.add(container["name"])
            assert container["image"] == "ghcr.io/asappia/hashserv-rs" + suffix
            security = container["securityContext"]
            assert security["runAsNonRoot"] and security["runAsUser"] == 65532
            assert security["readOnlyRootFilesystem"] and not security["allowPrivilegeEscalation"]
    assert seen
for profile in ("internal", "external", "portalonly", "aks-ingress", "aks-traefik"):
    manifests = resources(profile)
    for obj in manifests:
        if obj["kind"] == "Service":
            assert all(port["port"] != 9090 for port in obj["spec"]["ports"])
    policies = {obj["metadata"]["name"]: obj["spec"]["ingress"][0]
                for obj in manifests if obj["kind"] == "NetworkPolicy"}
    for key, spec in deployments(profile).items():
        name = "demo-hashserv-" + key
        if name in policies:
            assert all(port["port"] != 9090 for port in policies[name]["ports"])
            assert policies[name]["from"]
        container = spec["template"]["spec"]["containers"][0]
        assert "--metrics-bind=127.0.0.1:9090" in container["args"]
        for probe, path in (("readinessProbe", "ready"), ("livenessProbe", "live")):
            assert container[probe]["exec"]["command"] == ["/usr/local/bin/hashserv-rs","--probe",path]
        env = {item["name"]: item.get("value") for item in container["env"]}
        assert env["HS_CONNECTIONS_PER_ACCOUNT"] == "128"
        if not profile.startswith("aks-") or key == "writer":
            if key == "writer":
                assert "HS_TRUSTED_PROXY_IPS" not in env
                assert name not in policies
            continue
        rule = policies[name]
        assert env["HS_PROXY_HEADER"] == "x-forwarded-for"
        if profile == "aks-traefik":
            assert rule["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] == "traefik"
            assert rule["from"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "traefik"
            assert env["HS_TRUSTED_PROXY_IPS"] == '["198.51.100.0/26"]'
        else:
            assert rule["from"] == [{"ipBlock":{"cidr":"192.0.2.0/26"}}]
            assert env["HS_TRUSTED_PROXY_IPS"] == '["192.0.2.0/26"]'
            assert "--live-bind=0.0.0.0:9091" in container["args"]
            assert 9091 in [item["port"] for item in rule["ports"]]
print("Private diagnostics, trusted direct ingress and Traefik policy checks passed")
