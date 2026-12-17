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
for profile, days in (("portal", "90"), ("portal100", "100")):
    pod = next(d for d in resources(profile) if d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-portal"))
    env = {e["name"]: e for e in pod["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["HS_TOKEN_TTL_DAYS"]["value"] == days
    assert "HS_TOKEN_TTL" not in env
