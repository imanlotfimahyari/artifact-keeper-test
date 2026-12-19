"""Black-box checks against an isolated backend and a controlled HTTP origin."""
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


env = os.environ
base = env["BASE_URL"].rstrip("/")
mock = f"http://localhost:{env['TRIVY_PORT']}"
fixture = f"ak-dtf{env['DTF_SLOT']}-mock-files"
addr = subprocess.check_output(
    ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", fixture],
    text=True,
).strip()
assert addr
up = "http://" + addr
client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
baseline = env["CANDIDATE"] == "parent"
results = []


def check(ok, detail):
    if not ok:
        raise AssertionError(detail)


def report(message):
    print(message, flush=True)
    results.append(message)


def request(url, method="GET", data=None, allowed=(200,)):
    headers = {}
    if isinstance(data, dict):
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    if url.startswith(base + "/") and not url.endswith("/auth/login"):
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        response = client.open(req, timeout=45)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        check(response.status in allowed, f"{method} {urllib.parse.urlsplit(url).path}: HTTP {response.status}")
        return response.status, response.headers, response.read()


def get_json(url):
    return json.loads(request(url)[2])


def put(path, data, mime="application/json"):
    if isinstance(data, dict):
        data = json.dumps(data).encode()
    query = urllib.parse.urlencode({"path": path, "ctype": mime})
    saved = json.loads(request(mock + "/__file?" + query, "PUT", data)[2])
    check(saved["bytes"] == len(data), "fixture size mismatch")


def counts(path):
    return get_json(mock + "/__requests?" + urllib.parse.urlencode({"path": path}))["get"]


def remote(key, fmt, root):
    request(base + "/api/v1/repositories", "POST", {
        "key": key, "name": key, "format": fmt, "repo_type": "remote",
        "is_public": True, "upstream_url": up + root,
    }, (200, 201))


def archive(name, body):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as stream:
        stream.writestr(name, body)
    return data.getvalue()


def counters(repo):
    raw = request(base + "/api/v1/admin/metrics")[2].decode()
    values = collections.Counter()
    for line in raw.splitlines():
        if line.startswith("ak_proxy_cache_lookups_total{"):
            labels = dict(re.findall(r'(\w+)="([^"]*)"', line))
            if labels.get("repository") == repo:
                values[labels["result"]] += int(float(line.split("}", 1)[1].split()[0]))
    return values


def maven():
    for code in (403, 404, 200):
        sidecar = code == 200
        key = f"maven{code}"
        root = "/" + key
        path = "/org/example/demo/1.0.0/demo-1.0.0.jar"
        origin = root + path
        jar = archive("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n")
        sha1 = hashlib.sha1(jar, usedforsecurity=False).hexdigest()
        put(origin, jar, "application/java-archive")
        if sidecar:
            put(origin + ".sha1", sha1.encode(), "text/plain")
        elif code == 403:
            query = urllib.parse.urlencode({"path": origin + ".sha1", "code": code})
            request(mock + "/__status?" + query, "POST", b"")
        remote(key, "maven", root)
        url = f"{base}/maven/{key}{path}"
        check(request(url)[2] == jar, "cold body differs")
        # Streaming fills and the upstream sidecar fetch complete asynchronously.
        for _ in range(40):
            if counts(origin + ".sha1"):
                break
            time.sleep(.25)
        time.sleep(1)
        cold = counters(key)
        check(cold["miss"] >= 1, f"primary miss absent: {cold}")
        before = (counts(origin), counts(origin + ".sha1"))
        check(before[0] == 1 and before[1] >= 1, f"cold request counts {before}")
        report(f"Maven upstream checksum HTTP {code}: cold counters {dict(cold)}, origin GETs {before}")
        for i in range(1, 4):
            previous = counters(key)
            status, headers, body = request(url)
            check(body == jar, "warm body differs")
            check(headers.get("X-Checksum-SHA1") == (sha1 if sidecar else None),
                  "wrong checksum header on warm read")
            now = counters(key)
            change = now.copy()
            change.subtract(previous)
            delta = {k: v for k, v in change.items() if v}
            after = (counts(origin), counts(origin + ".sha1"))
            report(f"Warm GET {i}: HTTP {status}, header present={sidecar}, delta {delta}, origin GETs {after}")
            check(before == after, "a warm read reached the origin")
            expected = {"hit": 1}
            if baseline:
                expected = {200: {"hit": 2}, 403: {"hit": 1, "miss_no_metadata": 1},
                            404: {"hit": 1, "miss_no_content": 1}}[code]
            check(delta == expected, f"wanted {expected}, got {delta}")


def nuget():
    for layout in ("disjoint", "nested", "reverse"):
        key = "nuget" + layout
        root = "/" + layout + "/v3"
        reg = root if layout == "reverse" else root + "/registration"
        pkg = root if layout == "nested" else root + "/packages"
        doc = root + "/index.json"
        page = "/probe/page/1.0.0/2.0.0.json"
        artifact = "/probe/1.0.0/probe.1.0.0.nupkg"
        put(doc, {"version": "3.0.0", "resources": [
            {"@id": up + reg + "/", "@type": "RegistrationsBaseUrl/3.6.0"},
            {"@id": up + pkg + "/", "@type": "PackageBaseAddress/3.0.0"}]})
        put(reg + "/probe/index.json", {"count": 1, "items": [
            {"@id": up + reg + page, "count": 1, "lower": "1.0.0", "upper": "2.0.0"}]})
        put(reg + page, {"@id": up + reg + page, "count": 1, "items": [
            {"catalogEntry": {"id": "Probe", "version": "1.0.0"}, "packageContent": up + pkg + artifact}]})
        nupkg = archive("Probe.nuspec", "<package><metadata><id>Probe</id><version>1.0.0</version>"
                        "<authors>test</authors><description>Probe</description></metadata></package>")
        put(pkg + artifact, nupkg, "application/octet-stream")
        remote(key, "nuget", doc)
        proxy = f"{base}/nuget/{key}/v3"
        index = get_json(proxy + "/registration/probe/index.json")
        link = index["items"][0]["@id"]
        correct = proxy + "/registration" + page
        broken = baseline and layout == "nested"
        expected = proxy + "/flatcontainer/registration" + page if broken else correct
        report(f"NuGet {layout}: emitted {urllib.parse.urlsplit(link).path}")
        check(link == expected, "registration link differed from expected proxy URL")
        status, _, body = request(link, allowed=(404,) if broken else (200,))
        report(f"NuGet {layout}: emitted page returned HTTP {status}")
        # Even on the broken release the intended route must serve the same upstream page.
        page_doc = get_json(correct) if broken else json.loads(body)
        package = page_doc["items"][0]["packageContent"]
        check(package == proxy + "/flatcontainer" + artifact, "wrong package link")
        check(request(package)[2] == nupkg, "downloaded package differs")
        check(counts(reg + page) >= 1 and counts(pkg + artifact) >= 1, "missing upstream proof")
        report(f"NuGet {layout}: correct page HTTP 200, package HTTP 200, exact bytes verified")


auth = json.loads(request(base + "/api/v1/auth/login", "POST",
                         {"username": env["ADMIN_USER"], "password": env["ADMIN_PASS"]})[2])
token = auth.get("access_token") or auth.get("token")
check(bool(token), "login failed")
case = env["CASE"]
{"maven": maven, "nuget": nuget}[case]()
report(f"PASS {case} {env['CANDIDATE']} {env['REVISION']}")
Path(env["RESULTS_DIR"], "observations.json").write_text(json.dumps(results, indent=2))
