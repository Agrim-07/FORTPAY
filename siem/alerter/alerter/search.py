"""The real Elasticsearch client: three HTTP calls with requests (no heavy client library needed for this)."""
import requests

TIMEOUT_SECONDS = 10


class ElasticError(RuntimeError):
    pass


class Elastic:
    def __init__(self, url: str, session: requests.Session | None = None):
        self._url = url.rstrip("/")
        self._http = session or requests.Session()

    def search(self, index: str, body: dict) -> dict:
        # ignore_unavailable: before Filebeat has shipped its first line the index doesn't exist yet
        return self._call("POST", f"/{index}/_search?ignore_unavailable=true&allow_no_indices=true", body)

    def index(self, index: str, document: dict) -> dict:
        return self._call("POST", f"/{index}/_doc?refresh=true", document)

    def put_index_template(self, name: str, template: dict) -> dict:
        return self._call("PUT", f"/_index_template/{name}", template)

    def healthy(self) -> bool:
        try:
            status = self._call("GET", "/_cluster/health", None).get("status")
        except (requests.RequestException, ElasticError):
            return False
        return status in ("green", "yellow")

    def _call(self, method: str, path: str, body: dict | None) -> dict:
        response = self._http.request(method, self._url + path, json=body, timeout=TIMEOUT_SECONDS)
        if response.status_code >= 400:
            raise ElasticError(f"{method} {path} -> {response.status_code}: {response.text[:300]}")
        return response.json()
