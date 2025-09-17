#!/usr/bin/env python3

"""
Shai-Hulud npm malware scanner for GitHub organizations
=======================================================

This tool enumerates repositories in a GitHub organization and scans common
Node.js dependency manifests to detect known-compromised package name+version
pairs associated with the "Shai-Hulud" supply-chain attack. It parses
package-lock.json, yarn.lock, pnpm-lock.yaml, and (for pinned versions only)
package.json to find exact package versions and reports any matches.

Scope and behavior:
- Uses the GitHub REST API to list repos in the specified org and also the
  authenticated user's repos filtered to that org, to include private repos
  when the token has access.
- Examines repository default branch trees for dependency/lock files.
- Matches only exact versions (no ranges) to reduce false positives.

Reference:
- StepSecurity: ctrl/tinycolor and 40+ NPM Packages Compromised (Shai-Hulud)
  https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised

Bless the maker and its water.
"""

import argparse
import base64
import concurrent.futures
import dataclasses
import json
import os
import re
import sys
import time
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


GITHUB_API = "https://api.github.com"
DEFAULT_ORG = ""
SCAN_FILE_NAMES = {
    "package-lock.json": "package_lock_json",
    "yarn.lock": "yarn_lock",
    "pnpm-lock.yaml": "pnpm_lock",
    "package.json": "package_json",
}

# Compromised package list pasted as a raw multiline string for easy updates.
COMPROMISED_RAW = r"""
angulartics2	14.1.2, 14.1.1
@ctrl/deluge	7.2.2, 7.2.1
@ctrl/golang-template	1.4.3, 1.4.2
@ctrl/magnet-link	4.0.4, 4.0.3
@ctrl/ngx-codemirror	7.0.2, 7.0.1
@ctrl/ngx-csv	6.0.2, 6.0.1
@ctrl/ngx-emoji-mart	9.2.2, 9.2.1
@ctrl/ngx-rightclick	4.0.2, 4.0.1
@ctrl/qbittorrent	9.7.2, 9.7.1
@ctrl/react-adsense	2.0.2, 2.0.1
@ctrl/shared-torrent	6.3.2, 6.3.1
@ctrl/tinycolor	4.1.1, 4.1.2
@ctrl/torrent-file	4.1.2, 4.1.1
@ctrl/transmission	7.3.1
@ctrl/ts-base32	4.0.2, 4.0.1
json-rules-engine-simplified	0.2.4, 0.2.1
koa2-swagger-ui	5.11.2, 5.11.1
@nativescript-community/gesturehandler	2.0.35
@nativescript-community/sentry	4.6.43
@nativescript-community/text	1.6.13, 1.6.9, 1.6.10, 1.6.11, 1.6.12
@nativescript-community/ui-collectionview	6.0.6
@nativescript-community/ui-drawer	0.1.30
@nativescript-community/ui-image	4.5.6
@nativescript-community/ui-material-bottomsheet	7.2.72
@nativescript-community/ui-material-core	7.2.76, 7.2.72, 7.2.73, 7.2.74, 7.2.75
@nativescript-community/ui-material-core-tabs	7.2.76, 7.2.72, 7.2.73, 7.2.74, 7.2.75
ngx-color	10.0.2, 10.0.1
ngx-toastr	19.0.2, 19.0.1
ngx-trend	8.0.1
react-complaint-image	0.0.35, 0.0.32
react-jsonschema-form-conditionals	0.3.21, 0.3.18
react-jsonschema-form-extras	1.0.4
rxnt-authentication	0.0.6, 0.0.5, 0.0.3, 0.0.4
rxnt-healthchecks-nestjs	1.0.2, 1.0.3, 1.0.4, 1.0.5
rxnt-kue	1.0.4, 1.0.5, 1.0.6, 1.0.7
swc-plugin-component-annotate	1.9.2, 1.9.1
ts-gaussian	3.0.6, 3.0.5
@art-ws/common	2.0.28, 2.0.22
@art-ws/config-eslint	2.0.5, 2.0.4
@art-ws/config-ts	2.0.8, 2.0.7
@art-ws/db-context	2.0.24, 2.0.21
@art-ws/di	2.0.32, 2.0.28
@art-ws/di-node	2.0.13
@art-ws/eslint	1.0.6, 1.0.5
@art-ws/fastify-http-server	2.0.27, 2.0.24
@art-ws/http-server	2.0.25, 2.0.21
@art-ws/openapi	0.1.12, 0.1.9
@art-ws/package-base	1.0.6, 1.0.5
@art-ws/prettier	1.0.6, 1.0.5
@art-ws/slf	2.0.22, 2.0.15
@art-ws/ssl-info	1.0.10, 1.0.9
@art-ws/web-app	1.0.4, 1.0.3
@hestjs/core	0.2.1
@hestjs/cqrs	0.1.6
@hestjs/demo	0.1.2
@hestjs/eslint-config	0.1.2
@hestjs/logger	0.1.6
@hestjs/scalar	0.1.7
@hestjs/validation	0.1.6
@nexe/config-manager	0.1.1
@nexe/eslint-config	0.1.1
@nexe/logger	0.1.3
@operato/board	9.0.51, 9.0.50, 9.0.49, 9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42, 9.0.41, 9.0.40, 9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35
@operato/data-grist	9.0.37, 9.0.36, 9.0.35, 9.0.29
@operato/graphql	9.0.51, 9.0.50, 9.0.49, 9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42, 9.0.41, 9.0.40, 9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35, 9.0.22
@operato/headroom	9.0.37, 9.0.36, 9.0.35, 9.0.2
@operato/help	9.0.51, 9.0.50, 9.0.49, 9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42, 9.0.41, 9.0.40, 9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35
@operato/i18n	9.0.37, 9.0.36, 9.0.35
@operato/input	9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42, 9.0.41, 9.0.40, 9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35, 9.0.27
@operato/layout	9.0.37, 9.0.36, 9.0.35
@operato/popup	9.0.50, 9.0.49, 9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42, 9.0.41, 9.0.40, 9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35, 9.0.22
@operato/pull-to-refresh	9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42, 9.0.41, 9.0.40, 9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35
@operato/shell	9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35, 9.0.22
@operato/styles	9.0.37, 9.0.36, 9.0.35, 9.0.2
@operato/utils	9.0.51, 9.0.50, 9.0.49, 9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42, 9.0.41, 9.0.40, 9.0.39, 9.0.38, 9.0.37, 9.0.36, 9.0.35, 9.0.22
@teselagen/bounce-loader	0.3.17, 0.3.16
@teselagen/liquibase-tools	0.4.1
@teselagen/range-utils	0.3.15, 0.3.14
@teselagen/react-list	0.8.20, 0.8.19
@teselagen/react-table	6.10.22, 6.10.20, 6.10.19
@thangved/callback-window	1.1.4
@things-factory/attachment-base	9.0.50, 9.0.49, 9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42
@things-factory/auth-base	9.0.45, 9.0.44, 9.0.43, 9.0.42
@things-factory/email-base	9.0.54, 9.0.53, 9.0.52, 9.0.51, 9.0.50, 9.0.49, 9.0.48, 9.0.47, 9.0.46, 9.0.45, 9.0.44, 9.0.43, 9.0.42
@things-factory/env	9.042, 9.043, 9.044, 9.045
@things-factory/integration-base	9.042, 9.043, 9.044, 9.045
@things-factory/integration-marketplace	9.042, 9.043, 9.044, 9.045
@things-factory/shell	9.042, 9.043, 9.044, 9.045
@tnf-dev/api	1.0.8
@tnf-dev/core	1.0.8
@tnf-dev/js	1.0.8
@tnf-dev/mui	1.0.8
@tnf-dev/react	1.0.8
@ui-ux-gang/devextreme-angular-rpk	24.1.7
@yoobic/yobi	8.7.53
@yoobic/jpeg-camera-es6	1.0.13
airchief	0.3.1
airpilot	0.8.8
capacitor-notificationhandler	0.0.3, 0.0.2
capacitor-plugin-healthapp	0.0.3, 0.0.2
capacitor-plugin-ihealth	1.1.9, 1.1.8
capacitor-plugin-vonage	1.0.3, 1.0.2
capacitorandroidpermissions	0.0.5, 0.0.4
create-hest-app	0.1.9
db-evo	1.1.5, 1.1.4
devextreme-angular-rpk	21.2.8
eslint-config-teselagen	6.1.8, 6.1.7
globalize-rpk	1.7.4
graphql-sequelize-teselagen	5.3.9, 5.3.8
jumpgate	0.0.2
mcp-knowledge-graph	1.2.1
mstate-angular	0.4.4
mstate-cli	0.4.7
mstate-dev-react	1.1.1
mstate-react	1.6.5
ngx-bootstrap	20.0.4, 20.0.5, 20.0.6, 19.0.3, 18.1.4
ngx-ws	1.1.6, 1.1.5
oradm-to-gql	35.0.15, 35.0.14
oradm-to-sqlz	1.1.5, 1.1.2
ove-auto-annotate	0.0.10, 0.0.9
pm2-gelf-json	1.0.5, 1.0.4
tbssnch	1.0.2
teselagen-interval-tree	1.1.2
tg-client-query-builder	2.14.5, 2.14.4
tg-redbird	1.3.2, 1.3.1
tg-seq-gen	1.0.10, 1.0.9
ts-imports	1.0.2, 1.0.1
tvi-cli	0.1.5
ve-bamreader	0.2.7, 0.2.6
ve-editor	1.0.2, 1.0.1
voip-callkit	1.0.3, 1.0.2
wdio-web-reporter	0.1.3
yargs-help-output	5.0.3
yoo-styles	6.0.326
@ahmedhfarag/ngx-perfect-scrollbar	20.0.20
@ahmedhfarag/ngx-virtual-scroller	4.0.4
@crowdstrike/commitlint	8.1.1, 8.1.2
@crowdstrike/falcon-shoelace	0.4.1, 0.4.2
@crowdstrike/foundry-js	0.19.1, 0.19.2
@crowdstrike/glide-core	0.34.2, 0.34.3
@crowdstrike/logscale-dashboard	1.205.1, 1.205.2
@crowdstrike/logscale-file-editor	1.205.1, 1.205.2
@crowdstrike/logscale-parser-edit	1.205.1, 1.205.2
@crowdstrike/logscale-search	1.205.1, 1.205.2
@crowdstrike/tailwind-toucan-base	5.0.1, 5.0.2
@nativescript-community/arraybuffers	1.1.6, 1.1.7, 1.1.8
@nativescript-community/perms	3.0.5, 3.0.6, 3.0.7, 3.0.8
@nativescript-community/sqlite	3.5.2, 3.5.3, 3.5.4, 3.5.5
@nativescript-community/typeorm	0.2.30, 0.2.31, 0.2.32, 0.2.33
@nativescript-community/ui-document-picker	1.1.27, 1.1.28
@nativescript-community/ui-label	1.3.35, 1.3.36, 1.3.37
@nativescript-community/ui-material-bottom-navigation	7.2.72, 7.2.73, 7.2.74, 7.2.75
@nativescript-community/ui-material-ripple	7.2.72, 7.2.73, 7.2.74, 7.2.75
@nativescript-community/ui-material-tabs	7.2.72, 7.2.73, 7.2.74, 7.2.75
@nativescript-community/ui-pager	14.1.36, 14.1.37, 14.1.38
@nativescript-community/ui-pulltorefresh	2.5.4, 2.5.5, 2.5.6, 2.5.7
@nstudio/angular	20.0.4, 20.0.5, 20.0.6
@nstudio/focus	20.0.4, 20.0.5, 20.0.6
@nstudio/nativescript-checkbox	2.0.6, 2.0.7, 2.0.8, 2.0.9
@nstudio/nativescript-loading-indicator	5.0.1, 5.0.2, 5.0.3, 5.0.4
@nstudio/ui-collectionview	5.1.11, 5.1.12, 5.1.13, 5.1.14
@nstudio/web	20.0.4
@nstudio/web-angular	20.0.4
@nstudio/xplat	20.0.5, 20.0.6, 20.0.7
@nstudio/xplat-utils	20.0.5, 20.0.6, 20.0.7
browser-webdriver-downloader	3.0.8
config-cordova	0.8.5
cordova-plugin-voxeet2	1.0.24
cordova-voxeet	1.0.32
ember-browser-services	5.0.2, 5.0.3
ember-headless-form	1.1.2, 1.1.3
ember-headless-form-yup	1.0.1
ember-headless-table	2.1.5, 2.1.6
ember-url-hash-polyfill	1.0.12, 1.0.13
ember-velcro	2.2.1, 2.2.2
encounter-playground	0.0.2, 0.0.3, 0.0.4, 0.0.5
eslint-config-crowdstrike	11.0.2, 11.0.3
eslint-config-crowdstrike-node	4.0.4, 4.0.3
html-to-base64-image	1.0.2
mcfly-semantic-release	1.3.1
mcp-knowledge-base	0.0.2
mobioffice-cli	1.0.3
monorepo-next	13.0.1, 13.0.2
ng2-file-upload	7.0.2, 7.0.3, 8.0.1, 8.0.2, 8.0.3, 9.0.1
printjs-rpk	1.6.1
remark-preset-lint-crowdstrike	4.0.1, 4.0.2
thangved-react-grid	1.0.3
"""


def parse_compromised(raw: str) -> Dict[str, Set[str]]:
    compromised: Dict[str, Set[str]] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Expect lines like: "name\t1.2.3, 1.2.4" or "name\t1.2.3"
        if "\t" not in line:
            # If no versions listed, skip (should not happen)
            name = line.strip()
            if name:
                compromised.setdefault(name, set())
            continue
        name, versions_str = line.split("\t", 1)
        versions = {v.strip() for v in versions_str.split(",") if v.strip()}
        compromised.setdefault(name.strip(), set()).update(versions)
    return compromised


COMPROMISED = parse_compromised(COMPROMISED_RAW)


@dataclasses.dataclass
class Finding:
    package: str
    version: str
    file_path: str


@dataclasses.dataclass
class RepoScanResult:
    repo: str
    default_branch: str
    findings: List[Finding]


class GitHubClient:
    def __init__(self, token: str, max_retries: int = 3, request_delay_s: float = 0.0):
        self.token = token
        self.max_retries = max_retries
        self.request_delay_s = request_delay_s

    def _sleep_if_needed(self):
        if self.request_delay_s > 0:
            time.sleep(self.request_delay_s)

    def _request(self, method: str, url: str, accept: Optional[str] = None) -> Tuple[bytes, Dict[str, str]]:
        headers = {
            "Authorization": f"Bearer {self.token}",
            "User-Agent": "compromised-npm-scanner/1.0",
        }
        if accept:
            headers["Accept"] = accept
        request = Request(url, method=method, headers=headers)
        last_error: Optional[Exception] = None
        for attempt in range(1, self.max_retries + 1):
            self._sleep_if_needed()
            try:
                with urlopen(request) as resp:
                    body = resp.read()
                    rate_remaining = resp.headers.get("X-RateLimit-Remaining")
                    rate_reset = resp.headers.get("X-RateLimit-Reset")
                    if rate_remaining is not None and rate_reset is not None:
                        try:
                            remaining = int(rate_remaining)
                            reset_ts = int(rate_reset)
                            # If close to exhausting, sleep until reset plus a small buffer
                            if remaining <= 1:
                                now = int(time.time())
                                sleep_for = max(0, reset_ts - now + 1)
                                if sleep_for > 0:
                                    time.sleep(sleep_for)
                        except ValueError:
                            pass
                    return body, dict(resp.headers)
            except HTTPError as e:
                last_error = e
                if e.code == 403:
                    # Maybe secondary rate limit. Backoff exponential.
                    time.sleep(min(60, 2 ** attempt))
                    continue
                if 500 <= e.code < 600:
                    time.sleep(min(10, 2 ** attempt))
                    continue
                raise
            except URLError as e:
                last_error = e
                time.sleep(min(5, 2 ** attempt))
                continue
        assert last_error is not None
        raise last_error

    def list_repos(self, org: str) -> List[Dict[str, object]]:
        repos: List[Dict[str, object]] = []
        page = 1
        per_page = 100
        while True:
            url = f"{GITHUB_API}/orgs/{quote(org)}/repos?type=all&per_page={per_page}&page={page}"
            body, _ = self._request("GET", url)
            page_repos = json.loads(body.decode("utf-8"))
            if not isinstance(page_repos, list):
                # Possibly an error object
                raise RuntimeError(f"Unexpected response when listing repos: {page_repos}")
            repos.extend(page_repos)
            if len(page_repos) < per_page:
                break
            page += 1
        return repos

    def list_user_repos_for_org(self, org: str) -> List[Dict[str, object]]:
        """List repos visible to the authenticated user and filter to an org owner.
        This often returns private repos when the token has the right scopes (repo) and SSO is authorized.
        """
        repos: List[Dict[str, object]] = []
        page = 1
        per_page = 100
        while True:
            url = (
                f"{GITHUB_API}/user/repos?per_page={per_page}&page={page}"
                f"&visibility=all&affiliation=owner,collaborator,organization_member"
            )
            body, _ = self._request("GET", url)
            page_repos = json.loads(body.decode("utf-8"))
            if not isinstance(page_repos, list):
                raise RuntimeError(f"Unexpected response when listing user repos: {page_repos}")
            # Filter by owner login matching org
            for r in page_repos:
                try:
                    if r.get("owner", {}).get("login") == org:
                        repos.append(r)
                except Exception:
                    continue
            if len(page_repos) < per_page:
                break
            page += 1
        return repos

    def get_repo_tree(self, owner: str, repo: str, ref: str) -> List[Dict[str, object]]:
        # Use recursive=1 to fetch full tree (max 100k items)
        url = f"{GITHUB_API}/repos/{quote(owner)}/{quote(repo)}/git/trees/{quote(ref)}?recursive=1"
        body, _ = self._request("GET", url)
        data = json.loads(body.decode("utf-8"))
        if data.get("truncated"):
            # Fallback: not ideal; still return what we have
            pass
        tree = data.get("tree", [])
        if not isinstance(tree, list):
            raise RuntimeError(f"Unexpected tree response for {owner}/{repo}@{ref}")
        return tree

    def get_file_content(self, owner: str, repo: str, path: str, ref: str) -> str:
        url = f"{GITHUB_API}/repos/{quote(owner)}/{quote(repo)}/contents/{quote(path)}?ref={quote(ref)}"
        body, _ = self._request("GET", url)
        data = json.loads(body.decode("utf-8"))
        if isinstance(data, dict) and data.get("encoding") == "base64":
            content = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
            return content
        # If it's a redirect to raw, or different structure
        if isinstance(data, dict) and "download_url" in data and data["download_url"]:
            # Fetch raw
            raw_body, _ = self._request("GET", data["download_url"], accept="application/vnd.github.raw")
            return raw_body.decode("utf-8", errors="replace")
        raise RuntimeError(f"Unable to fetch content for {owner}/{repo}:{path}")


SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9\.-]+)?$")


def parse_package_json(text: str) -> Set[Tuple[str, str]]:
    results: Set[Tuple[str, str]] = set()
    try:
        data = json.loads(text)
    except Exception:
        return results
    if not isinstance(data, dict):
        return results
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if isinstance(spec, str) and SEMVER_RE.match(spec.strip()):
                results.add((name, spec.strip()))
    return results


def _collect_from_npm_deps_obj(name: str, obj: dict, results: Set[Tuple[str, str]]):
    version = obj.get("version")
    if isinstance(version, str):
        results.add((name, version))
    requires = obj.get("dependencies") or obj.get("requires")
    if isinstance(requires, dict):
        for child_name, child_obj in requires.items():
            # In v1 lock, child_obj may be {version: ..., requires: ...}
            if isinstance(child_obj, dict):
                _collect_from_npm_deps_obj(child_name, child_obj, results)


def parse_package_lock_json(text: str) -> Set[Tuple[str, str]]:
    results: Set[Tuple[str, str]] = set()
    try:
        data = json.loads(text)
    except Exception:
        return results
    if not isinstance(data, dict):
        return results
    # v2+ has "packages" map
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, obj in packages.items():
            if not isinstance(obj, dict):
                continue
            # Keys like "node_modules/pkg" or "node_modules/@scope/name"
            # Skip root "" entry
            if key == "":
                continue
            if key.startswith("node_modules/"):
                name = key[len("node_modules/") :]
                name = name.replace("\\", "/")
                version = obj.get("version")
                if isinstance(version, str):
                    results.add((name, version))
    # v1 or supplement: nested dependencies
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name, obj in deps.items():
            if isinstance(obj, dict):
                _collect_from_npm_deps_obj(name, obj, results)
    return results


def parse_yarn_lock(text: str) -> Set[Tuple[str, str]]:
    results: Set[Tuple[str, str]] = set()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        # Match key line: "name@^1.2.3", "name@~1.2.3" or multiple keys separated by ,
        m = re.match(r"^\s*\"([^\"]+)\"\s*:\s*$", line)
        if not m:
            # Yarn 2+/Berry also allows unquoted keys; handle generic 'key:' format
            m2 = re.match(r"^([^:\s][^:]*)\s*:\s*$", line)
            if not m2:
                i += 1
                continue
            raw_keys = [m2.group(1).strip()]
        else:
            # Split by ",\s*\" for multi-keys
            raw = m.group(1)
            raw_keys = [k.strip() for k in raw.split(",\" ")]
        # Find the version line within the block
        i += 1
        version: Optional[str] = None
        while i < len(lines) and (lines[i].startswith("  ") or lines[i].strip() == ""):
            v1 = re.search(r"^\s*version\s+\"([^\"]+)\"\s*$", lines[i])
            v2 = re.search(r"^\s*version\s*:\s*\"?([^\"]+)\"?\s*$", lines[i])
            if v1:
                version = v1.group(1).strip()
            elif v2:
                version = v2.group(1).strip()
            i += 1
        if version is None:
            continue
        # Derive package names from keys
        for key in raw_keys:
            key = key.strip().strip('"')
            # Keys look like: @scope/name@^1.2.3 or name@^1.2.3 or name@npm:1.2.3
            if key.startswith("@"):
                # Find second '@' occurrence (after scope)
                try:
                    second_at = key.index("@", 1)
                    pkg_name = key[:second_at]
                except ValueError:
                    # Fallback: cannot parse
                    continue
            else:
                # Name up to first '@'
                if "@" in key:
                    pkg_name = key.split("@", 1)[0]
                else:
                    pkg_name = key
            results.add((pkg_name, version))
    return results


def parse_pnpm_lock(text: str) -> Set[Tuple[str, str]]:
    results: Set[Tuple[str, str]] = set()
    # Heuristic parse: look for package entries under 'packages:' mapping where keys resemble '/name/1.2.3'
    for line in text.splitlines():
        # Match lines starting with optional spaces then '/<name>/<version>' or '/@scope/name/<version>'
        m = re.match(r"^\s{0,4}/([^:@\s][^\s:]*)/(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9\.-]+)?)\b", line)
        if m:
            name = m.group(1)
            version = m.group(2)
            # Pnpm uses '@scope/name' in the key; keep as-is
            results.add((name, version))
    return results


def match_against_compromised(pkgs: Iterable[Tuple[str, str]], compromised: Dict[str, Set[str]]) -> List[Tuple[str, str]]:
    matches: List[Tuple[str, str]] = []
    for name, version in pkgs:
        versions = compromised.get(name)
        if versions and version in versions:
            matches.append((name, version))
    return matches


def scan_repo(client: GitHubClient, owner: str, repo: dict) -> RepoScanResult:
    repo_name = str(repo.get("name"))
    default_branch = str(repo.get("default_branch") or "main")
    findings: List[Finding] = []

    # Progress log per repo
    try:
        print(f"Scanning {owner}/{repo_name} on branch {default_branch}")
    except Exception:
        pass

    try:
        tree = client.get_repo_tree(owner, repo_name, default_branch)
    except Exception as e:
        # Try again using the HEAD SHA to avoid branch name issues
        try:
            # Get branch to resolve SHA
            body, _ = client._request("GET", f"{GITHUB_API}/repos/{quote(owner)}/{quote(repo_name)}/branches/{quote(default_branch)}")
            branch_info = json.loads(body.decode("utf-8"))
            sha = branch_info.get("commit", {}).get("sha")
            if not sha:
                raise e
            tree = client.get_repo_tree(owner, repo_name, sha)
        except Exception:
            # Give up on this repo
            return RepoScanResult(repo=f"{owner}/{repo_name}", default_branch=default_branch, findings=findings)

    # Filter interesting files
    interesting_paths: List[str] = []
    for node in tree:
        if not isinstance(node, dict):
            continue
        if node.get("type") != "blob":
            continue
        path = node.get("path")
        if not isinstance(path, str):
            continue
        base = path.rsplit("/", 1)[-1]
        if base in SCAN_FILE_NAMES:
            interesting_paths.append(path)

    for path in interesting_paths:
        base = path.rsplit("/", 1)[-1]
        try:
            content = client.get_file_content(owner, repo_name, path, default_branch)
        except Exception:
            continue
        parsed: Set[Tuple[str, str]] = set()
        if base == "package-lock.json":
            parsed = parse_package_lock_json(content)
        elif base == "yarn.lock":
            parsed = parse_yarn_lock(content)
        elif base == "pnpm-lock.yaml":
            parsed = parse_pnpm_lock(content)
        elif base == "package.json":
            parsed = parse_package_json(content)
        else:
            parsed = set()
        matches = match_against_compromised(parsed, COMPROMISED)
        for name, version in matches:
            findings.append(Finding(package=name, version=version, file_path=path))

    return RepoScanResult(repo=f"{owner}/{repo_name}", default_branch=default_branch, findings=findings)


def run_scan(token: str, org: str, max_workers: int, delay: float) -> List[RepoScanResult]:
    client = GitHubClient(token=token, request_delay_s=delay)
    repos_org = client.list_repos(org)
    repos_user = client.list_user_repos_for_org(org)
    try:
        print(f"Detected {len(repos_org)} repositories via org endpoint for {org}")
        print(f"Detected {len(repos_user)} repositories via user endpoint for {org}")
    except Exception:
        pass
    # Merge unique by repo id if available, otherwise by full_name
    merged: Dict[object, Dict[str, object]] = {}
    for r in repos_org + repos_user:
        key = r.get("id") if r.get("id") is not None else r.get("full_name") or r.get("name")
        merged[key] = r
    repos_all = list(merged.values())
    # Filter archived and disabled
    repos = [r for r in repos_all if not r.get("archived") and not r.get("disabled")]
    try:
        print(f"Scanning {len(repos)} repositories after filtering archived/disabled (union set)")
        for r in repos:
            name = r.get("name")
            default_branch = r.get("default_branch") or "main"
            print(f"Queueing {org}/{name} (default_branch: {default_branch})")
    except Exception:
        pass

    results: List[RepoScanResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(scan_repo, client, org, repo) for repo in repos]
        for fut in concurrent.futures.as_completed(futures):
            try:
                result = fut.result()
            except Exception as e:
                # Skip on error
                continue
            results.append(result)
    # Sort results by repo name for stable output
    results.sort(key=lambda r: r.repo.lower())
    return results


def summarize(results: List[RepoScanResult]) -> Dict[str, object]:
    repos_with_findings = [r for r in results if r.findings]
    total_matches = sum(len(r.findings) for r in repos_with_findings)
    return {
        "repos_scanned": len(results),
        "repos_with_matches": len(repos_with_findings),
        "total_matches": total_matches,
    }


def to_serializable(results: List[RepoScanResult]) -> Dict[str, object]:
    data: Dict[str, object] = {
        "summary": summarize(results),
        "results": [
            {
                "repo": r.repo,
                "default_branch": r.default_branch,
                "findings": [
                    {"package": f.package, "version": f.version, "file_path": f.file_path}
                    for f in r.findings
                ],
            }
            for r in results
        ],
    }
    return data


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan GitHub repos in an org for compromised NPM packages (exact version matches).")
    parser.add_argument("--org", default=DEFAULT_ORG, help="GitHub organization to scan (default: [None])")
    parser.add_argument("--token", default=os.getenv("GITHUB_TOKEN"), help="GitHub token (default: $GITHUB_TOKEN)")
    parser.add_argument("--max-workers", type=int, default=4, help="Maximum concurrent repo scans (default: 4)")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between HTTP requests in seconds (default: 0)")
    parser.add_argument("--output", help="Write full JSON report to this path")
    args = parser.parse_args(argv)

    if not args.token:
        print("Error: GitHub token not provided (use --token or set GITHUB_TOKEN)", file=sys.stderr)
        return 2

    if not args.org:
        print("Error: GitHub org not provided (use --org or set GITHUB_ORG)", file=sys.stderr)
        return 2

    results = run_scan(token=args.token, org=args.org, max_workers=args.max_workers, delay=args.delay)
    summary = summarize(results)

    print(f"Scanned repos: {summary['repos_scanned']}")
    print(f"Repos with matches: {summary['repos_with_matches']}")
    print(f"Total matches: {summary['total_matches']}")

    if summary["repos_with_matches"]:
        print("")
        print("Findings:")
        for r in results:
            if not r.findings:
                continue
            print(f"- {r.repo} ({len(r.findings)} matches)")
            for f in r.findings:
                print(f"  - {f.package}@{f.version} in {f.file_path}")

    if args.output:
        data = to_serializable(results)
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=False)
        print(f"\nWrote JSON report to: {args.output}")

    # Exit with non-zero if any matches found (useful for CI)
    return 1 if summary["repos_with_matches"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
