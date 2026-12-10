import json

from backend.repository.dependency import Dependency
from backend.repository.manifests import discover_dependencies, discover_dependencies_with_limitations
from backend.repository.registry import HttpFetcher, PackageInfo, package_info
from backend.repository.sbom import purl
from backend.repository.scanner import scan_repository
from backend.repository.versions import newest_satisfying

FILES = {
    "api/Api.csproj": """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
    <PackageReference Include="Serilog">
      <Version>[2.10.0]</Version>
    </PackageReference>
    <PackageReference Include="Dapper" />
  </ItemGroup>
</Project>
""",
    "Directory.Packages.props": """<Project>
  <ItemGroup><PackageVersion Include="Dapper" Version="2.0.123" /></ItemGroup>
</Project>
""",
    "legacy/packages.config": """<?xml version="1.0"?>
<packages>
  <package id="NUnit" version="3.13.0" developmentDependency="true" />
</packages>
""",
    "android/app/build.gradle": """dependencies {
    implementation 'com.squareup.okhttp3:okhttp:4.9.0'
    testImplementation("junit:junit:4.13.2")
    implementation group: 'com.google.code.gson', name: 'gson', version: '2.8.5'
    implementation "org.example:dynamic:$exampleVersion"
    implementation(libs.retrofit)
    implementation libs.bundles.json
    implementation libs.missing
}
""",
    "gradle/libs.versions.toml": """[versions]
retrofit = "2.9.0"

[libraries]
retrofit = { module = "com.squareup.retrofit2:retrofit", version.ref = "retrofit" }
guava = "com.google.guava:guava:31.0-jre"
moshi-core = "com.squareup.moshi:moshi:1.15.0"
unused = "org.unused:lib:1.0.0"

[bundles]
json = ["moshi-core", "guava"]
""",
    "core/Cargo.toml": """[package]
name = "core"

[dependencies]
serde = "1.0"
time = { version = "=0.1.43" }
local = { path = "../local" }

[dev-dependencies]
proptest = "1"
""",
    "core/Cargo.lock": """[[package]]
name = "core"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.150"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "proptest"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
""",
    "mobile/pubspec.yaml": """name: mobile
dependencies:
  flutter:
    sdk: flutter
  http: ^0.13.0
  dio:
    version: 4.0.0
  shared: # local package
    path: ../shared
dev_dependencies:
  mockito: 5.0.0
flutter:
  uses-material-design: true
""",
    "mobile/pubspec.lock": """packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dartlang.org"
    source: hosted
    version: "0.13.3"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
sdks:
  dart: ">=2.12.0 <3.0.0"
""",
    "ios/Package.swift": """let package = Package(
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0"),
        .package(url: "https://github.com/vapor/vapor.git", exact: "4.50.0"),
        .package(url: "https://github.com/acme/edge.git", branch: "main"),
    ]
)
""",
    "ios/Package.resolved": json.dumps({"pins": [
        {"identity": "swift-nio", "location": "https://github.com/apple/swift-nio.git",
         "state": {"revision": "abc", "version": "2.29.0"}},
    ], "version": 2}),
    "ios/Podfile": "target 'App' do\n  pod 'Alamofire', '~> 5.4'\n  pod 'Firebase/Analytics'\nend\n",
    "ios/Podfile.lock": "PODS:\n  - Alamofire (5.4.3)\n  - Firebase/Analytics (8.0.0):\n    - Firebase/Core\n  - Firebase/Core (8.0.0)\n\nDEPENDENCIES:\n  - Alamofire (~> 5.4)\n",
}


def _repository(tmp_path):
    for name, text in FILES.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return tmp_path


def _found(tmp_path):
    return {(item.ecosystem, item.name): item for item in discover_dependencies(_repository(tmp_path))}


def test_dotnet_references_borrow_central_versions(tmp_path):
    found = _found(tmp_path)

    assert found[("NuGet", "Newtonsoft.Json")].version == "12.0.1"
    assert found[("NuGet", "Newtonsoft.Json")].line == 3
    assert found[("NuGet", "Serilog")].version == "2.10.0"
    assert found[("NuGet", "Dapper")].version == "2.0.123"
    assert found[("NuGet", "Dapper")].manifest == "api/Api.csproj"
    assert found[("NuGet", "NUnit")].scope == "development"


def test_gradle_scripts(tmp_path):
    found = _found(tmp_path)

    assert found[("Maven", "com.squareup.okhttp3:okhttp")].version == "4.9.0"
    assert found[("Maven", "junit:junit")].scope == "development"
    assert found[("Maven", "com.google.code.gson:gson")].version == "2.8.5"
    assert found[("Maven", "org.example:dynamic")].version == ""


def test_gradle_version_catalog_references(tmp_path):
    found = _found(tmp_path)

    assert found[("Maven", "com.squareup.retrofit2:retrofit")].version == "2.9.0"
    assert found[("Maven", "com.squareup.retrofit2:retrofit")].manifest == "android/app/build.gradle"
    assert found[("Maven", "com.google.guava:guava")].version == "31.0-jre"
    assert found[("Maven", "com.squareup.moshi:moshi")].version == "1.15.0"
    assert ("Maven", "org.unused:lib") not in found
    assert not [key for key in found if key[1].startswith("libs.")]


def test_cargo_ranges_take_the_locked_version(tmp_path):
    found = _found(tmp_path)

    assert found[("crates.io", "serde")].version == "1.0.150"
    assert found[("crates.io", "serde")].direct
    assert found[("crates.io", "time")].version == "0.1.43"
    assert found[("crates.io", "proptest")].scope == "development"
    assert ("crates.io", "local") not in found
    assert ("crates.io", "core") not in found


def test_pub_skips_sdk_and_path_packages(tmp_path):
    found = _found(tmp_path)

    assert found[("Pub", "http")].version == "0.13.3"
    assert found[("Pub", "http")].manifest == "mobile/pubspec.yaml"
    assert found[("Pub", "dio")].version == "4.0.0"
    assert found[("Pub", "mockito")].scope == "development"
    assert ("Pub", "flutter") not in found
    assert ("Pub", "shared") not in found


def test_swift_and_cocoapods(tmp_path):
    found = _found(tmp_path)

    assert found[("SwiftURL", "github.com/apple/swift-nio")].version == "2.29.0"
    assert found[("SwiftURL", "github.com/vapor/vapor")].version == "4.50.0"
    assert found[("SwiftURL", "github.com/acme/edge")].version == ""
    assert found[("CocoaPods", "Alamofire")].version == "5.4.3"
    assert found[("CocoaPods", "Firebase")].version == "8.0.0"


def test_purls_for_new_ecosystems():
    assert purl("NuGet", "Newtonsoft.Json", "12.0.1") == "pkg:nuget/newtonsoft.json@12.0.1"
    assert purl("crates.io", "serde", "1.0.150") == "pkg:cargo/serde@1.0.150"
    assert purl("Pub", "http", "0.13.3") == "pkg:pub/http@0.13.3"
    assert purl("SwiftURL", "github.com/apple/swift-nio", "2.29.0") == "pkg:swift/github.com/apple/swift-nio@2.29.0"
    assert purl("CocoaPods", "Alamofire", "5.4.3") == "pkg:cocoapods/Alamofire@5.4.3"


REGISTRY = {
    "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json": {"versions": ["12.0.1", "13.0.3", "14.0.0-beta1"]},
    "https://crates.io/api/v1/crates/serde": {
        "crate": {"max_stable_version": "1.0.200", "created_at": "2014-12-05T00:00:00Z",
                  "repository": "https://github.com/serde-rs/serde"},
        "versions": [{"num": "1.0.200", "license": "MIT OR Apache-2.0", "created_at": "2024-05-01T00:00:00Z"}],
    },
    "https://pub.dev/api/packages/http": {
        "isDiscontinued": True,
        "latest": {"version": "1.2.0", "published": "2024-01-01T00:00:00Z",
                   "pubspec": {"repository": "https://github.com/dart-lang/http"}},
        "versions": [{"version": "0.13.3", "published": "2021-05-01T00:00:00Z"}],
    },
}


def test_registry_lookups_for_new_ecosystems():
    nuget = package_info("NuGet", "Newtonsoft.Json", REGISTRY.get)
    crate = package_info("crates.io", "serde", REGISTRY.get)
    pub = package_info("Pub", "http", REGISTRY.get)

    assert nuget.latest == "13.0.3"
    assert (crate.latest, crate.license, crate.repository) == ("1.0.200", "MIT OR Apache-2.0", "serde-rs/serde")
    assert pub.latest == "1.2.0" and pub.deprecated and pub.repository == "dart-lang/http"
    assert package_info("crates.io", "missing", REGISTRY.get) is None


ADVISORY = {
    "id": "GHSA-newtonsoft",
    "summary": "Improper handling of exceptional conditions",
    "database_specific": {"severity": "HIGH"},
    "affected": [{"package": {"name": "Newtonsoft.Json", "ecosystem": "NuGet"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "13.0.1"}]}]}],
}


def test_nuget_advisories_reach_the_report(tmp_path):
    queried = []

    def post(_url, payload):
        queried.extend(query["package"]["ecosystem"] for query in payload["queries"])
        return {"results": [
            {"vulns": [{"id": "GHSA-newtonsoft"}] if query["package"]["name"] == "Newtonsoft.Json" else []}
            for query in payload["queries"]
        ]}

    def fetch(url):
        return ADVISORY if url.endswith("/GHSA-newtonsoft") else REGISTRY.get(url)

    report = scan_repository(_repository(tmp_path), fetch=fetch, post=post)

    assert {"NuGet", "Maven", "crates.io", "Pub", "SwiftURL", "CocoaPods"} <= set(queried)
    finding = next(item for item in report["findings"] if "GHSA-newtonsoft" in json.dumps(item))
    assert finding["location"] == "api/Api.csproj:3"
    assert "13.0.1" in json.dumps(finding)


def _discover(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return discover_dependencies(tmp_path)


def test_nuget_references_use_the_nearest_central_props(tmp_path):
    props = '<Project><ItemGroup><PackageVersion Include="Foo" Version="{}" />{}</ItemGroup></Project>'
    found = _discover(tmp_path, {
        "service-a/Directory.Packages.props": props.format("1.0.0", ""),
        "service-b/Directory.Packages.props": props.format("2.0.0", '<PackageVersion Include="Unused" Version="1.0.0" />'),
        "service-b/src/Service.csproj": '<Project><ItemGroup><PackageReference Include="Foo" /></ItemGroup></Project>',
    })

    assert [(item.name, item.version, item.manifest, item.direct) for item in found] == [
        ("Foo", "2.0.0", "service-b/src/Service.csproj", True)
    ]


def test_cargo_workspace_definitions_and_non_registry_sources(tmp_path):
    found = _discover(tmp_path, {
        "Cargo.toml": """[workspace.dependencies]
serde = "=1.0.100"
renamed = { package = "real-crate", version = "=2.0.0" }
unused = "=3.0.0"
""",
        "member/Cargo.toml": """[dependencies]
serde = { workspace = true }
renamed = { workspace = true }
widget = { git = "https://example.com/fork", version = "1.2.3" }
private = { version = "1.0", registry = "internal" }
""",
        "Cargo.lock": """[[package]]
name = "weird"
version = "1.0.0"
source = ["registry+https://github.com/rust-lang/crates.io-index"]
""",
    })

    assert {(item.name, item.version, item.manifest) for item in found} == {
        ("serde", "1.0.100", "member/Cargo.toml"),
        ("real-crate", "2.0.0", "member/Cargo.toml"),
    }


def test_pub_packages_from_private_hosts_are_skipped(tmp_path):
    found = _discover(tmp_path, {
        "pubspec.yaml": "name: app\ndependencies:\n  private_pkg:\n    hosted: https://packages.example.org\n    version: 1.0.0\n",
        "pubspec.lock": """packages:
  http:
    dependency: transitive
    description:
      name: http
      url: "https://packages.example.org"
    source: hosted
    version: "1.0.0"
  path:
    dependency: transitive
    description:
      name: path
      url: "https://pub.dev"
    source: hosted
    version: "1.9.0"
""",
    })

    assert [(item.name, item.version) for item in found] == [("path", "1.9.0")]


def test_unlocked_native_ranges_resolve_to_the_newest_allowed_release():
    assert newest_satisfying("crates.io", "1", ["1.0.0", "1.9.0", "2.0.0"]) == "1.9.0"
    assert newest_satisfying("Pub", "^0.13.0", ["0.13.3", "0.13.6", "1.0.0"]) == "0.13.6"
    assert newest_satisfying("NuGet", "[1.0,2.0)", ["1.0.0", "1.5.0", "2.0.0"]) == "1.5.0"
    assert newest_satisfying("NuGet", "1.0", ["0.9.0", "1.5.0", "3.0.0-beta"]) == "1.5.0"


def test_registry_fetcher_uses_bounded_transient_get_retries():
    fetcher = HttpFetcher()
    retry = fetcher.session.get_adapter("https://").max_retries
    assert retry.total == 2
    assert retry.connect == 2 and retry.read == 2 and retry.status == 2
    assert retry.backoff_max == 2
    assert retry.status_forcelist == (429, 500, 502, 503, 504)
    assert retry.allowed_methods == frozenset({"GET"})
    assert retry.respect_retry_after_header is False



def test_registry_fetcher_uses_separate_sessions_for_parallel_workers(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock

    fetcher = HttpFetcher()
    barrier = Barrier(2)
    lock = Lock()
    sessions = []
    calls = []

    class Response:
        status_code = 200

        def json(self):
            return {"ok": True}

    class Session:
        def get(self, url, timeout):
            barrier.wait(timeout=2)
            with lock:
                calls.append((url, timeout))
            return Response()

    def new_session():
        session = Session()
        with lock:
            sessions.append(session)
        return session

    monkeypatch.setattr(fetcher, "_new_session", new_session)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(fetcher, ("https://one.example", "https://two.example")))

    assert results == [{"ok": True}, {"ok": True}]
    assert len(sessions) == 2
    assert {timeout for _, timeout in calls} == {(3, 5)}
    assert fetcher("https://one.example") == {"ok": True}
    assert len(calls) == 2


def test_metadata_prefetch_deduplicates_registry_and_upstream_lookups(tmp_path, monkeypatch):
    from backend.repository.scanner import RepositoryScanner
    from backend.repository import supply_chain_scanner

    from threading import Barrier

    registry_calls = []
    activity_calls = []
    both_started = Barrier(2)

    def fake_package_info(ecosystem, name, fetch):
        registry_calls.append((ecosystem, name))
        both_started.wait(timeout=2)
        return PackageInfo(repository="acme/shared")

    scanner = RepositoryScanner(tmp_path, fetch=lambda _url: None, github_fetch=lambda _url: None)
    monkeypatch.setattr(supply_chain_scanner, "package_info", fake_package_info)
    monkeypatch.setattr(
        scanner,
        "activity",
        lambda slug: activity_calls.append(slug),
    )
    dependencies = [
        Dependency(name="alpha", ecosystem="npm"),
        Dependency(name="beta", ecosystem="pypi"),
        Dependency(name="alpha", ecosystem="npm"),
    ]

    scanner.prefetch_metadata(dependencies)

    assert sorted(registry_calls) == [("npm", "alpha"), ("pypi", "beta")]
    assert activity_calls == ["acme/shared"]


def test_composer_manifest_and_lockfile_resolve_direct_runtime_and_dev_packages(tmp_path):
    found = _discover(tmp_path, {
        "composer.json": json.dumps({
            "require": {"laravel/framework": "^10.0", "monolog/monolog": "2.9.1", "ext-json": "*"},
            "require-dev": {"phpunit/phpunit": "^10.0"},
        }),
        "composer.lock": json.dumps({
            "packages": [{"name": "laravel/framework", "version": "v10.2.0"},
                         {"name": "monolog/monolog", "version": "2.9.1"},
                         {"name": "psr/container", "version": "2.0.2"}],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "10.1.0"}],
        }),
    })
    packages = {(item.name, item.version, item.scope, item.direct) for item in found}
    assert ("laravel/framework", "10.2.0", "runtime", True) in packages
    assert ("monolog/monolog", "2.9.1", "runtime", True) in packages
    assert ("phpunit/phpunit", "10.1.0", "development", True) in packages
    assert ("psr/container", "2.0.2", "runtime", False) in packages
    assert not any(name == "ext-json" for name, *_ in packages)


def test_gemfile_and_lockfile_resolve_static_gems_and_development_groups(tmp_path):
    found = _discover(tmp_path, {
        "Gemfile": """source "https://rubygems.org"
gem "rails", "~> 7.1"
group :development, :test do
  gem "rspec", "~> 3.0"
end
""",
        "Gemfile.lock": """GEM
  remote: https://rubygems.org/
  specs:
    rails (7.1.2)
    rspec (3.12.0)

DEPENDENCIES
  rails (~> 7.1)
  rspec (~> 3.0)

BUNDLED WITH
   2.4.0
""",
    })
    packages = {(item.name, item.version, item.scope, item.direct) for item in found}
    assert ("rails", "7.1.2", "runtime", True) in packages
    assert ("rspec", "3.12.0", "development", True) in packages


def test_dynamic_gemfile_sources_are_reported_as_coverage_gaps(tmp_path):
    (tmp_path / "Gemfile").write_text(
        'gem "private-gem", git: "https://example.invalid/private-gem"\\n'
    )
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "Ruby / Bundler"
    assert "not resolved" in limitations[0]["reason"]


def test_malformed_composer_json_is_reported_as_a_coverage_gap(tmp_path):
    (tmp_path / "composer.json").write_text('{"require": [}')
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert "syntax is invalid" in limitations[0]["reason"]



def test_composer_and_bundler_multi_project_manifests_keep_project_paths(tmp_path):
    found = _discover(tmp_path, {
        "services/billing/composer.json": json.dumps({"require": {"guzzlehttp/guzzle": "^7.0"}}),
        "services/billing/composer.lock": json.dumps({"packages": [{"name": "guzzlehttp/guzzle", "version": "7.8.1"}]}),
        "tools/release/Gemfile": 'gem "rake", "13.2.1"\\n',
        "tools/release/Gemfile.lock": "GEM\n  specs:\n    rake (13.2.1)\n    thor (1.3.1)\n\nDEPENDENCIES\n  rake (= 13.2.1)\n",
    })
    assert any(item.name == "guzzlehttp/guzzle" and item.manifest == "services/billing/composer.json" for item in found)
    assert any(item.name == "rake" and item.manifest == "tools/release/Gemfile" for item in found)
    assert any(item.name == "thor" and not item.direct for item in found)



def test_non_object_composer_manifest_is_reported_as_a_coverage_gap(tmp_path):
    (tmp_path / "composer.json").write_text("[]")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert "syntax is invalid" in limitations[0]["reason"]



def test_malformed_dotnet_project_is_reported_instead_of_empty_success(tmp_path):
    (tmp_path / "Service.csproj").write_text("<Project><ItemGroup>")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["path"] == "Service.csproj"
    assert "syntax is invalid" in limitations[0]["reason"]


def test_cargo_non_registry_sources_are_reported_as_coverage_gaps(tmp_path):
    (tmp_path / "Cargo.toml").write_text("""[dependencies]
serde = "1.0"
local = { path = "../local" }
fork = { git = "https://example.invalid/fork" }
private = { version = "1.0", registry = "internal" }
""")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert any(item.name == "serde" for item in dependencies)
    assert limitations
    assert limitations[0]["platform"] == "Rust / Cargo"


def test_pubspec_local_and_private_hosted_dependencies_are_coverage_gaps(tmp_path):
    (tmp_path / "pubspec.yaml").write_text("""name: app
dependencies:
  http: ^1.0.0
  shared:
    path: ../shared
  private_pkg:
    hosted: https://packages.example.invalid
    version: 1.0.0
""")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert any(item.name == "http" for item in dependencies)
    assert len(limitations) >= 2
    assert all(item["platform"] == "Flutter / Dart pub" for item in limitations)


def test_swift_branch_dependencies_are_retained_as_unresolved(tmp_path):
    (tmp_path / "Package.swift").write_text(
        'let package = Package(dependencies: [.package(url: "https://github.com/acme/edge.git", branch: "main")])'
    )
    dependencies = discover_dependencies(tmp_path)
    assert len(dependencies) == 1
    assert dependencies[0].name == "github.com/acme/edge"
    assert dependencies[0].version == ""


def test_go_and_maven_manifests_are_discovered_in_multi_project_layout(tmp_path):
    found = _discover(tmp_path, {
        "services/catalog/go.mod": """module example.com/catalog
go 1.22
require github.com/google/uuid v1.6.0
""",
        "services/billing/pom.xml": """<project>
  <dependencies>
    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version></dependency>
  </dependencies>
</project>
""",
    })
    assert any(item.name == "github.com/google/uuid" and item.manifest == "services/catalog/go.mod" for item in found)
    assert any(item.name == "org.apache.commons:commons-lang3" and item.manifest == "services/billing/pom.xml" for item in found)


def test_malformed_cargo_manifest_is_reported_as_a_coverage_gap(tmp_path):
    (tmp_path / "Cargo.toml").write_text("""[dependencies
serde = "1.0"
""")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert "syntax is invalid" in limitations[0]["reason"]



def test_missing_gradle_catalog_alias_is_reported_as_a_coverage_gap(tmp_path):
    (tmp_path / "build.gradle").write_text(
        'dependencies { implementation(libs.notDefined) }'
    )
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "Java / Gradle"
    assert "libs.notDefined" in limitations[0]["reason"]


def test_go_replace_directives_are_reported_as_coverage_gaps(tmp_path):
    (tmp_path / "go.mod").write_text("""module example.com/app
go 1.22
require github.com/google/uuid v1.6.0
replace github.com/google/uuid => ../uuid
""")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert any(item.name == "github.com/google/uuid" for item in dependencies)
    assert limitations
    assert limitations[0]["platform"] == "Go modules"


def test_malformed_go_require_directive_is_reported(tmp_path):
    (tmp_path / "go.mod").write_text("""module example.com/app
go 1.22
require
""")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert "Malformed Go require" in limitations[0]["reason"]



def test_nuget_lockfile_preserves_direct_and_transitive_packages(tmp_path):
    found = _discover(tmp_path, {
        "api/Api.csproj": '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>',
        "api/packages.lock.json": json.dumps({
            "dependencies": {"net8.0": {
                "Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1"},
                "System.Memory": {"type": "Transitive", "resolved": "4.5.5"},
            }},
        }),
    })
    packages = {(item.name, item.version, item.direct) for item in found}
    assert ("Newtonsoft.Json", "12.0.1", True) in packages
    assert ("System.Memory", "4.5.5", False) in packages


def test_gradle_lockfile_preserves_direct_and_transitive_packages(tmp_path):
    found = _discover(tmp_path, {
        "service/build.gradle": """dependencies {
    implementation 'org.example:service-api:1.0.0'
    testImplementation 'org.example:test-kit:1.0.0'
}
""",
        "service/gradle.lockfile": """org.example:service-api:1.2.0=compileClasspath
org.example:core:2.0.0=runtimeClasspath
org.example:test-kit:1.1.0=testCompileClasspath
""",
    })
    packages = {(item.name, item.version, item.direct, item.scope) for item in found}
    assert ("org.example:service-api", "1.2.0", True, "runtime") in packages
    assert ("org.example:core", "2.0.0", False, "runtime") in packages
    assert ("org.example:test-kit", "1.1.0", True, "development") in packages


def test_maven_parent_and_bom_resolution_are_reported_as_partial(tmp_path):
    (tmp_path / "pom.xml").write_text("""<project>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.example</groupId><artifactId>platform-bom</artifactId><version>1.0.0</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies><dependency><groupId>org.example</groupId><artifactId>client</artifactId></dependency></dependencies>
</project>
""")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert any(item.name == "org.example:client" and item.version == "" for item in dependencies)
    assert limitations
    assert limitations[0]["platform"] == "Java / Maven"


def test_composer_custom_path_repository_is_a_coverage_gap(tmp_path):
    (tmp_path / "composer.json").write_text(json.dumps({
        "repositories": [{"type": "path", "url": "packages/*"}],
        "require": {"acme/internal-package": "^1.0"},
    }))
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert any(item.name == "acme/internal-package" for item in dependencies)
    assert limitations
    assert limitations[0]["platform"] == "PHP / Composer"


def test_swift_path_package_syntax_is_reported_as_unparsed(tmp_path):
    (tmp_path / "Package.swift").write_text(
        'let package = Package(dependencies: [.package(path: "../LocalPackage")])'
    )
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "Swift Package Manager"


def test_cocoapods_git_source_is_not_sent_to_public_registry(tmp_path):
    (tmp_path / "Podfile").write_text("pod 'PrivateKit', :git => 'https://example.invalid/private.git'\\n")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "CocoaPods"


def test_malformed_gradle_catalog_toml_is_reported(tmp_path):
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle/libs.versions.toml").write_text("[libraries\\nfoo = \"org.example:foo:1.0\"")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert "syntax is invalid" in limitations[0]["reason"]


def test_malformed_swift_package_resolved_json_is_reported(tmp_path):
    (tmp_path / "Package.resolved").write_text('{"pins": [}')
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert "syntax is invalid" in limitations[0]["reason"]


def test_malformed_pubspec_yaml_is_reported(tmp_path):
    (tmp_path / "pubspec.yaml").write_text("dependencies\\n  http ^1.0.0\\n")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "Flutter / Dart pub"



def _ecosystem_evidence_files_primary():
    return {
        "dotnet/Api.csproj": '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>',
        "java/pom.xml": """<project>
  <dependencies>
    <dependency><groupId>org.example</groupId><artifactId>java-client</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>
""",
        "gradle/build.gradle": """dependencies {
    implementation 'org.example:gradle-client:1.2.3'
}
""",
        "gradle/gradle.lockfile": "org.example:gradle-client:1.2.3=compileClasspath\n",
        "go/go.mod": """module example.com/app
go 1.22
require github.com/google/uuid v1.6.0
""",
        "rust/Cargo.toml": """[dependencies]
serde = "=1.0.200"
""",
        "rust/Cargo.lock": """[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
""",
    }


def _ecosystem_evidence_files_secondary():
    return {
        "php/composer.json": json.dumps({"require": {"monolog/monolog": "2.9.1"}}),
        "php/composer.lock": json.dumps({"packages": [{"name": "monolog/monolog", "version": "2.9.1"}]}),
        "ruby/Gemfile": 'gem "rails", "7.1.2"\n',
        "ruby/Gemfile.lock": "GEM\n  specs:\n    rails (7.1.2)\n\nDEPENDENCIES\n  rails (= 7.1.2)\n",
        "dart/pubspec.yaml": """name: fixture
dependencies:
  http: 1.2.0
""",
        "dart/pubspec.lock": """packages:
  http:
    dependency: direct main
    description:
      name: http
    source: hosted
    version: "1.2.0"
""",
        "swift/Package.swift": 'let package = Package(dependencies: [.package(url: "https://github.com/apple/swift-nio.git", from: "2.65.0")])',
        "swift/Package.resolved": json.dumps({"pins": [{"identity": "swift-nio", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-nio.git", "state": {"version": "2.65.0"}}]}),
        "ios/Podfile": "pod 'Alamofire', '5.9.0'\n",
        "ios/Podfile.lock": "PODS:\n  - Alamofire (5.9.0)\n",
    }


def _write_ecosystem_evidence_files(root):
    for files in (_ecosystem_evidence_files_primary(), _ecosystem_evidence_files_secondary()):
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)


def _ecosystem_evidence_targets():
    return {
        ("NuGet", "Newtonsoft.Json"): ("dotnet/Api.csproj", "12.0.1"),
        ("Maven", "org.example:java-client"): ("java/pom.xml", "1.0.0"),
        ("Maven", "org.example:gradle-client"): ("gradle/build.gradle", "1.2.3"),
        ("Go", "github.com/google/uuid"): ("go/go.mod", "1.6.0"),
        ("crates.io", "serde"): ("rust/Cargo.toml", "1.0.200"),
        ("Packagist", "monolog/monolog"): ("php/composer.json", "2.9.1"),
        ("RubyGems", "rails"): ("ruby/Gemfile", "7.1.2"),
        ("Pub", "http"): ("dart/pubspec.yaml", "1.2.0"),
        ("SwiftURL", "github.com/apple/swift-nio"): ("swift/Package.swift", "2.65.0"),
        ("CocoaPods", "Alamofire"): ("ios/Podfile", "5.9.0"),
    }


def _ecosystem_evidence_callbacks(advisory_ids):
    advisories = {
        advisory_id: {
            "id": advisory_id,
            "summary": "Fixture vulnerability for source evidence verification",
            "database_specific": {"severity": "HIGH"},
            "affected": [{
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "99.0.0"}]}],
            }],
        }
        for (ecosystem, name), advisory_id in advisory_ids.items()
    }

    def post(_url, payload):
        results = []
        for query in payload["queries"]:
            key = (query["package"]["ecosystem"], query["package"]["name"])
            advisory_id = advisory_ids.get(key)
            results.append({"vulns": [{"id": advisory_id}]} if advisory_id else {})
        return {"results": results}

    def fetch(url):
        return advisories.get(url.rsplit("/", 1)[-1])

    return fetch, post


def test_vulnerability_findings_keep_ecosystem_package_version_and_source_evidence(tmp_path):
    targets = _ecosystem_evidence_targets()
    _write_ecosystem_evidence_files(tmp_path)
    advisory_ids = {
        key: f"GHSA-fixture-{index:04d}" for index, key in enumerate(targets, start=1)
    }
    fetch, post = _ecosystem_evidence_callbacks(advisory_ids)
    report = scan_repository(tmp_path, fetch=fetch, post=post)

    for (ecosystem, package), (manifest, version) in targets.items():
        advisory_id = advisory_ids[(ecosystem, package)]
        finding = next(item for item in report["findings"] if advisory_id in json.dumps(item))
        assert finding["location"].startswith(manifest + ":")
        assert package in json.dumps(finding)
        assert ecosystem in json.dumps(finding)
        assert version in json.dumps(finding)



def test_go_mod_indirect_modules_remain_transitive(tmp_path):
    found = _discover(tmp_path, {
        "go.mod": """module example.com/app
go 1.22
require (
    github.com/google/uuid v1.6.0
    golang.org/x/text v0.15.0 // indirect
)
""",
    })
    packages = {(item.name, item.version, item.direct) for item in found}
    assert ("github.com/google/uuid", "v1.6.0", True) in packages
    assert ("golang.org/x/text", "v0.15.0", False) in packages


def test_cargo_lockfile_retains_transitive_crates(tmp_path):
    found = _discover(tmp_path, {
        "Cargo.toml": '[dependencies]\nserde = "=1.0.200"\n',
        "Cargo.lock": """[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "itoa"
version = "1.0.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
""",
    })
    packages = {(item.name, item.version, item.direct) for item in found}
    assert ("serde", "1.0.200", True) in packages
    assert ("itoa", "1.0.11", False) in packages


def test_pubspec_lockfile_retains_transitive_hosted_packages(tmp_path):
    found = _discover(tmp_path, {
        "pubspec.yaml": "name: app\ndependencies:\n  http: ^1.0.0\n",
        "pubspec.lock": """packages:
  http:
    dependency: direct main
    description:
      name: http
    source: hosted
    version: "1.2.0"
  meta:
    dependency: transitive
    description:
      name: meta
    source: hosted
    version: "1.15.0"
""",
    })
    packages = {(item.name, item.version, item.direct) for item in found}
    assert ("http", "1.2.0", True) in packages
    assert ("meta", "1.15.0", False) in packages


def test_swift_resolved_file_retains_transitive_packages(tmp_path):
    found = _discover(tmp_path, {
        "Package.swift": 'let package = Package(dependencies: [.package(url: "https://github.com/apple/swift-nio.git", from: "2.65.0")])',
        "Package.resolved": json.dumps({"pins": [
            {"identity": "swift-nio", "location": "https://github.com/apple/swift-nio.git", "state": {"version": "2.65.0"}},
            {"identity": "swift-collections", "location": "https://github.com/apple/swift-collections.git", "state": {"version": "1.0.0"}},
        ]}),
    })
    packages = {(item.name, item.version, item.direct) for item in found}
    assert ("github.com/apple/swift-nio", "2.65.0", True) in packages
    assert ("github.com/apple/swift-collections", "1.0.0", False) in packages


def test_podfile_lock_retains_transitive_pods(tmp_path):
    found = _discover(tmp_path, {
        "Podfile": "pod 'Alamofire', '5.9.0'\n",
        "Podfile.lock": """PODS:
  - Alamofire (5.9.0)
  - AFNetworking (4.0.1)

DEPENDENCIES:
  - Alamofire (5.9.0)
""",
    })
    packages = {(item.name, item.version, item.direct) for item in found}
    assert ("Alamofire", "5.9.0", True) in packages
    assert ("AFNetworking", "4.0.1", False) in packages


def test_malformed_gemfile_declaration_is_reported(tmp_path):
    (tmp_path / "Gemfile").write_text('gem rails, "7.1.2"')
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "Ruby / Bundler"


def test_malformed_swift_package_declaration_is_reported(tmp_path):
    (tmp_path / "Package.swift").write_text('let package = Package(dependencies: [.package(url: , from: )])')
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "Swift Package Manager"



def test_malformed_podfile_declaration_is_reported(tmp_path):
    (tmp_path / "Podfile").write_text("pod Alamofire, 5.9.0")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "CocoaPods"



def _multi_project_ecosystem_files():
    return {
        "dotnet/api/Api.csproj": '<Project><ItemGroup><PackageReference Include="Api.Dependency" Version="1.0.0" /></ItemGroup></Project>',
        "dotnet/worker/Worker.csproj": '<Project><ItemGroup><PackageReference Include="Worker.Dependency" Version="2.0.0" /></ItemGroup></Project>',
        "java/api/pom.xml": "<project><dependencies><dependency><groupId>org.example</groupId><artifactId>api-client</artifactId><version>1.0.0</version></dependency></dependencies></project>",
        "java/worker/pom.xml": "<project><dependencies><dependency><groupId>org.example</groupId><artifactId>worker-client</artifactId><version>2.0.0</version></dependency></dependencies></project>",
        "android/app/build.gradle": "dependencies { implementation 'org.example:app-lib:1.0.0' }",
        "android/admin/build.gradle": "dependencies { implementation 'org.example:admin-lib:2.0.0' }",
        "go/api/go.mod": "module github.com/acme/api\ngo 1.22\nrequire github.com/acme/api-dep v1.0.0\n",
        "go/worker/go.mod": "module github.com/acme/worker\ngo 1.22\nrequire github.com/acme/worker-dep v2.0.0\n",
        "rust/app/Cargo.toml": '[dependencies]\napp-crate = "=1.0.0"\n',
        "rust/cli/Cargo.toml": '[dependencies]\ncli-crate = "=2.0.0"\n',
        "php/api/composer.json": json.dumps({"require": {"acme/api": "1.0.0"}}),
        "php/worker/composer.json": json.dumps({"require": {"acme/worker": "2.0.0"}}),
        "ruby/api/Gemfile": 'gem "api-gem", "1.0.0"\n',
        "ruby/worker/Gemfile": 'gem "worker-gem", "2.0.0"\n',
        "dart/app/pubspec.yaml": "name: app\ndependencies:\n  api_pub: 1.0.0\n",
        "dart/worker/pubspec.yaml": "name: worker\ndependencies:\n  worker_pub: 2.0.0\n",
        "swift/app/Package.swift": 'let package = Package(dependencies: [.package(url: "https://github.com/acme/api-swift.git", from: "1.0.0")])',
        "swift/cli/Package.swift": 'let package = Package(dependencies: [.package(url: "https://github.com/acme/cli-swift.git", from: "2.0.0")])',
        "ios/app/Podfile": "pod 'ApiPod', '1.0.0'\n",
        "ios/extension/Podfile": "pod 'ExtensionPod', '2.0.0'\n",
    }


def _multi_project_ecosystem_expected():
    return {
        ("NuGet", "Api.Dependency"): "dotnet/api/Api.csproj",
        ("NuGet", "Worker.Dependency"): "dotnet/worker/Worker.csproj",
        ("Maven", "org.example:api-client"): "java/api/pom.xml",
        ("Maven", "org.example:worker-client"): "java/worker/pom.xml",
        ("Maven", "org.example:app-lib"): "android/app/build.gradle",
        ("Maven", "org.example:admin-lib"): "android/admin/build.gradle",
        ("Go", "github.com/acme/api-dep"): "go/api/go.mod",
        ("Go", "github.com/acme/worker-dep"): "go/worker/go.mod",
        ("crates.io", "app-crate"): "rust/app/Cargo.toml",
        ("crates.io", "cli-crate"): "rust/cli/Cargo.toml",
        ("Packagist", "acme/api"): "php/api/composer.json",
        ("Packagist", "acme/worker"): "php/worker/composer.json",
        ("RubyGems", "api-gem"): "ruby/api/Gemfile",
        ("RubyGems", "worker-gem"): "ruby/worker/Gemfile",
        ("Pub", "api_pub"): "dart/app/pubspec.yaml",
        ("Pub", "worker_pub"): "dart/worker/pubspec.yaml",
        ("SwiftURL", "github.com/acme/api-swift"): "swift/app/Package.swift",
        ("SwiftURL", "github.com/acme/cli-swift"): "swift/cli/Package.swift",
        ("CocoaPods", "ApiPod"): "ios/app/Podfile",
        ("CocoaPods", "ExtensionPod"): "ios/extension/Podfile",
    }


def test_all_prioritised_ecosystems_keep_project_boundaries_in_monorepos(tmp_path):
    found = _discover(tmp_path, _multi_project_ecosystem_files())
    manifests = {(item.ecosystem, item.name): item.manifest for item in found}
    for package, expected_manifest in _multi_project_ecosystem_expected().items():
        assert manifests[package] == expected_manifest


def test_unresolved_nuget_reference_marks_scan_partial(tmp_path):
    (tmp_path / "Api.csproj").write_text(
        '<Project><ItemGroup><PackageReference Include="Unresolved.Package" /></ItemGroup></Project>'
    )
    report = scan_repository(
        tmp_path,
        fetch=lambda _url: None,
        post=lambda _url, payload: {"results": [{} for _ in payload.get("queries", [])]},
    )
    assert report["scan"]["status"] == "partial"
    assert any(
        "Version for Unresolved.Package" in item["reason"]
        for item in report["scan"]["limitations"]
    )



def test_malformed_maven_pom_is_reported_as_a_coverage_gap(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><dependencies>")
    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)
    assert dependencies == []
    assert limitations
    assert limitations[0]["platform"] == "Dependencies"
    assert limitations[0]["path"] == "pom.xml"
    assert "syntax is invalid" in limitations[0]["reason"]
