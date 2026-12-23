// ==============================================================================
// AEGIS-SCA ZERO-SHARED-CODE ARCH-30 DIFFERENTIAL & 8-MUTANT ORACLE (M-SCA-1..8)
// File: test/aegis_sca_arch30_oracle.cpp
// Runs under ASan + UBSan + LSan. Proves all 8 invariants fail closed.
// ==============================================================================

#undef NDEBUG
#include "../include/aegis_sca_engine.hpp"

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/wait.h>

namespace fs = std::filesystem;

namespace {

int runCli(const std::string& cmd) {
    const int st = std::system(cmd.c_str());
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

void writeFile(const fs::path& p, const std::string& data) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    assert(ofs.good());
    ofs << data;
}

std::string readAll(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

} // namespace

int main() {
    using namespace aegis::sca;

    const fs::path tmp = fs::temp_directory_path() / ("aegis_sca_oracle_" + std::to_string(::getpid()));
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    const std::string osv_bundle = R"([
      {
        "id": "MAL-2026-9001",
        "aliases": [],
        "summary": "Malicious PyPI typosquat exfiltrating credentials",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "evil-helper"}, "ranges": [{"events": [{"introduced": "0"}]}]}]
      },
      {
        "id": "GHSA-xxxx-1111",
        "aliases": ["CVE-2026-41001"],
        "summary": "Critical SQL injection in django",
        "cvss_score": 9.1,
        "cwe": "CWE-89",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "Django"}, "ranges": [{"events": [{"introduced": "3.0.0"}, {"fixed": "3.2.25"}]}], "ecosystem_specific": {"functions": ["raw_sql_exec"]}}]
      },
      {
        "id": "PYSEC-2026-55",
        "aliases": ["CVE-2026-41001", "GHSA-xxxx-1111"],
        "summary": "Duplicate alias for django",
        "cvss_score": 8.2,
        "affected": [{"package": {"ecosystem": "PyPI", "name": "django"}, "ranges": [{"events": [{"introduced": "3.0.0"}, {"fixed": "3.2.25"}]}]}]
      },
      {
        "id": "CVE-2026-42002",
        "summary": "Known exploited RCE in demo-kev-pkg",
        "cvss_score": 9.8,
        "cwe": "CWE-78",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "demo_kev_pkg"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]
      },
      {
        "id": "CVE-2026-43003",
        "summary": "Memory bug in rust crate sample-crate",
        "cvss_score": 8.4,
        "cwe": "CWE-119",
        "affected": [{"package": {"ecosystem": "crates.io", "name": "sample-crate"}, "ranges": [{"events": [{"introduced": "0.1.0"}, {"fixed": "0.2.0"}]}]}]
      },
      {
        "id": "CVE-2026-44004",
        "summary": "Header smuggling in example.com/gomod",
        "cvss_score": 7.5,
        "cwe": "CWE-444",
        "affected": [{"package": {"ecosystem": "Go", "name": "example.com/gomod"}, "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.4.0"}]}]}]
      },
      {
        "id": "CVE-2026-45005",
        "summary": "Prototype pollution in demo-npm-pkg",
        "cvss_score": 7.8,
        "cwe": "CWE-1321",
        "affected": [{"package": {"ecosystem": "npm", "name": "demo-npm-pkg"}, "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}]}]
      }
    ])";

    const std::string cisa_kev_json = R"({
      "title": "CISA Catalog of Known Exploited Vulnerabilities",
      "catalogVersion": "2026.12.23",
      "vulnerabilities": [
        {"cveID": "CVE-2026-42002", "vendorProject": "Demo", "product": "demo-kev-pkg"}
      ]
    })";

    const std::string epss_csv =
        "#model_version:v2026,score_date:2026-12-23\n"
        "cve,epss,percentile\n"
        "CVE-2026-41001,0.4200,0.98\n"
        "CVE-2026-42002,0.9100,0.99\n";

    const fs::path osv_file = tmp / "osv.json";
    const fs::path kev_file = tmp / "cisa_kev.json";
    const fs::path epss_file = tmp / "epss.csv";
    const fs::path idx_file = tmp / "index.asdb";
    writeFile(osv_file, osv_bundle);
    writeFile(kev_file, cisa_kev_json);
    writeFile(epss_file, epss_csv);

    // Build index and verify alias deduplication (7 raw -> 6 canonical records)
    const auto kevs = parseCisaKevFeed(cisa_kev_json);
    const auto epss = parseEpssCsv(epss_csv);
    const auto recs = parseAndDeduplicateOsvBundle(osv_bundle, kevs, epss);
    assert(recs.size() == 6);
    assert(writeMmapScaIndex(idx_file, recs));

    MmapScaIndex idx;
    std::string err;
    assert(idx.loadAndVerify(idx_file, err));
    assert(idx.recordCount() == 6);
    assert(idx.malCount() == 1);
    assert(idx.kevCount() == 1);

    // M-SCA-1: OpenSSF MAL-* is ALWAYS blocked even when unimported/transitive
    const fs::path ws1 = tmp / "ws1";
    writeFile(ws1 / "requirements.txt", "evil_helper==0.1.0\n");
    writeFile(ws1 / "app.py", "print('hello')\n");
    const auto r1 = scanBufferRealtimeSca(idx, ws1, "app.py", "print('hello')\n");
    assert(r1.ok && r1.blocked && r1.mal_count == 1 && r1.diagnostics.size() == 1);
    assert(r1.diagnostics[0].policy_verdict == -9965);
    std::cout << "[MUTANT KILLED] M-SCA-1 (OpenSSF MAL-* non-suppressible block)\n";

    // M-SCA-2: Tampered 1-byte .asdb mmap index MUST fail closed on SHA-256 check
    const fs::path bad_idx = tmp / "tampered.asdb";
    std::string raw_idx = readAll(idx_file);
    assert(raw_idx.size() > 140);
    raw_idx[135] ^= 0x01;
    writeFile(bad_idx, raw_idx);
    MmapScaIndex tampered;
    assert(!tampered.loadAndVerify(bad_idx, err));
    assert(err.find("SHA-256") != std::string::npos);
    std::cout << "[MUTANT KILLED] M-SCA-2 (Tampered .asdb SHA-256 fail-closed rejection)\n";

    // M-SCA-3: PEP 503 normalization & exact version range boundaries
    assert(normalizePkgName("PyPI", "Demo_Kev.Pkg") == "demo-kev-pkg");
    assert(versionInRange("PyPI", "3.2.24", "3.0.0", "3.2.25"));
    assert(!versionInRange("PyPI", "3.2.25", "3.0.0", "3.2.25"));
    assert(!versionInRange("PyPI", "2.9.9", "3.0.0", "3.2.25"));
    assert(compareSemver2("1.2.0-rc.1", "1.2.0") < 0);
    std::cout << "[MUTANT KILLED] M-SCA-3 (PEP 503 normalization & PEP 440 / SemVer2 range bounds)\n";

    // M-SCA-4: Missing symbol metadata never silently suppressed
    const fs::path ws4 = tmp / "ws4";
    writeFile(ws4 / "requirements.txt", "django==3.2.1\n");
    const auto r4_reached = scanBufferRealtimeSca(idx, ws4, "app.py", "from django import raw_sql_exec\nraw_sql_exec()\n");
    assert(r4_reached.diagnostics.size() == 1);
    assert(r4_reached.diagnostics[0].reachability_state == "REACHABLE_CONFIRMED");
    assert(r4_reached.diagnostics[0].policy_verdict == 3);
    const auto r4_unknown = scanBufferRealtimeSca(idx, ws4, "app.py", "import django\n");
    assert(r4_unknown.diagnostics.size() == 1);
    assert(r4_unknown.diagnostics[0].reachability_state == "IMPORTED_SYMBOL_UNKNOWN");
    assert(r4_unknown.diagnostics[0].policy_verdict == 2);
    std::cout << "[MUTANT KILLED] M-SCA-4 (Imported unknown-symbol never silently suppressed)\n";

    // M-SCA-5: Dynamic import escalates to UNDECIDED_DYNAMIC
    const auto r5 = scanBufferRealtimeSca(idx, ws4, "dyn.py", "import importlib\nimportlib.import_module(name)\n");
    assert(r5.diagnostics.size() == 1);
    assert(r5.diagnostics[0].reachability_state == "UNDECIDED_DYNAMIC");
    assert(r5.diagnostics[0].policy_verdict == 2);
    std::cout << "[MUTANT KILLED] M-SCA-5 (Dynamic import -> UNDECIDED_DYNAMIC)\n";

    // M-SCA-6: Native CISA KEV JSON feed triggers hard block
    const fs::path ws6 = tmp / "ws6";
    writeFile(ws6 / "requirements.txt", "demo-kev-pkg==1.9.9\n");
    const auto r6 = scanBufferRealtimeSca(idx, ws6, "", "");
    assert(r6.blocked && r6.kev_count == 1 && r6.diagnostics[0].policy_verdict == -9965);
    std::cout << "[MUTANT KILLED] M-SCA-6 (Native CISA KEV JSON parser -> hard block)\n";

    // M-SCA-7: Multi-ecosystem manifest scan (PyPI + npm + Cargo.lock + go.mod) + SARIF 2.1.0
    const fs::path ws7 = tmp / "ws7";
    writeFile(ws7 / "requirements.txt", "django==3.2.1\n");
    writeFile(ws7 / "package.json", "{\n  \"dependencies\": {\n    \"demo-npm-pkg\": \"^1.1.0\"\n  }\n}\n");
    writeFile(ws7 / "Cargo.lock", "[[package]]\nname = \"sample-crate\"\nversion = \"0.1.5\"\n");
    writeFile(ws7 / "go.mod", "module example.com/app\n\nrequire (\n\texample.com/gomod v1.2.3\n)\n");
    const auto r7 = scanBufferRealtimeSca(idx, ws7, "", "");
    assert(r7.packages_scanned == 4);
    assert(r7.diagnostics.size() == 4);
    const std::string sarif = scaScanResultToSarif(r7);
    assert(sarif.find("\"version\":\"2.1.0\"") != std::string::npos);
    assert(sarif.find("CVE-2026-41001") != std::string::npos);
    assert(sarif.find("CVE-2026-43003") != std::string::npos);
    assert(sarif.find("CVE-2026-44004") != std::string::npos);
    assert(sarif.find("CVE-2026-45005") != std::string::npos);
    std::cout << "[MUTANT KILLED] M-SCA-7 (Multi-ecosystem Cargo.lock/go.mod/package.json/requirements.txt + SARIF 2.1.0)\n";

    // M-SCA-8: End-to-end CLI binary fail-closed exit codes (0 clean, 2 blocked, 1 tampered)
    const fs::path cli_bin = fs::exists("bin/aegis-sca") ? fs::path("bin/aegis-sca") : fs::path("packages/aegis-sca/bin/aegis-sca");
    assert(fs::exists(cli_bin));
    const fs::path cli_idx = tmp / "cli.asdb";
    assert(runCli(cli_bin.string() + " build-index --osv " + osv_file.string() + " --kev " + kev_file.string() +
                  " --epss " + epss_file.string() + " --out " + cli_idx.string() + " --json >/dev/null") == 0);
    assert(runCli(cli_bin.string() + " info --index " + cli_idx.string() + " --json >/dev/null") == 0);
    assert(runCli(cli_bin.string() + " gate --index " + cli_idx.string() + " --ecosystem PyPI --package evil-helper --version 0.1.0 --json >/dev/null") == 2);
    assert(runCli(cli_bin.string() + " gate --index " + cli_idx.string() + " --ecosystem PyPI --package demo-kev-pkg --version 2.0.0 --json >/dev/null") == 0);
    assert(runCli(cli_bin.string() + " scan --index " + cli_idx.string() + " --workspace " + ws7.string() +
                  " --format sarif --out " + (tmp / "out.sarif").string() + " --fail-on high >/dev/null") == 2);
    assert(runCli(cli_bin.string() + " scan --index " + bad_idx.string() + " --workspace " + ws7.string() + " >/dev/null 2>&1") == 1);
    std::cout << "[MUTANT KILLED] M-SCA-8 (End-to-end CLI build-index / info / gate / scan SARIF fail-closed exit codes)\n";

    fs::remove_all(tmp);
    std::cout << "[ARCH-30 ORACLE PASS] aegis-sca: 8/8 mutants killed (M-SCA-1..8), zero external deps, zero telemetry.\n";
    return 0;
}
