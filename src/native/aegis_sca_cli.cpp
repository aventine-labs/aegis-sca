// ==============================================================================
// AEGIS-SCA STANDALONE CLI (ZERO EXTERNAL DEPENDENCIES, ZERO TELEMETRY)
// File: src/native/aegis_sca_cli.cpp
// License: Apache-2.0
// ==============================================================================

#include "../../include/aegis_sca_engine.hpp"

#include <chrono>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string readFileText(const std::string& path, bool& ok) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) { ok = false; return ""; }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ok = true;
    return oss.str();
}

void printHelp() {
    std::cout
        << "aegis-sca v" << aegis::sca::kAegisScaVersion << " - Zero-Dependency Local-First OSV/MAL/KEV/EPSS Mmap Scanner (Apache-2.0)\n"
        << "Aventine Labs LLC | https://github.com/aventine-labs/aegis-sca\n\n"
        << "Usage:\n"
        << "  aegis-sca build-index --osv <bundle.json> [--kev <cisa_kev.json|.txt>] [--epss <epss.csv>] --out <index.asdb> [--json]\n"
        << "  aegis-sca scan --index <index.asdb> --workspace <dir> [--file <rel_src_file>] [--format text|json|sarif] [--out <file>] [--fail-on none|malware|kev|high|any]\n"
        << "  aegis-sca gate --index <index.asdb> --ecosystem <PyPI|npm|crates.io|Go|Packagist> --package <name> --version <ver> [--json]\n"
        << "  aegis-sca info --index <index.asdb> [--json]\n"
        << "  aegis-sca --version | --help\n";
}

bool shouldFailPolicy(const aegis::sca::ScaScanResult& res, const std::string& fail_on) {
    if (fail_on.empty() || fail_on == "none") return false;
    if (fail_on == "malware") return res.mal_count > 0;
    if (fail_on == "kev") return res.mal_count > 0 || res.kev_count > 0;
    if (fail_on == "high") return res.blocked || res.high_count > 0;
    if (fail_on == "any") return !res.diagnostics.empty();
    return res.blocked;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        printHelp();
        return 1;
    }
    const std::string cmd = argv[1];
    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        printHelp();
        return 0;
    }
    if (cmd == "--version" || cmd == "-v" || cmd == "version") {
        std::cout << "aegis-sca " << aegis::sca::kAegisScaVersion << "\n";
        return 0;
    }

    auto getArg = [&](const std::string& flag) -> std::string {
        for (int i = 2; i + 1 < argc; ++i) {
            if (argv[i] == flag) return argv[i + 1];
        }
        return "";
    };
    auto hasFlag = [&](const std::string& flag) -> bool {
        for (int i = 2; i < argc; ++i) {
            if (argv[i] == flag) return true;
        }
        return false;
    };

    if (cmd == "build-index") {
        const std::string osv_path = getArg("--osv");
        const std::string kev_path = getArg("--kev");
        const std::string epss_path = getArg("--epss");
        const std::string out_path = getArg("--out");
        if (osv_path.empty() || out_path.empty()) {
            std::cerr << "ERROR: build-index requires --osv <file.json> and --out <index.asdb>\n";
            return 1;
        }
        const auto t0 = std::chrono::steady_clock::now();
        bool ok = false;
        const std::string osv_raw = readFileText(osv_path, ok);
        if (!ok) { std::cerr << "ERROR: failed to read --osv file: " << osv_path << "\n"; return 1; }

        std::unordered_set<std::string> kevs;
        if (!kev_path.empty()) {
            const std::string kev_raw = readFileText(kev_path, ok);
            if (!ok) { std::cerr << "ERROR: failed to read --kev file: " << kev_path << "\n"; return 1; }
            kevs = aegis::sca::parseCisaKevFeed(kev_raw);
        }

        std::unordered_map<std::string, double> epss;
        if (!epss_path.empty()) {
            const std::string epss_raw = readFileText(epss_path, ok);
            if (!ok) { std::cerr << "ERROR: failed to read --epss file: " << epss_path << "\n"; return 1; }
            epss = aegis::sca::parseEpssCsv(epss_raw);
        }

        const auto recs = aegis::sca::parseAndDeduplicateOsvBundle(osv_raw, kevs, epss);
        if (!aegis::sca::writeMmapScaIndex(out_path, recs)) {
            std::cerr << "ERROR: failed to write index: " << out_path << "\n";
            return 1;
        }
        size_t mal_cnt = 0, kev_cnt = 0;
        for (const auto& r : recs) {
            if (r.is_mal) ++mal_cnt;
            if (r.is_cisa_kev) ++kev_cnt;
        }
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();

        if (hasFlag("--json")) {
            std::cout << "{\"ok\":true,\"records\":" << recs.size()
                      << ",\"malCount\":" << mal_cnt
                      << ",\"kevCount\":" << kev_cnt
                      << ",\"buildMs\":" << elapsed_ms
                      << ",\"out\":\"" << aegis::sca::scaJsonEscape(out_path) << "\"}\n";
        } else {
            std::cout << "Built " << out_path << " (" << recs.size() << " canonical records, "
                      << mal_cnt << " MAL-*, " << kev_cnt << " CISA KEV) in " << elapsed_ms << " ms\n";
        }
        return 0;
    }

    if (cmd == "info") {
        const std::string idx_path = getArg("--index");
        if (idx_path.empty()) {
            std::cerr << "ERROR: info requires --index <index.asdb>\n";
            return 1;
        }
        aegis::sca::MmapScaIndex idx;
        std::string err;
        if (!idx.loadAndVerify(idx_path, err)) {
            std::cerr << "ERROR: " << err << "\n";
            return 1;
        }
        if (hasFlag("--json")) {
            std::cout << "{\"ok\":true,\"valid\":true,\"records\":" << idx.recordCount()
                      << ",\"packageBuckets\":" << idx.packageBuckets()
                      << ",\"malCount\":" << idx.malCount()
                      << ",\"kevCount\":" << idx.kevCount()
                      << ",\"buildEpochMs\":" << idx.buildEpochMs()
                      << ",\"payloadSha256\":\"" << idx.payloadSha256() << "\"}\n";
        } else {
            std::cout << "Index      : " << idx_path << "\n"
                      << "Records    : " << idx.recordCount() << " (" << idx.packageBuckets() << " package buckets)\n"
                      << "OpenSSF MAL: " << idx.malCount() << "\n"
                      << "CISA KEV   : " << idx.kevCount() << "\n"
                      << "SHA-256    : " << idx.payloadSha256() << "\n";
        }
        return 0;
    }

    if (cmd == "scan") {
        const std::string idx_path = getArg("--index");
        const std::string ws_path = getArg("--workspace");
        const std::string rel_file = getArg("--file");
        const std::string format = getArg("--format").empty() ? "text" : getArg("--format");
        const std::string out_path = getArg("--out");
        const std::string fail_on = getArg("--fail-on").empty() ? "kev" : getArg("--fail-on");

        if (idx_path.empty() || ws_path.empty()) {
            std::cerr << "ERROR: scan requires --index <index.asdb> and --workspace <dir>\n";
            return 1;
        }
        aegis::sca::MmapScaIndex idx;
        std::string err;
        if (!idx.loadAndVerify(idx_path, err)) {
            std::cerr << "ERROR: " << err << "\n";
            return 1;
        }
        std::string buf;
        if (!rel_file.empty()) {
            bool ok = false;
            const std::filesystem::path full = std::filesystem::path(ws_path) / rel_file;
            buf = readFileText(full.string(), ok);
            if (!ok) {
                std::cerr << "ERROR: failed to read --file: " << full.string() << "\n";
                return 1;
            }
        }
        const auto res = aegis::sca::scanBufferRealtimeSca(idx, ws_path, rel_file, buf);
        std::string rendered;
        if (format == "json") rendered = aegis::sca::scaScanResultToJson(res) + "\n";
        else if (format == "sarif") rendered = aegis::sca::scaScanResultToSarif(res) + "\n";
        else rendered = aegis::sca::scaScanResultToText(res);

        if (!out_path.empty()) {
            std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
            if (!ofs) { std::cerr << "ERROR: failed to write --out: " << out_path << "\n"; return 1; }
            ofs << rendered;
        } else {
            std::cout << rendered;
        }
        return shouldFailPolicy(res, fail_on) ? 2 : 0;
    }

    if (cmd == "gate") {
        const std::string idx_path = getArg("--index");
        const std::string eco = getArg("--ecosystem");
        const std::string pkg = getArg("--package");
        const std::string ver = getArg("--version");
        if (idx_path.empty() || eco.empty() || pkg.empty() || ver.empty()) {
            std::cerr << "ERROR: gate requires --index, --ecosystem, --package, and --version\n";
            return 1;
        }
        aegis::sca::MmapScaIndex idx;
        std::string err;
        if (!idx.loadAndVerify(idx_path, err)) {
            std::cerr << "ERROR: " << err << "\n";
            return 1;
        }
        const auto t0 = std::chrono::steady_clock::now();
        const auto* recs = idx.lookup(eco, pkg);
        bool blocked = false;
        std::vector<std::string> hit_ids;
        if (recs) {
            for (const auto& r : *recs) {
                if (!aegis::sca::versionInRange(r.ecosystem, ver, r.introduced, r.fixed)) continue;
                const int64_t v = Aegis::Quant::aegis_sca_eval_policy_verdict(
                    (r.is_mal || r.is_cisa_kev) ? 1 : 0, 3, r.cvss_tenths, r.epss_bps);
                if (v == -9965) {
                    blocked = true;
                    hit_ids.push_back(r.canonical_id);
                }
            }
        }
        const double us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        if (hasFlag("--json")) {
            std::cout << "{\"ok\":true,\"allowed\":" << (blocked ? "false" : "true")
                      << ",\"blocked\":" << (blocked ? "true" : "false")
                      << ",\"ecosystem\":\"" << aegis::sca::scaJsonEscape(eco) << "\""
                      << ",\"package\":\"" << aegis::sca::scaJsonEscape(pkg) << "\""
                      << ",\"version\":\"" << aegis::sca::scaJsonEscape(ver) << "\""
                      << ",\"lookupElapsedUs\":" << us
                      << ",\"blockingAdvisories\":[";
            for (size_t i = 0; i < hit_ids.size(); ++i) {
                if (i > 0) std::cout << ",";
                std::cout << "\"" << aegis::sca::scaJsonEscape(hit_ids[i]) << "\"";
            }
            std::cout << "]}\n";
        } else {
            std::cout << (blocked ? "BLOCKED: " : "ALLOWED: ") << eco << ":" << pkg << "@" << ver
                      << " (" << us << " us)\n";
        }
        return blocked ? 2 : 0;
    }

    std::cerr << "ERROR: unknown subcommand: " << cmd << "\n";
    printHelp();
    return 1;
}
