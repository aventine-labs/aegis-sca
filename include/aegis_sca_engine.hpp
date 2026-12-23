// ==============================================================================
// AEGIS-SCA: ZERO-DEPENDENCY LOCAL-FIRST OSV + OPENSSF MAL-* + CISA KEV + EPSS
//            SUB-100us MMAP SOFTWARE COMPOSITION ANALYSIS ENGINE
// File: include/aegis_sca_engine.hpp
// License: Apache-2.0
//
// Zero external dependencies (ISO C++20 STL + POSIX mmap only).
// Zero telemetry. Backed by Z3-proven `aegis_sca_eval_policy_verdict` (.aeg).
// Strict Rule 6: Zero em-dashes and zero en-dashes.
// ==============================================================================

#ifndef AEGIS_SCA_ENGINE_HPP_INCLUDED
#define AEGIS_SCA_ENGINE_HPP_INCLUDED

#include "aegis_sca_policy_kernel.hpp"
#include "aegis_sca_sha256.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace aegis::sca {

namespace fs = std::filesystem;

inline constexpr const char* kAegisScaVersion = "0.1.0";

inline std::string scaJsonEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

inline std::string toLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

inline std::string trimAscii(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

inline std::string normalizePkgName(const std::string& ecosystem, const std::string& name) {
    std::string out = toLowerAscii(name);
    const std::string eco = toLowerAscii(ecosystem);
    if (eco == "pypi") {
        std::string norm;
        bool prev_sep = false;
        for (char c : out) {
            if (c == '-' || c == '_' || c == '.') {
                if (!prev_sep) norm.push_back('-');
                prev_sep = true;
            } else {
                norm.push_back(c);
                prev_sep = false;
            }
        }
        return norm;
    }
    return out;
}

// ==============================================================================
// 1. EXACT PEP 440 & SEMVER 2.0 VERSION COMPARATORS
// ==============================================================================
struct Pep440Version {
    uint64_t epoch = 0;
    std::vector<uint64_t> release;
    int stage_rank = 4; // 0=dev, 1=a, 2=b, 3=rc/pre, 4=final, 5=post
    uint64_t stage_num = 0;
    bool has_dev = false;
    uint64_t dev_num = 0;
    bool has_post = false;
    uint64_t post_num = 0;
    bool valid = false;
};

inline Pep440Version parsePep440(std::string_view raw) {
    Pep440Version v{};
    std::string s = trimAscii(toLowerAscii(raw));
    if (!s.empty() && s.front() == 'v') s.erase(s.begin());
    if (const size_t plus = s.find('+'); plus != std::string::npos) s = s.substr(0, plus);
    if (s.empty()) return v;

    size_t pos = 0;
    if (const size_t bang = s.find('!'); bang != std::string::npos) {
        v.epoch = std::strtoull(s.substr(0, bang).c_str(), nullptr, 10);
        pos = bang + 1;
    }

    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
        uint64_t seg = 0;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            seg = seg * 10u + static_cast<uint64_t>(s[pos++] - '0');
        }
        v.release.push_back(seg);
        if (pos < s.size() && s[pos] == '.' && pos + 1 < s.size() &&
            std::isdigit(static_cast<unsigned char>(s[pos + 1]))) {
            ++pos;
        } else {
            break;
        }
    }
    if (v.release.empty()) return v;
    v.valid = true;

    std::string rem = s.substr(pos);
    auto consumeNum = [](const std::string& str, size_t& i) -> uint64_t {
        while (i < str.size() && (str[i] == '.' || str[i] == '-' || str[i] == '_')) ++i;
        uint64_t n = 0;
        while (i < str.size() && std::isdigit(static_cast<unsigned char>(str[i]))) {
            n = n * 10u + static_cast<uint64_t>(str[i++] - '0');
        }
        return n;
    };

    size_t i = 0;
    while (i < rem.size()) {
        while (i < rem.size() && (rem[i] == '.' || rem[i] == '-' || rem[i] == '_')) ++i;
        if (i >= rem.size()) break;
        if (rem.compare(i, 5, "alpha") == 0) { i += 5; v.stage_rank = 1; v.stage_num = consumeNum(rem, i); }
        else if (rem.compare(i, 4, "beta") == 0) { i += 4; v.stage_rank = 2; v.stage_num = consumeNum(rem, i); }
        else if (rem.compare(i, 2, "rc") == 0) { i += 2; v.stage_rank = 3; v.stage_num = consumeNum(rem, i); }
        else if (rem.compare(i, 3, "pre") == 0) { i += 3; v.stage_rank = 3; v.stage_num = consumeNum(rem, i); }
        else if (rem.compare(i, 4, "post") == 0) { i += 4; v.has_post = true; v.post_num = consumeNum(rem, i); if (v.stage_rank == 4) v.stage_rank = 5; }
        else if (rem.compare(i, 3, "dev") == 0) { i += 3; v.has_dev = true; v.dev_num = consumeNum(rem, i); if (v.stage_rank == 4) v.stage_rank = 0; }
        else if (rem[i] == 'a') { ++i; v.stage_rank = 1; v.stage_num = consumeNum(rem, i); }
        else if (rem[i] == 'b') { ++i; v.stage_rank = 2; v.stage_num = consumeNum(rem, i); }
        else if (rem[i] == 'c') { ++i; v.stage_rank = 3; v.stage_num = consumeNum(rem, i); }
        else { break; }
    }
    return v;
}

inline int comparePep440(std::string_view a_str, std::string_view b_str) {
    const Pep440Version a = parsePep440(a_str);
    const Pep440Version b = parsePep440(b_str);
    if (a.epoch != b.epoch) return (a.epoch < b.epoch) ? -1 : 1;
    const size_t n = std::max(a.release.size(), b.release.size());
    for (size_t i = 0; i < n; ++i) {
        const uint64_t av = (i < a.release.size()) ? a.release[i] : 0;
        const uint64_t bv = (i < b.release.size()) ? b.release[i] : 0;
        if (av != bv) return (av < bv) ? -1 : 1;
    }
    if (a.stage_rank != b.stage_rank) return (a.stage_rank < b.stage_rank) ? -1 : 1;
    if (a.stage_rank >= 1 && a.stage_rank <= 3 && a.stage_num != b.stage_num) {
        return (a.stage_num < b.stage_num) ? -1 : 1;
    }
    if (a.has_post != b.has_post) return a.has_post ? 1 : -1;
    if (a.has_post && a.post_num != b.post_num) return (a.post_num < b.post_num) ? -1 : 1;
    if (a.has_dev != b.has_dev) return a.has_dev ? -1 : 1;
    if (a.has_dev && a.dev_num != b.dev_num) return (a.dev_num < b.dev_num) ? -1 : 1;
    return 0;
}

inline int compareSemver2(std::string_view a_raw, std::string_view b_raw) {
    auto splitPre = [](std::string_view raw, std::vector<uint64_t>& core, std::string& pre) {
        std::string s = trimAscii(std::string(raw));
        if (!s.empty() && (s.front() == 'v' || s.front() == 'V')) s.erase(s.begin());
        if (const size_t plus = s.find('+'); plus != std::string::npos) s = s.substr(0, plus);
        if (const size_t dash = s.find('-'); dash != std::string::npos) {
            pre = s.substr(dash + 1);
            s = s.substr(0, dash);
        }
        std::istringstream iss(s);
        std::string part;
        while (std::getline(iss, part, '.')) {
            core.push_back(std::strtoull(part.c_str(), nullptr, 10));
        }
        while (core.size() < 3) core.push_back(0);
    };
    std::vector<uint64_t> ca, cb;
    std::string pa, pb;
    splitPre(a_raw, ca, pa);
    splitPre(b_raw, cb, pb);
    for (size_t i = 0; i < std::max(ca.size(), cb.size()); ++i) {
        const uint64_t av = (i < ca.size()) ? ca[i] : 0;
        const uint64_t bv = (i < cb.size()) ? cb[i] : 0;
        if (av != bv) return (av < bv) ? -1 : 1;
    }
    if (pa.empty() && pb.empty()) return 0;
    if (pa.empty()) return 1;
    if (pb.empty()) return -1;
    auto splitIds = [](const std::string& p) {
        std::vector<std::string> ids;
        std::istringstream iss(p);
        std::string tok;
        while (std::getline(iss, tok, '.')) ids.push_back(tok);
        return ids;
    };
    auto isNum = [](const std::string& t) {
        return !t.empty() && std::all_of(t.begin(), t.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
    };
    const auto ia = splitIds(pa);
    const auto ib = splitIds(pb);
    for (size_t i = 0; i < std::min(ia.size(), ib.size()); ++i) {
        if (ia[i] == ib[i]) continue;
        const bool na = isNum(ia[i]), nb = isNum(ib[i]);
        if (na && nb) {
            const uint64_t va = std::strtoull(ia[i].c_str(), nullptr, 10);
            const uint64_t vb = std::strtoull(ib[i].c_str(), nullptr, 10);
            return (va < vb) ? -1 : 1;
        }
        if (na != nb) return na ? -1 : 1;
        return (ia[i] < ib[i]) ? -1 : 1;
    }
    if (ia.size() != ib.size()) return (ia.size() < ib.size()) ? -1 : 1;
    return 0;
}

inline int compareEcosystemVersion(const std::string& ecosystem, std::string_view a, std::string_view b) {
    if (toLowerAscii(ecosystem) == "pypi") return comparePep440(a, b);
    return compareSemver2(a, b);
}

inline bool versionInRange(
    const std::string& ecosystem,
    std::string_view installed_ver,
    std::string_view introduced,
    std::string_view fixed
) {
    if (!introduced.empty() && introduced != "0") {
        if (compareEcosystemVersion(ecosystem, installed_ver, introduced) < 0) return false;
    }
    if (!fixed.empty()) {
        if (compareEcosystemVersion(ecosystem, installed_ver, fixed) >= 0) return false;
    }
    return true;
}

// ==============================================================================
// 2. OSV + OPENSSF MAL-* + CISA KEV + FIRST EPSS CANONICAL RECORD & MMAP INDEX
// ==============================================================================
struct ScaAdvisoryRecord {
    std::string canonical_id;
    std::vector<std::string> aliases;
    std::string ecosystem;    // PyPI | Packagist | npm | crates.io | Go
    std::string package_name; // normalized
    std::string introduced;
    std::string fixed;
    std::string cwe;
    std::string summary;
    int64_t cvss_tenths = 75;
    int64_t epss_bps = 0;
    bool is_mal = false;
    bool is_cisa_kev = false;
    std::vector<std::string> affected_symbols;
};

struct MmapScaIndexHeader {
    uint64_t magic_u64;           // 0x3141435347454100ULL ("AEGSCA1\0")
    uint64_t version_u64;         // 1
    uint64_t build_epoch_ms_u64;
    uint64_t record_count_u64;
    uint64_t payload_bytes_u64;
    char payload_sha256_hex[65];
    uint8_t reserved[23];
};
static_assert(sizeof(MmapScaIndexHeader) == 128, "MmapScaIndexHeader must be 128 bytes");
inline constexpr uint64_t kMmapScaMagic = 0x3141435347454100ULL;

inline std::string findJsonStr(std::string_view obj, const std::string& key) {
    const std::string pat = "\"" + key + "\"";
    size_t p = obj.find(pat);
    if (p == std::string_view::npos) return "";
    p = obj.find(':', p + pat.size());
    if (p == std::string_view::npos) return "";
    ++p;
    while (p < obj.size() && std::isspace(static_cast<unsigned char>(obj[p]))) ++p;
    if (p >= obj.size() || obj[p] != '"') return "";
    ++p;
    std::string out;
    while (p < obj.size()) {
        if (obj[p] == '\\' && p + 1 < obj.size()) { out.push_back(obj[p + 1]); p += 2; continue; }
        if (obj[p] == '"') break;
        out.push_back(obj[p++]);
    }
    return out;
}

inline std::vector<std::string> findJsonStrArray(std::string_view obj, const std::string& key) {
    std::vector<std::string> out;
    const std::string pat = "\"" + key + "\"";
    size_t p = obj.find(pat);
    if (p == std::string_view::npos) return out;
    p = obj.find('[', p + pat.size());
    if (p == std::string_view::npos) return out;
    ++p;
    while (p < obj.size() && obj[p] != ']') {
        while (p < obj.size() && (std::isspace(static_cast<unsigned char>(obj[p])) || obj[p] == ',')) ++p;
        if (p >= obj.size() || obj[p] == ']') break;
        if (obj[p] == '"') {
            ++p;
            std::string item;
            while (p < obj.size()) {
                if (obj[p] == '\\' && p + 1 < obj.size()) { item.push_back(obj[p + 1]); p += 2; continue; }
                if (obj[p] == '"') { ++p; break; }
                item.push_back(obj[p++]);
            }
            out.push_back(std::move(item));
        } else {
            ++p;
        }
    }
    return out;
}

inline double findJsonDouble(std::string_view obj, const std::string& key, double def = 0.0) {
    const std::string pat = "\"" + key + "\"";
    size_t p = obj.find(pat);
    if (p == std::string_view::npos) return def;
    p = obj.find(':', p + pat.size());
    if (p == std::string_view::npos) return def;
    ++p;
    while (p < obj.size() && std::isspace(static_cast<unsigned char>(obj[p]))) ++p;
    char* endp = nullptr;
    std::string tmp(obj.substr(p, std::min<size_t>(32, obj.size() - p)));
    const double v = std::strtod(tmp.c_str(), &endp);
    return (endp != tmp.c_str()) ? v : def;
}

inline std::string sanitizeTsvField(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\t' || c == '\r' || c == '\n') out.push_back(' ');
        else out.push_back(c);
    }
    return out;
}

inline std::unordered_set<std::string> parseCisaKevFeed(const std::string& raw) {
    std::unordered_set<std::string> kevs;
    const size_t firstNonWs = raw.find_first_not_of(" \t\r\n");
    if (firstNonWs != std::string::npos && raw[firstNonWs] == '{') {
        size_t pos = 0;
        const std::string pat = "\"cveID\"";
        while ((pos = raw.find(pat, pos)) != std::string::npos) {
            pos += pat.size();
            const size_t colon = raw.find(':', pos);
            if (colon == std::string::npos) break;
            const size_t q1 = raw.find('"', colon + 1);
            if (q1 == std::string::npos) break;
            const size_t q2 = raw.find('"', q1 + 1);
            if (q2 == std::string::npos) break;
            if (q2 > q1 + 1) kevs.insert(raw.substr(q1 + 1, q2 - q1 - 1));
            pos = q2 + 1;
        }
        return kevs;
    }
    std::istringstream iss(raw);
    std::string line;
    while (std::getline(iss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) line.pop_back();
        if (!line.empty() && line[0] != '#') kevs.insert(line);
    }
    return kevs;
}

inline std::unordered_map<std::string, double> parseEpssCsv(const std::string& raw) {
    std::unordered_map<std::string, double> epss;
    std::istringstream iss(raw);
    std::string ln;
    while (std::getline(iss, ln)) {
        if (ln.empty() || ln[0] == '#' || ln.rfind("cve,", 0) == 0) continue;
        const size_t c1 = ln.find(',');
        if (c1 == std::string::npos) continue;
        const size_t c2 = ln.find(',', c1 + 1);
        const std::string cve = ln.substr(0, c1);
        const std::string score = (c2 == std::string::npos) ? ln.substr(c1 + 1) : ln.substr(c1 + 1, c2 - c1 - 1);
        epss[cve] = std::strtod(score.c_str(), nullptr);
    }
    return epss;
}

inline std::vector<ScaAdvisoryRecord> parseAndDeduplicateOsvBundle(
    const std::string& osv_json_array,
    const std::unordered_set<std::string>& cisa_kev_ids,
    const std::unordered_map<std::string, double>& epss_map
) {
    std::vector<ScaAdvisoryRecord> raw_recs;
    int depth = 0;
    bool in_str = false;
    bool esc = false;
    size_t obj_start = std::string::npos;
    for (size_t i = 0; i < osv_json_array.size(); ++i) {
        const char c = osv_json_array[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '{') {
            if (depth == 0) obj_start = i;
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0 && obj_start != std::string::npos) {
                std::string_view sv(osv_json_array.data() + obj_start, i - obj_start + 1);
                ScaAdvisoryRecord r;
                const std::string id = findJsonStr(sv, "id");
                if (!id.empty()) {
                    r.canonical_id = id;
                    r.aliases = findJsonStrArray(sv, "aliases");
                    std::string_view pkgView = sv;
                    if (const size_t pkgKey = sv.find("\"package\""); pkgKey != std::string_view::npos) {
                        if (const size_t lb = sv.find('{', pkgKey); lb != std::string_view::npos) {
                            if (const size_t rb = sv.find('}', lb); rb != std::string_view::npos) {
                                pkgView = sv.substr(lb, rb - lb + 1);
                            }
                        }
                    }
                    r.ecosystem = findJsonStr(pkgView, "ecosystem");
                    if (r.ecosystem.empty()) r.ecosystem = findJsonStr(sv, "ecosystem");
                    std::string rawPkg = findJsonStr(pkgView, "name");
                    if (rawPkg.empty()) rawPkg = findJsonStr(sv, "name");
                    r.package_name = normalizePkgName(r.ecosystem, rawPkg);
                    r.introduced = findJsonStr(sv, "introduced");
                    r.fixed = findJsonStr(sv, "fixed");
                    r.cwe = findJsonStr(sv, "cwe");
                    if (r.cwe.empty()) {
                        auto cwes = findJsonStrArray(sv, "cwe_ids");
                        if (!cwes.empty()) r.cwe = cwes.front();
                    }
                    r.summary = sanitizeTsvField(findJsonStr(sv, "summary"));
                    if (r.summary.size() > 240u) r.summary.resize(240u);
                    const double cvss = findJsonDouble(sv, "cvss_score", 7.5);
                    r.cvss_tenths = static_cast<int64_t>(cvss * 10.0 + 0.5);
                    r.affected_symbols = findJsonStrArray(sv, "functions");
                    if (r.affected_symbols.empty()) r.affected_symbols = findJsonStrArray(sv, "symbols");

                    auto checkKevEpss = [&](const std::string& aid) {
                        if (aid.rfind("MAL-", 0) == 0) r.is_mal = true;
                        if (cisa_kev_ids.count(aid) > 0u) r.is_cisa_kev = true;
                        if (auto it = epss_map.find(aid); it != epss_map.end()) {
                            r.epss_bps = std::max(r.epss_bps, static_cast<int64_t>(it->second * 10000.0 + 0.5));
                        }
                    };
                    checkKevEpss(id);
                    for (const auto& al : r.aliases) checkKevEpss(al);
                    auto idPrio = [](const std::string& x) {
                        if (x.rfind("MAL-", 0) == 0) return 0;
                        if (x.rfind("CVE-", 0) == 0) return 1;
                        if (x.rfind("GHSA-", 0) == 0) return 2;
                        return 3;
                    };
                    for (auto& al : r.aliases) {
                        if (idPrio(al) < idPrio(r.canonical_id)) {
                            std::swap(al, r.canonical_id);
                        }
                    }
                    if (r.is_mal) r.cvss_tenths = 100;
                    if (!r.package_name.empty()) raw_recs.push_back(std::move(r));
                }
                obj_start = std::string::npos;
            }
        }
    }

    std::vector<ScaAdvisoryRecord> deduped;
    deduped.reserve(raw_recs.size());
    std::unordered_map<std::string, std::vector<size_t>> pkgBuckets;
    pkgBuckets.reserve(raw_recs.size() / 2u + 16u);

    auto prio = [](const std::string& id) {
        if (id.rfind("MAL-", 0) == 0) return 0;
        if (id.rfind("CVE-", 0) == 0) return 1;
        if (id.rfind("GHSA-", 0) == 0) return 2;
        return 3;
    };

    for (auto& rec : raw_recs) {
        const std::string bucketKey = toLowerAscii(rec.ecosystem) + "|" + rec.package_name;
        auto& bucket = pkgBuckets[bucketKey];

        std::unordered_set<std::string> rec_ids;
        rec_ids.insert(rec.canonical_id);
        for (const auto& a : rec.aliases) rec_ids.insert(a);

        bool merged = false;
        for (const size_t idx : bucket) {
            auto& existing = deduped[idx];
            bool overlaps = (rec_ids.count(existing.canonical_id) > 0u);
            if (!overlaps) {
                for (const auto& ea : existing.aliases) {
                    if (rec_ids.count(ea) > 0u) { overlaps = true; break; }
                }
            }
            if (overlaps) {
                if (prio(rec.canonical_id) < prio(existing.canonical_id)) {
                    existing.aliases.push_back(existing.canonical_id);
                    existing.canonical_id = rec.canonical_id;
                } else {
                    existing.aliases.push_back(rec.canonical_id);
                }
                for (const auto& a : rec.aliases) existing.aliases.push_back(a);
                std::sort(existing.aliases.begin(), existing.aliases.end());
                existing.aliases.erase(std::unique(existing.aliases.begin(), existing.aliases.end()), existing.aliases.end());
                existing.is_mal = existing.is_mal || rec.is_mal;
                existing.is_cisa_kev = existing.is_cisa_kev || rec.is_cisa_kev;
                existing.cvss_tenths = std::max(existing.cvss_tenths, rec.cvss_tenths);
                existing.epss_bps = std::max(existing.epss_bps, rec.epss_bps);
                if (existing.fixed.empty()) existing.fixed = rec.fixed;
                if (existing.cwe.empty()) existing.cwe = rec.cwe;
                for (const auto& sym : rec.affected_symbols) {
                    if (std::find(existing.affected_symbols.begin(), existing.affected_symbols.end(), sym) == existing.affected_symbols.end()) {
                        existing.affected_symbols.push_back(sym);
                    }
                }
                merged = true;
                break;
            }
        }
        if (!merged) {
            bucket.push_back(deduped.size());
            deduped.push_back(std::move(rec));
        }
    }
    return deduped;
}

inline std::string joinCsv(const std::vector<std::string>& v) {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += v[i];
    }
    return out;
}

inline std::vector<std::string> splitCsv(std::string_view s) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start < s.size()) {
        const size_t comma = s.find(',', start);
        const size_t end = (comma == std::string_view::npos) ? s.size() : comma;
        if (end > start) out.emplace_back(s.substr(start, end - start));
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return out;
}

inline bool writeMmapScaIndex(const fs::path& index_path, const std::vector<ScaAdvisoryRecord>& records) {
    std::ostringstream payload;
    for (const auto& r : records) {
        payload << sanitizeTsvField(r.ecosystem) << '\t'
                << sanitizeTsvField(r.package_name) << '\t'
                << sanitizeTsvField(r.canonical_id) << '\t'
                << sanitizeTsvField(joinCsv(r.aliases)) << '\t'
                << sanitizeTsvField(r.introduced) << '\t'
                << sanitizeTsvField(r.fixed) << '\t'
                << sanitizeTsvField(r.cwe) << '\t'
                << r.cvss_tenths << '\t'
                << r.epss_bps << '\t'
                << (r.is_mal ? '1' : '0') << '\t'
                << (r.is_cisa_kev ? '1' : '0') << '\t'
                << sanitizeTsvField(joinCsv(r.affected_symbols)) << '\t'
                << sanitizeTsvField(r.summary) << '\n';
    }
    const std::string pstr = payload.str();
    const std::string sha = aegis::crypto::sha256_hex(reinterpret_cast<const uint8_t*>(pstr.data()), pstr.size());

    MmapScaIndexHeader hdr{};
    hdr.magic_u64 = kMmapScaMagic;
    hdr.version_u64 = 1;
    hdr.build_epoch_ms_u64 = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    hdr.record_count_u64 = records.size();
    hdr.payload_bytes_u64 = pstr.size();
    std::memcpy(hdr.payload_sha256_hex, sha.c_str(), std::min<size_t>(64, sha.size()));
    hdr.payload_sha256_hex[64] = '\0';

    std::error_code ec;
    if (index_path.has_parent_path()) fs::create_directories(index_path.parent_path(), ec);
    std::ofstream ofs(index_path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    ofs.write(pstr.data(), static_cast<std::streamsize>(pstr.size()));
    return ofs.good();
}

class MmapScaIndex {
public:
    bool loadAndVerify(const fs::path& index_path, std::string& out_err) {
        by_key_.clear();
        valid_ = false;
        record_count_ = 0;
        mal_count_ = 0;
        kev_count_ = 0;
        payload_sha256_.clear();

        const int fd = ::open(index_path.c_str(), O_RDONLY);
        if (fd < 0) { out_err = "Failed to open SCA mmap index: " + index_path.string(); return false; }
        struct stat st{};
        if (::fstat(fd, &st) != 0 || static_cast<size_t>(st.st_size) < sizeof(MmapScaIndexHeader)) {
            ::close(fd);
            out_err = "SCA mmap index truncated";
            return false;
        }
        const size_t total = static_cast<size_t>(st.st_size);
        void* mem = ::mmap(nullptr, total, PROT_READ, MAP_PRIVATE, fd, 0);
        ::close(fd);
        if (mem == MAP_FAILED) { out_err = "mmap failed"; return false; }

        MmapScaIndexHeader hdr{};
        std::memcpy(&hdr, mem, sizeof(hdr));
        if (hdr.magic_u64 != kMmapScaMagic || hdr.version_u64 != 1 ||
            sizeof(hdr) + hdr.payload_bytes_u64 != total) {
            ::munmap(mem, total);
            out_err = "SCA mmap header/size mismatch";
            return false;
        }
        const auto* pbytes = static_cast<const uint8_t*>(mem) + sizeof(hdr);
        const std::string actual_sha = aegis::crypto::sha256_hex(pbytes, static_cast<size_t>(hdr.payload_bytes_u64));
        if (std::memcmp(actual_sha.c_str(), hdr.payload_sha256_hex, 64) != 0) {
            ::munmap(mem, total);
            out_err = "SCA mmap SHA-256 integrity mismatch (fail-closed)";
            return false;
        }

        std::string_view sv(reinterpret_cast<const char*>(pbytes), static_cast<size_t>(hdr.payload_bytes_u64));
        size_t pos = 0;
        while (pos < sv.size()) {
            const size_t nl = sv.find('\n', pos);
            const size_t end = (nl == std::string_view::npos) ? sv.size() : nl;
            std::string_view line = sv.substr(pos, end - pos);
            if (!line.empty()) {
                std::vector<std::string_view> cols;
                size_t c0 = 0;
                while (cols.size() < 12) {
                    const size_t tab = line.find('\t', c0);
                    if (tab == std::string_view::npos) break;
                    cols.push_back(line.substr(c0, tab - c0));
                    c0 = tab + 1;
                }
                cols.push_back(line.substr(c0));
                if (cols.size() == 13) {
                    ScaAdvisoryRecord r;
                    r.ecosystem = std::string(cols[0]);
                    r.package_name = std::string(cols[1]);
                    r.canonical_id = std::string(cols[2]);
                    r.aliases = splitCsv(cols[3]);
                    r.introduced = std::string(cols[4]);
                    r.fixed = std::string(cols[5]);
                    r.cwe = std::string(cols[6]);
                    r.cvss_tenths = std::strtoll(std::string(cols[7]).c_str(), nullptr, 10);
                    r.epss_bps = std::strtoll(std::string(cols[8]).c_str(), nullptr, 10);
                    r.is_mal = (cols[9] == "1");
                    r.is_cisa_kev = (cols[10] == "1");
                    r.affected_symbols = splitCsv(cols[11]);
                    r.summary = std::string(cols[12]);
                    if (r.is_mal) ++mal_count_;
                    if (r.is_cisa_kev) ++kev_count_;
                    ++record_count_;
                    const std::string key = toLowerAscii(r.ecosystem) + ":" + r.package_name;
                    by_key_[key].push_back(std::move(r));
                }
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
        ::munmap(mem, total);
        build_epoch_ms_ = hdr.build_epoch_ms_u64;
        payload_sha256_ = actual_sha;
        valid_ = true;
        return true;
    }

    const std::vector<ScaAdvisoryRecord>* lookup(const std::string& ecosystem, const std::string& pkg) const {
        const std::string key = toLowerAscii(ecosystem) + ":" + normalizePkgName(ecosystem, pkg);
        auto it = by_key_.find(key);
        return (it != by_key_.end()) ? &it->second : nullptr;
    }

    bool valid() const noexcept { return valid_; }
    uint64_t buildEpochMs() const noexcept { return build_epoch_ms_; }
    size_t recordCount() const noexcept { return record_count_; }
    size_t malCount() const noexcept { return mal_count_; }
    size_t kevCount() const noexcept { return kev_count_; }
    size_t packageBuckets() const noexcept { return by_key_.size(); }
    const std::string& payloadSha256() const noexcept { return payload_sha256_; }

private:
    bool valid_ = false;
    uint64_t build_epoch_ms_ = 0;
    size_t record_count_ = 0;
    size_t mal_count_ = 0;
    size_t kev_count_ = 0;
    std::string payload_sha256_;
    std::unordered_map<std::string, std::vector<ScaAdvisoryRecord>> by_key_;
};

// ==============================================================================
// 3. MULTI-ECOSYSTEM LOCKFILE PARSERS (PyPI, npm, crates.io, Go, Packagist)
// ==============================================================================
struct LockfilePkg {
    std::string ecosystem;
    std::string package_name;
    std::string version;
    std::string manifest_file;
    size_t lock_line = 1;
};

inline std::vector<LockfilePkg> parseWorkspaceLockfiles(const fs::path& workspace_root) {
    std::vector<LockfilePkg> pkgs;
    std::set<std::string> seen;
    auto pushUnique = [&](LockfilePkg p) {
        const std::string k = toLowerAscii(p.ecosystem) + "|" + p.package_name + "|" + p.version;
        if (seen.insert(k).second) pkgs.push_back(std::move(p));
    };

    // 1. Python requirements.txt
    if (fs::exists(workspace_root / "requirements.txt")) {
        std::ifstream ifs(workspace_root / "requirements.txt");
        std::string ln;
        size_t lno = 0;
        while (std::getline(ifs, ln)) {
            ++lno;
            if (const size_t hash = ln.find('#'); hash != std::string::npos) ln = ln.substr(0, hash);
            const size_t eq = ln.find("==");
            if (eq != std::string::npos) {
                std::string name = trimAscii(ln.substr(0, eq));
                if (const size_t br = name.find('['); br != std::string::npos) name = trimAscii(name.substr(0, br));
                std::string ver = trimAscii(ln.substr(eq + 2));
                if (const size_t sc = ver.find(';'); sc != std::string::npos) ver = trimAscii(ver.substr(0, sc));
                if (!name.empty() && !ver.empty()) {
                    pushUnique({"PyPI", normalizePkgName("PyPI", name), ver, "requirements.txt", lno});
                }
            }
        }
    }

    // 2. PHP composer.lock
    if (fs::exists(workspace_root / "composer.lock")) {
        std::ifstream ifs(workspace_root / "composer.lock");
        std::ostringstream oss;
        oss << ifs.rdbuf();
        const std::string content = oss.str();
        size_t pos = 0;
        while ((pos = content.find("\"name\"", pos)) != std::string::npos) {
            const size_t end = std::min(content.size(), pos + 320);
            std::string_view slice(content.data() + pos, end - pos);
            std::string name = findJsonStr(slice, "name");
            std::string ver = findJsonStr(slice, "version");
            if (name.find('/') != std::string::npos && !ver.empty()) {
                pushUnique({"Packagist", normalizePkgName("Packagist", name), ver, "composer.lock", 1});
            }
            pos += 6;
        }
    }

    // 3. Node package.json
    if (fs::exists(workspace_root / "package.json")) {
        std::ifstream ifs(workspace_root / "package.json");
        std::string ln;
        size_t lno = 0;
        bool in_deps = false;
        while (std::getline(ifs, ln)) {
            ++lno;
            if (ln.find("\"dependencies\"") != std::string::npos ||
                ln.find("\"devDependencies\"") != std::string::npos) {
                in_deps = true;
                continue;
            }
            if (in_deps && ln.find('}') != std::string::npos) { in_deps = false; continue; }
            if (in_deps) {
                const size_t q1 = ln.find('"');
                const size_t q2 = (q1 == std::string::npos) ? std::string::npos : ln.find('"', q1 + 1);
                const size_t q3 = (q2 == std::string::npos) ? std::string::npos : ln.find('"', q2 + 1);
                const size_t q4 = (q3 == std::string::npos) ? std::string::npos : ln.find('"', q3 + 1);
                if (q4 != std::string::npos) {
                    std::string name = ln.substr(q1 + 1, q2 - q1 - 1);
                    std::string ver = ln.substr(q3 + 1, q4 - q3 - 1);
                    while (!ver.empty() && (ver.front() == '^' || ver.front() == '~' || ver.front() == '=')) ver.erase(ver.begin());
                    if (!name.empty() && !ver.empty()) {
                        pushUnique({"npm", normalizePkgName("npm", name), ver, "package.json", lno});
                    }
                }
            }
        }
    }

    // 4. Rust Cargo.lock
    if (fs::exists(workspace_root / "Cargo.lock")) {
        std::ifstream ifs(workspace_root / "Cargo.lock");
        std::string ln;
        size_t lno = 0;
        bool in_pkg = false;
        std::string cur_name, cur_ver;
        size_t cur_line = 1;
        auto flushCargo = [&]() {
            if (!cur_name.empty() && !cur_ver.empty()) {
                pushUnique({"crates.io", normalizePkgName("crates.io", cur_name), cur_ver, "Cargo.lock", cur_line});
            }
            cur_name.clear();
            cur_ver.clear();
        };
        while (std::getline(ifs, ln)) {
            ++lno;
            const std::string t = trimAscii(ln);
            if (t == "[[package]]") {
                flushCargo();
                in_pkg = true;
                cur_line = lno;
                continue;
            }
            if (!in_pkg) continue;
            if (t.rfind("name = \"", 0) == 0 && t.size() > 9) {
                const size_t e = t.find('"', 8);
                if (e != std::string::npos) cur_name = t.substr(8, e - 8);
            } else if (t.rfind("version = \"", 0) == 0 && t.size() > 12) {
                const size_t e = t.find('"', 11);
                if (e != std::string::npos) cur_ver = t.substr(11, e - 11);
            }
        }
        flushCargo();
    }

    // 5. Go go.mod
    if (fs::exists(workspace_root / "go.mod")) {
        std::ifstream ifs(workspace_root / "go.mod");
        std::string ln;
        size_t lno = 0;
        bool in_req = false;
        while (std::getline(ifs, ln)) {
            ++lno;
            if (const size_t cm = ln.find("//"); cm != std::string::npos) ln = ln.substr(0, cm);
            const std::string t = trimAscii(ln);
            if (t.empty()) continue;
            if (t.rfind("require (", 0) == 0) { in_req = true; continue; }
            if (in_req && t == ")") { in_req = false; continue; }
            std::string body = t;
            if (t.rfind("require ", 0) == 0) body = trimAscii(t.substr(8));
            else if (!in_req) continue;
            std::istringstream ls(body);
            std::string mod, ver;
            if (ls >> mod >> ver) {
                if (!ver.empty() && ver.front() == 'v') ver.erase(ver.begin());
                if (!mod.empty() && !ver.empty()) {
                    pushUnique({"Go", normalizePkgName("Go", mod), ver, "go.mod", lno});
                }
            }
        }
    }

    return pkgs;
}

// ==============================================================================
// 4. DIAGNOSTICS, 3-STATE REACHABILITY SCANNER & SARIF / JSON / TEXT FORMATTERS
// ==============================================================================
struct ScaDiagnostic {
    std::string file;
    size_t line = 1;
    size_t col = 1;
    std::string severity; // "error" | "warning" | "info"
    std::string source = "aegis-sca";
    std::string advisory_id;
    std::string ecosystem;
    std::string package_name;
    std::string installed_version;
    std::string min_safe_version;
    std::string cwe;
    std::string reachability_state;
    int64_t policy_verdict = 0;
    int64_t cvss_tenths = 0;
    int64_t epss_bps = 0;
    bool is_mal = false;
    bool is_cisa_kev = false;
    bool block_install = false;
    std::string message;
};

struct ScaScanResult {
    bool ok = false;
    double lookup_elapsed_us = 0.0;
    bool blocked = false;
    size_t packages_scanned = 0;
    size_t mal_count = 0;
    size_t kev_count = 0;
    size_t high_count = 0;
    std::vector<ScaDiagnostic> diagnostics;
    std::string error;
};

inline std::string mapPythonImportToPyPi(const std::string& top_mod) {
    static const std::unordered_map<std::string, std::string> kMap = {
        {"yaml", "pyyaml"},
        {"pil", "pillow"},
        {"cv2", "opencv-python"},
        {"bs4", "beautifulsoup4"},
        {"sklearn", "scikit-learn"},
        {"dateutil", "python-dateutil"},
        {"crypto", "pycryptodome"},
        {"jose", "python-jose"},
        {"jwt", "pyjwt"},
        {"dns", "dnspython"},
        {"openssl", "pyopenssl"},
    };
    const std::string lo = toLowerAscii(top_mod);
    if (auto it = kMap.find(lo); it != kMap.end()) return it->second;
    return normalizePkgName("PyPI", lo);
}

inline ScaScanResult scanBufferRealtimeSca(
    const MmapScaIndex& idx,
    const fs::path& workspace_root,
    const std::string& rel_file,
    const std::string& buffer
) {
    ScaScanResult res;
    if (!idx.valid()) {
        res.error = "SCA mmap index not loaded";
        return res;
    }

    const auto t0 = std::chrono::steady_clock::now();
    const auto lock_pkgs = parseWorkspaceLockfiles(workspace_root);
    res.packages_scanned = lock_pkgs.size();

    const bool manifest_only = rel_file.empty();
    const std::string ext = toLowerAscii(fs::path(rel_file).extension().string());
    const bool is_py = (ext == ".py");
    const bool is_php = (ext == ".php");
    const bool is_js = (ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx");

    struct ImportUsage {
        size_t first_line = 1;
        std::set<std::string> symbols;
    };
    std::unordered_map<std::string, ImportUsage> imported_pkgs;
    bool has_dynamic_import = false;
    size_t dynamic_import_line = 1;

    if (!manifest_only) {
        std::istringstream iss(buffer);
        std::string ln;
        size_t lno = 0;
        while (std::getline(iss, ln)) {
            ++lno;
            if (is_py) {
                if (ln.find("importlib.import_module") != std::string::npos || ln.find("__import__(") != std::string::npos) {
                    has_dynamic_import = true;
                    dynamic_import_line = lno;
                }
                size_t p = 0;
                while (p < ln.size() && std::isspace(static_cast<unsigned char>(ln[p]))) ++p;
                if (ln.compare(p, 7, "import ") == 0) {
                    std::istringstream ls(ln.substr(p + 7));
                    std::string mod;
                    if (ls >> mod) {
                        if (const size_t dot = mod.find('.'); dot != std::string::npos) mod = mod.substr(0, dot);
                        if (const size_t com = mod.find(','); com != std::string::npos) mod = mod.substr(0, com);
                        const std::string pkg = mapPythonImportToPyPi(mod);
                        auto& u = imported_pkgs["pypi:" + pkg];
                        if (u.first_line == 1) u.first_line = lno;
                        u.symbols.insert(mod);
                    }
                } else if (ln.compare(p, 5, "from ") == 0) {
                    const size_t imp = ln.find(" import ", p + 5);
                    if (imp != std::string::npos) {
                        std::string mod = ln.substr(p + 5, imp - (p + 5));
                        if (const size_t dot = mod.find('.'); dot != std::string::npos) mod = mod.substr(0, dot);
                        const std::string pkg = mapPythonImportToPyPi(mod);
                        auto& u = imported_pkgs["pypi:" + pkg];
                        if (u.first_line == 1) u.first_line = lno;
                        std::istringstream ss(ln.substr(imp + 8));
                        std::string sym;
                        while (ss >> sym) {
                            while (!sym.empty() && (sym.back() == ',' || sym.back() == ')')) sym.pop_back();
                            if (!sym.empty() && sym != "as") u.symbols.insert(sym);
                        }
                    }
                }
            } else if (is_php) {
                if (ln.find("new $") != std::string::npos || ln.find("call_user_func(") != std::string::npos) {
                    has_dynamic_import = true;
                    dynamic_import_line = lno;
                }
                size_t p = 0;
                while (p < ln.size() && std::isspace(static_cast<unsigned char>(ln[p]))) ++p;
                if (ln.compare(p, 4, "use ") == 0) {
                    std::string ns = ln.substr(p + 4);
                    if (const size_t semi = ns.find(';'); semi != std::string::npos) ns = ns.substr(0, semi);
                    const size_t s1 = ns.find('\\');
                    const size_t s2 = (s1 == std::string::npos) ? std::string::npos : ns.find('\\', s1 + 1);
                    if (s1 != std::string::npos) {
                        const std::string vendor = toLowerAscii(ns.substr(0, s1));
                        const std::string pkgpart = toLowerAscii(s2 == std::string::npos ? ns.substr(s1 + 1) : ns.substr(s1 + 1, s2 - s1 - 1));
                        auto& u = imported_pkgs["packagist:" + vendor + "/" + pkgpart];
                        if (u.first_line == 1) u.first_line = lno;
                        if (s2 != std::string::npos) u.symbols.insert(ns.substr(s2 + 1));
                    }
                }
            } else if (is_js) {
                if (ln.find("import(") != std::string::npos) {
                    has_dynamic_import = true;
                    dynamic_import_line = lno;
                }
                const size_t fr = ln.find("from '");
                const size_t fd = ln.find("from \"");
                const size_t rq = ln.find("require('");
                size_t qpos = std::string::npos;
                char qch = '\'';
                if (fr != std::string::npos) { qpos = fr + 6; qch = '\''; }
                else if (fd != std::string::npos) { qpos = fd + 6; qch = '"'; }
                else if (rq != std::string::npos) { qpos = rq + 9; qch = '\''; }
                if (qpos != std::string::npos) {
                    const size_t qend = ln.find(qch, qpos);
                    if (qend != std::string::npos) {
                        const std::string pkg = normalizePkgName("npm", ln.substr(qpos, qend - qpos));
                        auto& u = imported_pkgs["npm:" + pkg];
                        if (u.first_line == 1) u.first_line = lno;
                    }
                }
            }
        }
    }

    for (const auto& lp : lock_pkgs) {
        const auto* recs = idx.lookup(lp.ecosystem, lp.package_name);
        if (!recs) continue;

        const std::string key = toLowerAscii(lp.ecosystem) + ":" + lp.package_name;
        const auto imp_it = imported_pkgs.find(key);
        const bool is_imported = (imp_it != imported_pkgs.end());

        for (const auto& adv : *recs) {
            if (!versionInRange(adv.ecosystem, lp.version, adv.introduced, adv.fixed)) continue;

            int64_t reach_code = manifest_only ? 2 : 1;
            std::string reach_label = manifest_only ? "MANIFEST_DECLARED" : "TRANSITIVE_UNREACHED";
            size_t diag_line = lp.lock_line;
            std::string diag_file = manifest_only ? lp.manifest_file : rel_file;

            if (!manifest_only) {
                if (is_imported) {
                    diag_line = imp_it->second.first_line;
                    if (adv.affected_symbols.empty()) {
                        reach_code = 2;
                        reach_label = "IMPORTED_SYMBOL_UNKNOWN";
                    } else {
                        bool sym_hit = false;
                        for (const auto& sym : adv.affected_symbols) {
                            if (imp_it->second.symbols.count(sym) > 0u || buffer.find(sym) != std::string::npos) {
                                sym_hit = true;
                                break;
                            }
                        }
                        if (sym_hit) {
                            reach_code = 3;
                            reach_label = "REACHABLE_CONFIRMED";
                        } else if (has_dynamic_import) {
                            reach_code = 2;
                            reach_label = "UNDECIDED_DYNAMIC";
                            diag_line = dynamic_import_line;
                        } else {
                            reach_code = 2;
                            reach_label = "IMPORTED_SYMBOL_UNKNOWN";
                        }
                    }
                } else if (has_dynamic_import) {
                    reach_code = 2;
                    reach_label = "UNDECIDED_DYNAMIC";
                    diag_line = dynamic_import_line;
                } else {
                    diag_file = lp.manifest_file;
                }
            }

            const int64_t verdict = Aegis::Quant::aegis_sca_eval_policy_verdict(
                (adv.is_mal || adv.is_cisa_kev) ? 1 : 0,
                reach_code,
                adv.cvss_tenths,
                adv.epss_bps
            );

            ScaDiagnostic d;
            d.file = diag_file;
            d.line = diag_line;
            d.col = 1;
            d.advisory_id = adv.canonical_id;
            d.ecosystem = adv.ecosystem;
            d.package_name = adv.package_name;
            d.installed_version = lp.version;
            d.min_safe_version = adv.fixed.empty() ? "REMOVE_PACKAGE" : adv.fixed;
            d.cwe = adv.cwe.empty() ? (adv.is_mal ? "CWE-506" : "CWE-Unknown") : adv.cwe;
            d.reachability_state = reach_label;
            d.policy_verdict = verdict;
            d.cvss_tenths = adv.cvss_tenths;
            d.epss_bps = adv.epss_bps;
            d.is_mal = adv.is_mal;
            d.is_cisa_kev = adv.is_cisa_kev;
            d.block_install = (verdict == -9965);
            if (verdict == -9965 || verdict == 3) d.severity = "error";
            else if (verdict == 2) d.severity = "warning";
            else d.severity = "info";

            if (d.is_mal) ++res.mal_count;
            if (d.is_cisa_kev) ++res.kev_count;
            if (d.cvss_tenths >= 70 || d.severity == "error") ++res.high_count;
            if (d.block_install) res.blocked = true;

            std::ostringstream msg;
            msg << "[" << d.advisory_id << "] " << d.ecosystem << ":" << d.package_name << "@" << d.installed_version
                << " (" << d.reachability_state << ", minSafe=" << d.min_safe_version << ")";
            if (d.is_mal) msg << " [OPENSSF MALWARE - BLOCKED]";
            if (d.is_cisa_kev) msg << " [CISA KEV - ACTIVELY EXPLOITED]";
            d.message = msg.str();
            res.diagnostics.push_back(std::move(d));
        }
    }

    const auto t1 = std::chrono::steady_clock::now();
    res.lookup_elapsed_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
    res.ok = true;
    return res;
}

inline std::string scaScanResultToJson(const ScaScanResult& r) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    oss << "{"
        << "\"ok\":" << (r.ok ? "true" : "false")
        << ",\"tool\":\"aegis-sca\""
        << ",\"version\":\"" << kAegisScaVersion << "\""
        << ",\"zeroTelemetry\":true"
        << ",\"packagesScanned\":" << r.packages_scanned
        << ",\"lookupElapsedUs\":" << r.lookup_elapsed_us
        << ",\"blocked\":" << (r.blocked ? "true" : "false")
        << ",\"malCount\":" << r.mal_count
        << ",\"kevCount\":" << r.kev_count
        << ",\"highCount\":" << r.high_count
        << ",\"diagnosticCount\":" << r.diagnostics.size()
        << ",\"diagnostics\":[";
    for (size_t i = 0; i < r.diagnostics.size(); ++i) {
        const auto& d = r.diagnostics[i];
        if (i > 0) oss << ",";
        oss << "{"
            << "\"file\":\"" << scaJsonEscape(d.file) << "\""
            << ",\"line\":" << d.line
            << ",\"col\":" << d.col
            << ",\"severity\":\"" << scaJsonEscape(d.severity) << "\""
            << ",\"advisoryId\":\"" << scaJsonEscape(d.advisory_id) << "\""
            << ",\"ecosystem\":\"" << scaJsonEscape(d.ecosystem) << "\""
            << ",\"package\":\"" << scaJsonEscape(d.package_name) << "\""
            << ",\"installedVersion\":\"" << scaJsonEscape(d.installed_version) << "\""
            << ",\"minSafeVersion\":\"" << scaJsonEscape(d.min_safe_version) << "\""
            << ",\"cwe\":\"" << scaJsonEscape(d.cwe) << "\""
            << ",\"reachabilityState\":\"" << scaJsonEscape(d.reachability_state) << "\""
            << ",\"policyVerdict\":" << d.policy_verdict
            << ",\"cvssTenths\":" << d.cvss_tenths
            << ",\"epssBps\":" << d.epss_bps
            << ",\"isMal\":" << (d.is_mal ? "true" : "false")
            << ",\"isCisaKev\":" << (d.is_cisa_kev ? "true" : "false")
            << ",\"blockInstall\":" << (d.block_install ? "true" : "false")
            << ",\"message\":\"" << scaJsonEscape(d.message) << "\""
            << "}";
    }
    oss << "]}";
    return oss.str();
}

inline std::string scaScanResultToSarif(const ScaScanResult& r) {
    std::ostringstream oss;
    oss << "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{"
        << "\"name\":\"aegis-sca\","
        << "\"version\":\"" << kAegisScaVersion << "\","
        << "\"informationUri\":\"https://github.com/aventine-labs/aegis-sca\","
        << "\"rules\":[";
    std::set<std::string> emitted_rules;
    bool first_rule = true;
    for (const auto& d : r.diagnostics) {
        if (!emitted_rules.insert(d.advisory_id).second) continue;
        if (!first_rule) oss << ",";
        first_rule = false;
        oss << "{\"id\":\"" << scaJsonEscape(d.advisory_id) << "\","
            << "\"shortDescription\":{\"text\":\"" << scaJsonEscape(d.ecosystem + ":" + d.package_name + " (" + d.cwe + ")") << "\"},"
            << "\"properties\":{\"tags\":[\"" << scaJsonEscape(d.ecosystem) << "\""
            << (d.is_mal ? ",\"openssf-malware\"" : "")
            << (d.is_cisa_kev ? ",\"cisa-kev\"" : "")
            << "]}}";
    }
    oss << "]}},\"results\":[";
    for (size_t i = 0; i < r.diagnostics.size(); ++i) {
        const auto& d = r.diagnostics[i];
        if (i > 0) oss << ",";
        const std::string level = (d.severity == "error") ? "error" : (d.severity == "warning" ? "warning" : "note");
        oss << "{\"ruleId\":\"" << scaJsonEscape(d.advisory_id) << "\","
            << "\"level\":\"" << level << "\","
            << "\"message\":{\"text\":\"" << scaJsonEscape(d.message) << "\"},"
            << "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\""
            << scaJsonEscape(d.file.empty() ? "manifest" : d.file)
            << "\"},\"region\":{\"startLine\":" << std::max<size_t>(1, d.line)
            << ",\"startColumn\":" << std::max<size_t>(1, d.col) << "}}}]}";
    }
    oss << "]}]}";
    return oss.str();
}

inline std::string scaScanResultToText(const ScaScanResult& r) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    oss << "aegis-sca v" << kAegisScaVersion << " | zero-telemetry mmap scan ("
        << r.packages_scanned << " pkgs in " << r.lookup_elapsed_us << " us)\n";
    if (r.diagnostics.empty()) {
        oss << "CLEAN: 0 advisories matched.\n";
        return oss.str();
    }
    oss << "FINDINGS: " << r.diagnostics.size()
        << " (MAL=" << r.mal_count << ", CISA_KEV=" << r.kev_count
        << ", HIGH=" << r.high_count << ", BLOCKED=" << (r.blocked ? "YES" : "NO") << ")\n";
    for (const auto& d : r.diagnostics) {
        oss << "  [" << d.severity << "] " << d.file << ":" << d.line << " " << d.message << "\n";
    }
    return oss.str();
}

} // namespace aegis::sca

#endif // AEGIS_SCA_ENGINE_HPP_INCLUDED
