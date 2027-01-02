// schema.cpp|installers/native/netbranch-install/schema.cpp|rev 4.4.0
#include "schema.hpp"

#include <algorithm>
#include <set>
#include <sstream>
#include <stdexcept>
#include <toml.hpp>

namespace nb {
using namespace std::string_literals;

Field& Settings::at(const std::string& key) {
    for (auto& f : fields) {
        if (f.key == key) return f;
    }
    throw std::invalid_argument("unknown field in role configuration");
}

Settings parse(const std::string& input, const std::string& requested) {
    toml::table data;
    try {
        data = toml::parse(input);
    } catch (const toml::parse_error& e) {
        throw std::invalid_argument("invalid or duplicate TOML on line " + std::to_string(e.source().begin.line));
    }
    const std::string supplied = data["role"].value_or(""s);
    static const std::set<std::string> legacy_roles={
        "coordinator","station-csr","station-agent","human-client","machine-client",
        "mobile-client","device-manager","fleet-updater"};
    if (legacy_roles.contains(supplied) || data["contract"].value_or(""s)=="netbranch-5.0")
        throw std::invalid_argument("v5 profile detected. Keep the original isolated and use migrate --plan with a migration inventory");
    std::string role = requested.empty() ? supplied : requested;
    if (role != "central" && role != "join") throw std::invalid_argument("select --role central or join");
    Settings result;
    auto add = [&](std::string key, Value value, std::string help) {
        result.fields.push_back({std::move(key),std::move(value),std::move(help)});
    };
    add("schema", std::int64_t{1}, "Automatic. Keep integer 1 for the current installer format.");
    add("role", role, "Required. Use central for the coordinator and join for a workstation, server or gateway. The guide selects the role.");
    add("public_domain", "wavenet.zone"s, "Optional. Public DNS domain without a scheme or service label. The private LAN uses wave.lan.");
    if (role == "central") {
        add("public_url", ""s, "Optional. Default https://connect.<public_domain>. An explicit registered HTTPS origin takes precedence.");
        add("issuer", ""s, "Automatic from the WAV1 link. Leave blank or enter the exact, distinct WAVE issuer for a cross-check.");
        add("pairing_file", ""s, "Required for central registration. Point to the private WAV1 file or paste its one-use value at the visible terminal prompt.");
        add("site", std::int64_t{0}, "Optional. Choose 0 for the first central site (default) or 1 for its standby. Use a shared database and identity for both.");
        add("network", "100.64.0.0/10"s, "Automatic. Keep 100.64.0.0/10. Check local and carrier routes for overlap before installation.");
        add("all_to_all", true, "Optional. True permits communication between enrolled peers by default. Choose false for an isolated start.");
        add("https_mode", "auto"s, "Optional. Choose \"auto\" for managed HTTPS or \"existing\" for a separately managed ingress.");
        add("email", ""s, "Required in auto mode. Enter the monitored address for ZeroSSL ACME notices. Omit for existing ingress.");
        add("zerossl_eab_kid", ""s, "Required in auto mode. Replace the sample with the ZeroSSL ACME external account binding ID.");
        add("zerossl_eab_hmac", ""s, "Required in auto mode. Use the matching MAC key as issued. Prefer the visible terminal prompt and keep the recipe private.");
        add("caddy_source_zip", ""s, "Optional in auto mode. Specify the verified Caddy 2.11.9 source ZIP or leave blank for the pinned cache and online fallback.");
        add("dns_enabled", true, "Optional. True provisions authoritative PowerDNS. Set false if another service owns DNS.");
        add("dns_site_count", std::int64_t{255}, "Optional. Count 2–255 sites including the central pair. The default 255 permits branch numbers 2–254.");
        add("mesh_database", "netbranch_mesh"s, "Required. Use the same coordinator database on A and B. Keep it separate from the DNS database.");
        add("mesh_user", "netbranch_mesh"s, "Required. Use the restricted PostgreSQL login with mesh_v6_runtime membership, never the migration owner.");
        add("mesh_password", ""s, "Required. Enter the password for mesh_user privately or use the visible terminal prompt.");
        add("mesh_owner", ""s, "Optional pair. Supply a separate schema migration login only for migration. Leave both owner fields blank otherwise.");
        add("mesh_owner_password", ""s, "Required with mesh_owner. Supply that login’s password. This stays out of the deployed runtime profile.");
        add("pg_hostaddr", ""s, "Optional. Enter the writer IPv4 address if DNS is unavailable. TLS still checks pg_host.");
        add("issuer_ca_file", ""s, "Optional. Enter the absolute path to the issuer CA bundle or leave blank to use system trust.");
        add("ha_seed_directory", ""s, "Required on B only. Use an absolute protected directory containing A’s transport.pem, wrapping.key and management.key. Leave blank on A.");
        add("pg_host", "pg-writer.internal"s, "Required. Set the writable PostgreSQL hostname from its TLS certificate, even with DNS disabled.");
        add("pg_port", std::int64_t{5432}, "Optional. Set the shared PostgreSQL TCP port from 1 to 65535. Default 5432.");
        add("pg_database", "netbranch_dns"s, "Required for PowerDNS. Use a dedicated database separate from mesh_database.");
        add("pg_user", "netbranch_dns"s, "Required for PowerDNS. Enter the restricted gpgsql service login for pg_database.");
        add("pg_password", ""s, "Required for PowerDNS. Enter the password for pg_user privately or use the visible terminal prompt.");
        add("pg_ca", "/etc/ssl/certs/ca-certificates.crt"s, "Required. Give an absolute PEM trust bundle path for the writer. Keep the default for a system-trusted issuer.");
    } else {
        add("gateway_site", std::int64_t{-1}, "Optional. Keep -1 to disable LAN publication. Use 0–254 only with a matching site invitation and the assigned .254/24 LAN.");
        add("endpoint", ""s, "Automatic if blank. Override with a reachable non-overlay IPv4 and UDP port such as 192.0.2.11:51820 on multihomed hosts.");
        add("label", ""s, "Automatic if blank. Override the short hostname with a lowercase DNS label of up to 63 characters.");
        add("ca_file", ""s, "Optional. Specify the absolute path to the coordinator CA bundle. Leave blank for system trust.");
        add("coordinator", ""s, "Optional. Workstations default to https://connect.<public_domain>. An invited server uses the NBI1 origin.");
        add("invitation_file", ""s, "Required for a server. Enter a private absolute path to the NBI1 file or use the visible terminal prompt. Leave blank for human enrollment.");
    }
    add("dependencies", "apt"s, "Optional. Use \"apt\" for package provisioning or \"offline\" with all prerequisites and a local Go proxy.");
    add("go_bin", "/usr/local/go/bin/go"s, "Automatic default. Change only to an absolute path to Go 1.26.10 or 1.26.12 executable by nb-build.");
    add("source_cache", ""s, "Required for offline mode. An absolute Go file proxy root selects offline automatically. Otherwise leave blank.");

    std::set<std::string> known;
    for (const auto& field : result.fields) known.insert("# " + field.help);
    for (const auto& [key, node] : data) {
        auto& field = result.at(std::string(key.str()));
        std::visit([&](auto& target) {
            auto value = node.value_exact<std::decay_t<decltype(target)>>();
            if (!value) throw std::invalid_argument("wrong TOML type for " + field.key);
            target = *value;
        },field.value);
        field.supplied = true;
    }
    if (result.text("role") != role || result.number("schema") != 1)
        throw std::invalid_argument("wrong role or schema version");

    std::istringstream lines(input);
    std::string line;
    std::size_t number=0;
    while (std::getline(lines,line)) {
        ++number;
        auto start = line.find_first_not_of(" \t");
        if (start == line.npos) continue;
        if (line[start]=='#') {
            auto note=line.substr(start);
            if (note.find("|rev ")==note.npos && known.insert(note).second)
                result.comments.push_back(note);
        } else {
            for (const auto& [key,node]:data) {
                if (node.source().end.line!=number) continue;
                auto pos=line.find('#',node.source().end.column-1);
                if (pos!=line.npos) result.comments.push_back("# " + std::string(key.str()) + " " + line.substr(pos));
            }
        }
    }
    return result;
}

std::string Settings::serialize() const {
    std::ostringstream out;
    out << "# installer.toml|generated/installer.toml|rev 4.2.0\n";
    for (const auto& field:fields) {
        toml::table one;
        std::visit([&](const auto& v){one.insert(field.key,v);},field.value);
        out << "# " << field.help << '\n' << toml::toml_formatter{one} << '\n';
    }
    for (const auto& comment : comments) out << comment << '\n';
    return out.str();
}
}
