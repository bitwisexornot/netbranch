// schema.cpp|installers/native/netbranch-install/schema.cpp|rev 4.1.0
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
    add("schema", std::int64_t{1}, "Installer file version. Use 1 for the source installer.");
    add("role", role, "Central builds the coordinator and transports. Join builds the Linux endpoint.");
    if (role == "central") {
        add("public_url", ""s, "Public coordinator origin, for example https://connect.example.org");
        add("issuer", ""s, "Exact HTTPS origin decoded from wave.link, for example https://login.example.org");
        add("pairing_file", ""s, "Private one-use WAV1 line issued for this public coordinator.");
        add("site", std::int64_t{0}, "Central A uses 0 and 172.16.0.254. Central B uses 1 and 172.16.1.254.");
        add("network", "100.64.0.0/10"s, "IPv4 overlay address space. Reserve it on every participant.");
        add("all_to_all", true, "Allow all enrolled peers to communicate by default. LAN routes remain separate.");
        add("https_mode", "auto"s, "auto manages Caddy. existing generates a proxy fragment for an external ingress.");
        add("email", ""s, "Contact address for ZeroSSL certificate renewal with managed HTTPS.");
        add("zerossl_eab_kid", ""s, "External Account Binding identifier, required for automatic ZeroSSL HTTPS.");
        add("zerossl_eab_hmac", ""s, "Paste the provider EAB MAC key unchanged, required when HTTPS is automatic.");
        add("caddy_source_zip", ""s, "Optional absolute path to caddy-2.11.9.zip. Default uses the pinned local cache or HTTPS.");
        add("dns_enabled", true, "Install the authoritative PowerDNS profile on the central server.");
        add("dns_site_count", std::int64_t{255}, "Number of LANs including sites 0 and 1. Default site numbers are 0 through 254.");
        add("mesh_database", "netbranch_mesh"s, "Separate PostgreSQL database for the coordinator. Host, port and CA are shared with DNS.");
        add("mesh_user", "netbranch_mesh"s, "Restricted SQL login inheriting mesh_v6_runtime. Never use the owner login here.");
        add("mesh_password", ""s, "Password for this coordinator login. Enter it directly, without encoding.");
        add("mesh_owner", ""s, "Optional schema owner for initial migration. Leave both owner entries empty on a provisioned writer.");
        add("mesh_owner_password", ""s, "Migration password. Used only during setup, excluded from service configuration.");
        add("pg_hostaddr", ""s, "Optional IPv4 of the writer when internal DNS is unavailable. TLS still verifies pg_host.");
        add("issuer_ca_file", ""s, "Optional PEM trust bundle for a private issuer. Leave blank for system trust.");
        add("ha_seed_directory", ""s, "Site B only. Protected copy of A’s mesh key directory, including transport.pem, wrapping.key and management.key.");
        add("pg_host", "pg-writer.internal"s, "Writable PostgreSQL endpoint named in the database certificate.");
        add("pg_port", std::int64_t{5432}, "TCP port of the shared PostgreSQL writer.");
        add("pg_database", "netbranch_dns"s, "Dedicated gpgsql database shared by both central nodes.");
        add("pg_user", "netbranch_dns"s, "Restricted database identity used by the authoritative server.");
        add("pg_password", ""s, "Credential for that database role. Keep this configuration root-only.");
        add("pg_ca", "/etc/ssl/certs/ca-certificates.crt"s, "Absolute path to the PostgreSQL verification CA bundle.");
    } else {
        add("gateway_site", std::int64_t{-1}, "Leave -1 unless this machine owns 172.16.N.254/24 and holds a site-specific NBI1 invitation. Use N=0 through 254 to publish that LAN.");
        add("endpoint", ""s, "Reachable local IPv4 address and UDP port, e.g. 192.0.2.11:51820. Blank selects the single default route source.");
        add("label", ""s, "DNS label shown during enrollment. Blank selects the local short hostname.");
        add("ca_file", ""s, "Optional PEM trust bundle for a private coordinator. Leave blank for system trust.");
        add("coordinator", ""s, "Public HTTPS origin shared by the central site, or derived from build.invite.");
        add("invitation_file", ""s, "Private one-use NBI1 file for servers. Blank for interactive browser sign-in.");
    }
    add("dependencies", "apt"s, "Install Ubuntu prerequisites using APT or select offline for a prepared host.");
    add("go_bin", "/usr/local/go/bin/go"s, "Absolute path to approved Go. The default path provisions Go 1.26.12 if missing.");
    add("source_cache", ""s, "Go file proxy, for example /srv/seed/proxy. Its sibling toolchain/ directory holds offline Go.");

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
    out << "# installer.toml|generated/installer.toml|rev 4.0.0\n";
    for (const auto& field:fields) {
        toml::table one;
        std::visit([&](const auto& v){one.insert(field.key,v);},field.value);
        out << "# " << field.help << '\n' << toml::toml_formatter{one} << '\n';
    }
    for (const auto& comment : comments) out << comment << '\n';
    return out.str();
}
}
