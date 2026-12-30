// schema.hpp|installers/native/netbranch-install/schema.hpp|rev 4.0.0
#pragma once

#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace nb {
using Value = std::variant<std::string, std::int64_t, bool>;

struct Field {
    std::string key;
    Value value;
    std::string help;
    bool supplied = false;
};

struct Settings {
    std::vector<Field> fields;
    std::vector<std::string> comments;
    Field& at(const std::string& key);
    template<class T> T& get(const std::string& key) { return std::get<T>(at(key).value); }
    std::string& text(const std::string& key) { return get<std::string>(key); }
    bool& flag(const std::string& key) { return get<bool>(key); }
    std::int64_t& number(const std::string& key) { return get<std::int64_t>(key); }
    std::string serialize() const;
};

Settings parse(const std::string& input, const std::string& requested);
}
