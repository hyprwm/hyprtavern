#pragma once

#include <common/Limits.hpp>

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace Arguments {
    bool validArray(const std::vector<const char*>& array, size_t max = MAX_ARRAY_ELEMENTS);

    // distinct canonical permission requirements, or the protocol error for too many, duplicate or invalid names
    std::expected<std::vector<std::string>, uint32_t> permissions(const std::vector<const char*>& permissions);
}
