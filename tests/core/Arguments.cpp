#include <protocols/core/Arguments.hpp>

#include <common/Wire.hpp>

#include <hp_hyprtavern_core_v1-server.hpp>

#include <gtest/gtest.h>

#include <format>

using Wire::toCStrings;

namespace {
    std::vector<std::string> permissions(size_t count) {
        std::vector<std::string> result;

        for (size_t i = 0; i < count; ++i) {
            result.emplace_back(std::format("example.permission{}", i));
        }

        return result;
    }
}

TEST(Arguments, BoundsPermissionRequirements) {
    const auto MAX = permissions(MAX_REQUIRED_PERMISSIONS), OVER = permissions(MAX_REQUIRED_PERMISSIONS + 1);

    EXPECT_TRUE(Arguments::permissions(toCStrings(MAX)));
    EXPECT_EQ(Arguments::permissions(toCStrings(OVER)).error(), HP_HYPRTAVERN_CORE_V1_PROTOCOL_ERRORS_INVALID_ARGUMENT);
}

TEST(Arguments, RejectsDuplicateAndInvalidRequirements) {
    const std::vector<std::string> DUPLICATES = {"example.a", "example.b", "example.a"}, INVALID = {"example.a", "Not.Valid"};

    EXPECT_EQ(Arguments::permissions(toCStrings(DUPLICATES)).error(), HP_HYPRTAVERN_CORE_V1_PROTOCOL_ERRORS_INVALID_ARGUMENT);
    EXPECT_EQ(Arguments::permissions(toCStrings(INVALID)).error(), HP_HYPRTAVERN_CORE_V1_PROTOCOL_ERRORS_INVALID_PERMISSION);
}
