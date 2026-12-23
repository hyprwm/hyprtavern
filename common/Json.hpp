#pragma once

#include <glaze/glaze.hpp>

#include <utility>

namespace Json {
    // glaze writes control characters raw by default, and then refuses to read them back
    struct SOpts : glz::opts {
        bool escape_control_characters = true;
    };

    template <typename T>
    auto write(T&& value) {
        return glz::write<SOpts{}>(std::forward<T>(value));
    }
}
