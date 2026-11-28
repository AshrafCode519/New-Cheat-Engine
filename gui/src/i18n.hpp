#pragma once

#include <string>

namespace nce::gui {

enum class UiLanguage {
    English = 0,
    Arabic = 1,
};

void set_ui_language(UiLanguage lang);
[[nodiscard]] UiLanguage ui_language() noexcept;
[[nodiscard]] bool is_arabic_ui() noexcept;

// Shapes Arabic letters into Unicode Presentation Forms-B and orders mixed RTL/LTR text visually for ImGui.
// Preserves any ImGui "##id" or "###id" suffix untouched at the end.
[[nodiscard]] std::string shape_ui_text(const std::string& utf8);

// Translates an English UI key/label (which may include an ImGui "##id" suffix) into the active UI language,
// applying Arabic shaping + BiDi ordering automatically when needed. Returned pointer stays valid across frames.
[[nodiscard]] const char* tr(const char* english_text);

// Helper that translates a label or shapes a dynamic UTF-8 string (e.g., formatted status/count text).
[[nodiscard]] std::string tr_dyn(const std::string& utf8_text);

} // namespace nce::gui
