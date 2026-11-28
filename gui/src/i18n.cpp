#include "i18n.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nce::gui {

namespace {

UiLanguage g_lang = UiLanguage::Arabic;
std::mutex g_cache_mutex;
std::unordered_map<std::string, std::string> g_shape_cache;
std::unordered_map<std::string, std::string> g_tr_cache_ar;

struct ArabicForms {
    char32_t isolated;
    char32_t final_form;
    char32_t initial_form;
    char32_t medial_form;
};

const ArabicForms* lookup_arabic_forms(char32_t cp) {
    switch (cp) {
        case 0x0621: { static constexpr ArabicForms f{0xFE80, 0, 0, 0}; return &f; } // Hamza
        case 0x0622: { static constexpr ArabicForms f{0xFE81, 0xFE82, 0, 0}; return &f; } // Alef Madda
        case 0x0623: { static constexpr ArabicForms f{0xFE83, 0xFE84, 0, 0}; return &f; } // Alef Hamza Above
        case 0x0624: { static constexpr ArabicForms f{0xFE85, 0xFE86, 0, 0}; return &f; } // Waw Hamza
        case 0x0625: { static constexpr ArabicForms f{0xFE87, 0xFE88, 0, 0}; return &f; } // Alef Hamza Below
        case 0x0626: { static constexpr ArabicForms f{0xFE89, 0xFE8A, 0xFE8B, 0xFE8C}; return &f; } // Yeh Hamza
        case 0x0627: { static constexpr ArabicForms f{0xFE8D, 0xFE8E, 0, 0}; return &f; } // Alef
        case 0x0628: { static constexpr ArabicForms f{0xFE8F, 0xFE90, 0xFE91, 0xFE92}; return &f; } // Beh
        case 0x0629: { static constexpr ArabicForms f{0xFE93, 0xFE94, 0, 0}; return &f; } // Teh Marbuta
        case 0x062A: { static constexpr ArabicForms f{0xFE95, 0xFE96, 0xFE97, 0xFE98}; return &f; } // Teh
        case 0x062B: { static constexpr ArabicForms f{0xFE99, 0xFE9A, 0xFE9B, 0xFE9C}; return &f; } // Theh
        case 0x062C: { static constexpr ArabicForms f{0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0}; return &f; } // Jeem
        case 0x062D: { static constexpr ArabicForms f{0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4}; return &f; } // Hah
        case 0x062E: { static constexpr ArabicForms f{0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8}; return &f; } // Khah
        case 0x062F: { static constexpr ArabicForms f{0xFEA9, 0xFEAA, 0, 0}; return &f; } // Dal
        case 0x0630: { static constexpr ArabicForms f{0xFEAB, 0xFEAC, 0, 0}; return &f; } // Thal
        case 0x0631: { static constexpr ArabicForms f{0xFEAD, 0xFEAE, 0, 0}; return &f; } // Reh
        case 0x0632: { static constexpr ArabicForms f{0xFEAF, 0xFEB0, 0, 0}; return &f; } // Zain
        case 0x0633: { static constexpr ArabicForms f{0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4}; return &f; } // Seen
        case 0x0634: { static constexpr ArabicForms f{0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8}; return &f; } // Sheen
        case 0x0635: { static constexpr ArabicForms f{0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC}; return &f; } // Sad
        case 0x0636: { static constexpr ArabicForms f{0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0}; return &f; } // Dad
        case 0x0637: { static constexpr ArabicForms f{0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4}; return &f; } // Tah
        case 0x0638: { static constexpr ArabicForms f{0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8}; return &f; } // Zah
        case 0x0639: { static constexpr ArabicForms f{0xFEC9, 0xFECA, 0xFECB, 0xFECC}; return &f; } // Ain
        case 0x063A: { static constexpr ArabicForms f{0xFECD, 0xFECE, 0xFECF, 0xFED0}; return &f; } // Ghain
        case 0x0640: { static constexpr ArabicForms f{0x0640, 0x0640, 0x0640, 0x0640}; return &f; } // Tatweel
        case 0x0641: { static constexpr ArabicForms f{0xFED1, 0xFED2, 0xFED3, 0xFED4}; return &f; } // Feh
        case 0x0642: { static constexpr ArabicForms f{0xFED5, 0xFED6, 0xFED7, 0xFED8}; return &f; } // Qaf
        case 0x0643: { static constexpr ArabicForms f{0xFED9, 0xFEDA, 0xFEDB, 0xFEDC}; return &f; } // Kaf
        case 0x0644: { static constexpr ArabicForms f{0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0}; return &f; } // Lam
        case 0x0645: { static constexpr ArabicForms f{0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4}; return &f; } // Meem
        case 0x0646: { static constexpr ArabicForms f{0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8}; return &f; } // Noon
        case 0x0647: { static constexpr ArabicForms f{0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC}; return &f; } // Heh
        case 0x0648: { static constexpr ArabicForms f{0xFEED, 0xFEEE, 0, 0}; return &f; } // Waw
        case 0x0649: { static constexpr ArabicForms f{0xFEEF, 0xFEF0, 0, 0}; return &f; } // Alef Maksura
        case 0x064A: { static constexpr ArabicForms f{0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4}; return &f; } // Yeh
        default: return nullptr;
    }
}

bool is_tashkeel(char32_t cp) {
    return (cp >= 0x064B && cp <= 0x065F) || cp == 0x0670 || (cp >= 0x06D6 && cp <= 0x06ED);
}

bool is_arabic_codepoint(char32_t cp) {
    return (cp >= 0x0600 && cp <= 0x06FF) ||
           (cp >= 0x0750 && cp <= 0x077F) ||
           (cp >= 0x08A0 && cp <= 0x08FF) ||
           (cp >= 0xFB50 && cp <= 0xFDFF) ||
           (cp >= 0xFE70 && cp <= 0xFEFF);
}

bool joins_left(char32_t cp) {
    const ArabicForms* f = lookup_arabic_forms(cp);
    return f && f->initial_form != 0;
}

bool joins_right(char32_t cp) {
    const ArabicForms* f = lookup_arabic_forms(cp);
    return f && f->final_form != 0;
}

char32_t lam_alef_ligature(char32_t alef, bool prev_joins_left) {
    switch (alef) {
        case 0x0622: return prev_joins_left ? 0xFEF6 : 0xFEF5;
        case 0x0623: return prev_joins_left ? 0xFEF8 : 0xFEF7;
        case 0x0625: return prev_joins_left ? 0xFEFA : 0xFEF9;
        case 0x0627: return prev_joins_left ? 0xFEFC : 0xFEFB;
        default: return 0;
    }
}

std::u32string utf8_to_u32(std::string_view s) {
    std::u32string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        char32_t cp = U'?';
        size_t len = 1;
        if (b0 < 0x80) {
            cp = b0;
        } else if ((b0 & 0xE0) == 0xC0 && i + 1 < s.size()) {
            cp = ((b0 & 0x1F) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3F);
            len = 2;
        } else if ((b0 & 0xF0) == 0xE0 && i + 2 < s.size()) {
            cp = ((b0 & 0x0F) << 12) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3F);
            len = 3;
        } else if ((b0 & 0xF8) == 0xF0 && i + 3 < s.size()) {
            cp = ((b0 & 0x07) << 18) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(s[i + 3]) & 0x3F);
            len = 4;
        }
        out.push_back(cp);
        i += len;
    }
    return out;
}

void append_u32_to_utf8(char32_t cp, std::string& out) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

std::u32string reshape_arabic_letters(const std::u32string& in) {
    std::u32string out;
    out.reserve(in.size());

    auto prev_non_tashkeel = [&](size_t idx) -> char32_t {
        for (size_t k = idx; k > 0; --k) {
            if (!is_tashkeel(in[k - 1])) return in[k - 1];
        }
        return 0;
    };
    auto next_non_tashkeel = [&](size_t idx) -> char32_t {
        for (size_t k = idx + 1; k < in.size(); ++k) {
            if (!is_tashkeel(in[k])) return in[k];
        }
        return 0;
    };

    for (size_t i = 0; i < in.size(); ++i) {
        const char32_t cp = in[i];
        if (is_tashkeel(cp)) continue; // keep clean glyph spacing without floating marks breaking kerning

        const char32_t prev = prev_non_tashkeel(i);
        const bool prev_joins = joins_left(prev);

        // Handle Lam + Alef ligatures cleanly
        if (cp == 0x0644) {
            size_t next_idx = i + 1;
            while (next_idx < in.size() && is_tashkeel(in[next_idx])) ++next_idx;
            if (next_idx < in.size()) {
                if (const char32_t lig = lam_alef_ligature(in[next_idx], prev_joins)) {
                    out.push_back(lig);
                    i = next_idx;
                    continue;
                }
            }
        }

        const ArabicForms* forms = lookup_arabic_forms(cp);
        if (!forms) {
            out.push_back(cp);
            continue;
        }

        const char32_t next = next_non_tashkeel(i);
        const bool next_joins = joins_right(next);
        const bool conn_prev = prev_joins && forms->final_form != 0;
        const bool conn_next = next_joins && forms->initial_form != 0;

        if (conn_prev && conn_next && forms->medial_form != 0) {
            out.push_back(forms->medial_form);
        } else if (conn_prev && forms->final_form != 0) {
            out.push_back(forms->final_form);
        } else if (conn_next && forms->initial_form != 0) {
            out.push_back(forms->initial_form);
        } else {
            out.push_back(forms->isolated);
        }
    }
    return out;
}

bool is_ltr_strong(char32_t cp) {
    return (cp >= U'A' && cp <= U'Z') ||
           (cp >= U'a' && cp <= U'z') ||
           (cp >= U'0' && cp <= U'9');
}

bool is_ltr_connector(char32_t cp) {
    return cp == U'.' || cp == U'_' || cp == U'-' || cp == U'+' ||
           cp == U'/' || cp == U'\\' || cp == U':' || cp == U'%' || cp == U'*';
}

char32_t mirror_bracket(char32_t cp) {
    switch (cp) {
        case U'(': return U')';
        case U')': return U'(';
        case U'[': return U']';
        case U']': return U'[';
        case U'{': return U'}';
        case U'}': return U'{';
        case U'<': return U'>';
        case U'>': return U'<';
        default: return cp;
    }
}

std::u32string reorder_rtl_line(const std::u32string& line) {
    bool has_ar = false;
    for (char32_t cp : line) {
        if (is_arabic_codepoint(cp)) { has_ar = true; break; }
    }
    if (!has_ar) return line;

    const std::u32string shaped = reshape_arabic_letters(line);

    enum class Kind { RTL, LTR, Neutral };
    const size_t n = shaped.size();
    std::vector<Kind> kinds(n, Kind::Neutral);
    for (size_t i = 0; i < n; ++i) {
        const char32_t cp = shaped[i];
        if (is_arabic_codepoint(cp)) kinds[i] = Kind::RTL;
        else if (is_ltr_strong(cp)) kinds[i] = Kind::LTR;
    }

    // Bind numeric/path connectors (. _ - : / +) directly attached to LTR tokens
    for (size_t i = 0; i < n; ++i) {
        if (kinds[i] == Kind::Neutral && is_ltr_connector(shaped[i])) {
            const bool left_ltr = (i > 0 && kinds[i - 1] == Kind::LTR);
            const bool right_ltr = (i + 1 < n && is_ltr_strong(shaped[i + 1]));
            if ((left_ltr && right_ltr) ||
                ((shaped[i] == U'-' || shaped[i] == U'+' || shaped[i] == U'.') &&
                 right_ltr && (i == 0 || shaped[i - 1] == U' '))) {
                kinds[i] = Kind::LTR;
            }
        }
    }

    // Bind spaces / punctuation between two LTR tokens into one continuous LTR run (e.g. "UE Actors", "PID 1234")
    for (size_t i = 0; i < n; ++i) {
        if (kinds[i] != Kind::Neutral) continue;
        size_t l = i;
        while (l > 0 && kinds[l] == Kind::Neutral) --l;
        size_t r = i;
        while (r + 1 < n && kinds[r] == Kind::Neutral) ++r;
        if (kinds[l] == Kind::LTR && kinds[r] == Kind::LTR) {
            for (size_t k = l + 1; k < r; ++k) kinds[k] = Kind::LTR;
        }
    }

    // Group contiguous runs and reverse run order for RTL paragraph base direction
    struct Run {
        Kind kind;
        std::u32string text;
    };
    std::vector<Run> runs;
    for (size_t i = 0; i < n;) {
        size_t j = i + 1;
        while (j < n && kinds[j] == kinds[i]) ++j;
        std::u32string seg = shaped.substr(i, j - i);
        if (kinds[i] == Kind::RTL) {
            std::reverse(seg.begin(), seg.end());
        } else if (kinds[i] == Kind::Neutral) {
            for (char32_t& c : seg) c = mirror_bracket(c);
            std::reverse(seg.begin(), seg.end());
        }
        runs.push_back({kinds[i], std::move(seg)});
        i = j;
    }

    std::reverse(runs.begin(), runs.end());
    std::u32string out;
    out.reserve(n);
    for (const auto& run : runs) out += run.text;
    return out;
}

std::string shape_visible_part(std::string_view visible) {
    const std::u32string u32 = utf8_to_u32(visible);
    bool has_ar = false;
    for (char32_t cp : u32) {
        if (is_arabic_codepoint(cp)) { has_ar = true; break; }
    }
    if (!has_ar) return std::string(visible);

    std::string out;
    out.reserve(visible.size() * 2);
    size_t start = 0;
    while (start <= u32.size()) {
        size_t nl = u32.find(U'\n', start);
        if (nl == std::u32string::npos) nl = u32.size();
        const std::u32string line = reorder_rtl_line(u32.substr(start, nl - start));
        for (char32_t cp : line) append_u32_to_utf8(cp, out);
        if (nl < u32.size()) out.push_back('\n');
        if (nl == u32.size()) break;
        start = nl + 1;
    }
    return out;
}

std::pair<std::string_view, std::string_view> split_imgui_id(std::string_view s) {
    const size_t pos = s.find("##");
    if (pos == std::string_view::npos) return {s, {}};
    return {s.substr(0, pos), s.substr(pos)};
}

const std::unordered_map<std::string_view, const char*>& arabic_table() {
    static const std::unordered_map<std::string_view, const char*> kMap = {
        // Header & Top Bar
        {"Not attached", "غير متصل بعملية"},
        {"Remote...", "اتصال عن بعد..."},
        {"Disconnect Remote", "قطع الاتصال البعيد"},
        {"Theme/UI", "المظهر والخط"},
        {"Updates", "التحديثات"},
        {"Dark Theme", "الوضع الداكن"},
        {"Text Scale", "حجم الخط"},
        {"Language", "اللغة"},
        {"Save Workspace JSON", "حفظ إعدادات الواجهة"},
        {"Saved workspace preferences.", "تم حفظ إعدادات الواجهة."},
        {"Connect to nce_server (TCP):", "الاتصال بخادم nce_server (TCP):"},
        {"Host", "المضيف"},
        {"Port", "المنفذ"},
        {"Token", "الرمز"},
        {"optional auth secret", "رمز التحقق (اختياري)"},
        {"Connect", "اتصال"},
        {"Open Command Palette (Ctrl+K)", "فتح لوحة الأوامر السريعة (Ctrl+K)"},
        {"Jump to tab or tool... (Esc to close)", "ابحث عن تبويب أو أداة... (Esc للإغلاق)"},
        {"Check Now", "تحقق الآن"},
        {"Open Releases Page", "فتح صفحة الإصدارات"},
        {"Pick a process and attach.", "اختر عملية ثم اضغط إرفاق."},

        // Process Bar
        {"Refresh", "تحديث"},
        {"Filter processes...", "بحث في العمليات..."},
        {"Select a process...", "اختر عملية..."},
        {"Attach", "إرفاق"},
        {"Auto re-attach", "إعادة ربط تلقائي"},

        // Tabs
        {"Features", "المميزات"},
        {"Pointer scanner", "فاحص المؤشرات"},
        {"Memory", "الذاكرة"},
        {"Memory Map", "خريطة الذاكرة"},
        {"Hotkeys", "الاختصارات"},
        {"Scripts", "السكربتات"},
        {"Dissect", "تشريح الهياكل"},
        {"Watch", "المراقبة"},
        {"Disasm", "المفكك والتنقيح"},
        {"Radar / 3D", "الرادار / 3D"},
        {"Speedhack", "تسريع اللعبة"},
        {"Mem Diff", "مقارنة الذاكرة"},
        {"PE/ELF/Sec", "الأمان و PE/ELF"},
        {"Engine & SDK", "المحرك و SDK"},
        {"Lua & Plugins", "Lua والإضافات"},

        // Scan & Table Controls
        {"Type", "النوع"},
        {"Floats", "العشري"},
        {"Unknown value", "قيمة مجهولة"},
        {"XOR", "تشفير XOR"},
        {"key (0x.. or auto)", "المفتاح (0x.. أو auto)"},
        {"Enter value...", "أدخل القيمة..."},
        {"First Scan", "الفحص الأول"},
        {"First Scan (Snapshot)", "الفحص الأول (لقطة)"},
        {"Next Scan", "الفحص التالي"},
        {"Undo", "تراجع"},
        {"Learn Noise", "تعلم الضوضاء"},
        {"Stop", "إيقاف"},
        {"Clear", "مسح"},
        {"Auto on attach", "تلقائي عند الربط"},
        {"Smart track", "تتبع ذكي"},
        {"Auto type", "نوع تلقائي"},
        {"I'll change it now", "سأغيّر القيمة الآن"},
        {"Went up", "زادت"},
        {"Went down", "نقصت"},
        {"Changed", "تغيّرت"},
        {"It's now", "أصبحت الآن"},
        {"new value", "القيمة الجديدة"},
        {"Address", "العنوان"},
        {"Value", "القيمة"},
        {"Previous", "السابقة"},
        {"Score", "النقاط"},
        {"Why", "السبب"},

        // Cheat Table
        {"Cheat table", "جدول القيم (Cheat Table)"},
        {"Save", "حفظ"},
        {"Load", "تحميل"},
        {"Export .CT", "تصدير CT"},
        {"Export Trainer", "تصدير مدرب"},
        {"Migrate Sigs", "ترحيل البصمات"},
        {"Anchor AOB", "تثبيت بصمة AOB"},
        {"Freeze", "تجميد"},
        {"Description", "الوصف"},
        {"Location", "الموقع"},
        {"Keep", "تثبيت"},
        {"Kept", "مثبّت"},
        {"View", "عرض"},
        {"Writes", "الكتابة"},
        {"Plot", "رسم"},
        {"Ptr", "مؤشر"},
        {"Keys", "أزرار"},
        {"Create Anchor", "إنشاء بصمة"},

        // Features Tab (Checkboxes)
        {"Quick toggles for Radar/Entities overlay, Speedhack, Debugger, Scripts, Freezes, and Automation.",
         "تفعيل وإيقاف سريع للرادار وكشف الأعداء والتسريع والسكربتات والتجميد والأتمتة:"},
        {"Radar & Entity Detection", "الرادار وكشف الأعداء والكائنات"},
        {"Reveal Entities / UE Actors on Radar", "كشف أماكن الأعداء والكائنات (الرادار)"},
        {"Scan Actors", "بحث الكائنات"},
        {"Open Radar", "فتح الرادار"},
        {"Auto-Refresh Actor Positions", "تحديث مواقع الكائنات تلقائياً"},
        {"Show Movement Trail", "إظهار مسار الحركة"},
        {"Show Waypoints", "إظهار نقاط العلام"},
        {"Show Distance Labels", "إظهار المسافة بالمتر"},
        {"Speedhack & Time Scale", "تسريع اللعبة والوقت (Speedhack)"},
        {"Enable Speedhack", "تفعيل تسريع اللعبة (Speedhack)"},
        {"Auto-Assembler Scripts", "سكربتات Auto-Assembler"},
        {"No scripts in table (add in Scripts tab).", "لا توجد سكربتات في الجدول (أضفها من تبويب السكربتات)."},
        {"Debugger & Session Automation", "المنقّح والأتمتة التلقائية"},
        {"Attach Debugger (Win32 / VEH)", "تفعيل المنقّح (Win32 / VEH)"},
        {"Tracepoint Mode (Log & Continue)", "وضع التتبع (تسجيل واستمرار)"},
        {"Follow RIP in Disassembler", "متابعة RIP في المفكك"},
        {"Auto Re-attach Target", "إعادة ربط الهدف تلقائياً"},
        {"Auto-Learn Noise on Attach", "تعلم الضوضاء تلقائياً عند الربط"},
        {"Live Struct Updates", "تحديث الهياكل لحظياً"},
        {"Unknown Value Scan", "فحص القيمة المجهولة"},
        {"XOR Encrypted Scan", "فحص القيم المشفرة بـ XOR"},
        {"Smart Track Auto-Type (i32/f32/f64)", "تحديد النوع تلقائياً في التتبع الذكي"},
        {"Cheat Table Freezes", "تجميد عناصر الجدول"},
        {"No entries in cheat table yet.", "لا توجد قيم في الجدول حالياً."},
        {"Lua Plugins", "إضافات Lua"},
        {"No .lua plugins found in ./plugins/.", "لا توجد إضافات .lua في مجلد plugins."},

        // Pointer Scanner Tab
        {"Depth", "العمق"},
        {"Max offset", "أقصى إزاحة"},
        {"Neg offsets", "إزاحات سالبة"},
        {"Max neg", "أقصى سالب"},
        {"Base module", "الوحدة الأساسية"},
        {"Add as", "إضافة كـ"},
        {"Scan", "فحص"},
        {"Rescan", "إعادة فحص"},
        {"Save Map (.ncem)", "حفظ الخريطة (.ncem)"},
        {"Scan Saved Map", "فحص من خريطة"},
        {"Compare Saved Map", "مقارنة بخريطة"},
        {"Path (best first)", "المسار (الأفضل أولاً)"},
        {"Add", "إضافة"},

        // Radar Tab
        {"Attach to a target process to use the 3D Radar and Coordinates detector.",
         "قم بإرفاق عملية لاستخدام الرادار ثلاثي الأبعاد وكاشف الإحداثيات."},
        {"Player 3D Coordinates & Interactive Radar", "إحداثيات اللاعب 3D والرادار التفاعلي"},
        {"Snapshot", "لقطة"},
        {"Filter Still", "فلترة الثابت"},
        {"Filter Moved", "فلترة المتحرك"},
        {"Detect Motion", "كشف الحركة"},
        {"Auto-Find & Plot UE Actors", "كشف ورسم كائنات UE تلقائياً"},
        {"Overlay UE Actors", "إظهار الكائنات"},
        {"Auto-Refresh", "تحديث تلقائي"},
        {"Trail", "المسار"},
        {"Waypoints", "العلامات"},
        {"Distances", "المسافات"},
        {"Radar Range", "نطاق الرادار"},
        {"Waypoint Bookmarks:", "نقاط العلام المحفوظة:"},
        {"Save Pos", "حفظ الموقع"},
        {"Nudge Position:", "تحريك الإحداثيات:"},

        // Speedhack Tab
        {"Target Status: ", "حالة الهدف: "},
        {"Speed Multiplier: ", "معامل السرعة: "},
        {"Apply Speed", "تطبيق السرعة"},
        {"Quick Presets:", "سرعات جاهزة:"},
        {"Technical details:", "تفاصيل تقنية:"},

        // Memory / Watch / Disasm / Dissect / Lua
        {"Go", "انتقال"},
        {"< Back", "< رجوع"},
        {"Forward >", "تقدم >"},
        {"Live Update", "تحديث حي"},
        {"Copy C++", "نسخ C++"},
        {"Copy JSON", "نسخ JSON"},
        {"Differences Only", "الاختلافات فقط"},
        {"Compare Instances", "مقارنة الكائنات"},
        {"Copy Diff", "نسخ الاختلافات"},
        {"Find writes", "كشف ما يكتب هنا"},
        {"Find reads/writes", "كشف القراءة والكتابة"},
        {"Find executes", "كشف التنفيذ"},
        {"Stealth GuardPage (No DR)", "مراقبة خفية GuardPage"},
        {"Stop All", "إيقاف الكل"},
        {"Attach Debugger", "ربط المنقّح"},
        {"Pause", "إيقاف مؤقت"},
        {"Resume (F9)", "استئناف (F9)"},
        {"Step Into (F7)", "خطوة للداخل (F7)"},
        {"Step Over (F8)", "خطوة فوق (F8)"},
        {"Step Out", "خروج من الدالة"},
        {"Break & Trace", "توقف وتتبع"},
        {"Follow RIP", "متابعة RIP"},
        {"Jump to RIP", "انتقال إلى RIP"},
        {"Disassemble", "تفكيك"},
        {"Build CFG", "بناء CFG"},
        {"Decompile", "فك لـ Pseudo-C"},
        {"Run Script (F5)", "تشغيل السكربت (F5)"},
        {"Clear Output", "مسح المخرجات"},
        {"Reset Lua VM", "إعادة تهيئة Lua"},
        {"Rescan Plugins", "إعادة فحص الإضافات"},
        {"Detect Game Engine", "اكتشاف محرك اللعبة"},
        {"Scan Anti-Debug / IAT Hooks / RWX", "فحص الحماية و IAT / RWX"},
        {"Analyze Module", "تحليل الوحدة"},
        {"Take Snapshot A", "أخذ اللقطة A"},
        {"Take Snapshot B & Diff", "أخذ اللقطة B والمقارنة"},
        {"Edit", "تعديل"},
        {"Add script", "إضافة سكربت"},
        {"Save changes", "حفظ التغييرات"},
        {"New", "جديد"},
        {"Templates...", "قوالب جاهزة..."},
        {"Record", "تسجيل"},
        {"Press a key...", "اضغط زراً..."},
        {"Write", "كتابة"},
        {"+ Table", "+ للجدول"},
        {"Jump", "انتقال"},
        {"Features & Checkboxes (Quick Toggles)", "المميزات ومربعات الاختيار السريعة"},
        {"Pointer Scanner", "فاحص المؤشرات"},
        {"Memory Viewer & Hex Editor", "عارض الذاكرة والمحرر السداسي"},
        {"Modules, Memory Map & Threads", "الوحدات وخريطة الذاكرة والخيوط"},
        {"Hotkeys Manager", "إدارة أزرار الاختصار"},
        {"Structure Dissector (Tree & JSON)", "مشرح الهياكل (شجرة و JSON)"},
        {"Hardware & Stealth Guard Watch", "المراقبة العتادية والخفية"},
        {"Disassembler & Debugger", "المفكك والمنقّح التفاعلي"},
        {"Interactive CFG Graph (Pan & Zoom)", "مخطط التدفق التفاعلي CFG"},
        {"Ultimap Profiler", "محلل الدوال Ultimap"},
        {"Pseudo-C Decompiler", "المفكك العكسي Pseudo-C"},
        {"Execution Causality Timeline", "الخط الزمني للتنفيذ"},
        {"Micro-Emulator & Backward Taint", "المحاكي الدقيق وتتبّع البيانات"},
        {"3D Radar & Unreal Actors Overlay", "الرادار 3D وكشف كائنات Unreal"},
        {"Speedhack Controller", "التحكم بتسريع اللعبة"},
        {"Memory Snapshot Diff", "مقارنة لقطات الذاكرة"},
        {"PE/ELF, Protection & Local PDB", "أدوات PE/ELF والحماية و PDB"},
        {"Engine Inspector & C++ SDK Dumper", "فاحص المحرك وتصدير SDK"},
        {"Lua 5.4 Studio & Plugin Manager", "استوديو Lua 5.4 والإضافات"},

        // Additional UI Strings (Main Shell, Scan Conditions, Status & Tabs)
        {"[Busy]", "[مشغول]"},
        {"REMOTE", "اتصال بعيد"},
        {"Switch Language (Arabic / English)", "تبديل اللغة (العربية / الإنجليزية)"},
        {"Command Palette", "لوحة الأوامر السريعة"},
        {"Check for Updates", "التحقق من التحديثات"},
        {"Querying GitHub Releases...", "جاري البحث عن التحديثات على GitHub..."},
        {"Checking for NCE updates", "جاري التحقق من تحديثات NCE"},
        {"Downloading release package", "جاري تنزيل حزمة التحديث"},
        {"Disconnected remote host; back on local processes.", "تم قطع الاتصال البعيد؛ العودة للعمليات المحلية."},
        {"double-click to attach", "نقر مزدوج للإرفاق بالعملية"},
        {"rounded", "مقرّب"},
        {"truncated", "مقطوع"},
        {"exact", "دقيق"},
        {"Exact value", "قيمة مطابقة"},
        {"Unchanged", "لم تتغير"},
        {"Increased", "زادت"},
        {"Decreased", "نقصت"},
        {"Greater than", "أكبر من"},
        {"Less than", "أصغر من"},
        {"Between", "محصورة بين"},
        {"Increased by", "زادت بمقدار"},
        {"Decreased by", "نقصت بمقدار"},
        {"text", "نص"},
        {"from", "من"},
        {"value", "القيمة"},
        {"to", "إلى"},
        {"auto type", "تحديد تلقائي"},
        {"(i32 / f32 / f64)", "(i32 / f32 / f64)"},
        {"(the type above)", "(النوع المحدد أعلاه)"},
        {"Automatically learn noisy addresses on attach (off by default to keep attach instant).",
         "تعلّم العناوين المتغيرة باستمرار تلقائياً عند الإرفاق (مُعطل افتراضياً لسرعة الربط)."},
        {"Noise cleared: scans look at every address again.", "تم مسح فلتر الضوضاء: سيفحص الماسح جميع العناوين مجدداً."},
        {"Leave the value alone: values that change on their own lose points.",
         "اترك القيمة دون تغيير: العناوين التي تتغير وحدها تفقد نقاطاً."},
        {"From the game: Num0 = I'll change it, then Num- down / Num+ up / Num* changed (or Ctrl+Shift+1, then 2 / 3 / 4)",
         "من داخل اللعبة: Num0 = سأغيّرها، ثم Num- نقصت / Num+ زادت / Num* تغيرت (أو Ctrl+Shift+1 ثم 2 / 3 / 4)"},
        {"Change the value in the game, then say how it changed:", "غيّر القيمة داخل اللعبة، ثم اختر كيف تغيرت:"},
        {"The ranked candidates appear after your first change.", "ستظهر النتائج المرتبة بعد أول تغيير تقوم به."},
        {"Change the value in the target, then run a next scan (Changed / Unchanged / Increased / Decreased ...).",
         "غيّر القيمة في اللعبة ثم شغّل الفحص التالي (تغيرت / ثابتة / زادت / نقصت ...)."},
        {"Choose Trainer Target:", "اختر نوع المدرب (Trainer):"},
        {"Standalone Native Win32 GUI (.cpp)", "واجهة Win32 رسومية مستقلة (.cpp)"},
        {"Standalone Console Trainer (.cpp)", "مدرب سطر أوامر مستقل (.cpp)"},
        {"Bind entry to a code instruction AOB signature:", "ربط العنصر ببصمة تعليمة برمجية AOB:"},
        {"Entry #", "رقم العنصر"},
        {"Code Addr", "عنوان الكود"},
        {"0x... or module+offset", "0x... أو اسم_الوحدة+إزاحة"},
        {"Struct Offset", "إزاحة الهيكل"},
        {"Scan modules for AOB signature anchors and auto-repair shifted addresses after a patch.",
         "فحص الوحدات لإصلاح العناوين المتغيرة تلقائياً بعد تحديث اللعبة عبر بصمات AOB."},
        {"Run Table Lua", "تشغيل Lua للجدول"},
        {"Inspect in Lua Studio", "عرض في استوديو Lua"},
        {"After restart:", "بعد إعادة التشغيل:"},
        {"description", "وصف العنصر"},
        {"Group / Folder:", "المجموعة / المجلد:"},
        {"e.g. Player Stats", "مثال: إحصائيات اللاعب"},
        {"A static address: it already survives restarts.", "عنوان ثابت: يبقى صالحاً بعد إعادة تشغيل اللعبة."},
        {"Find pointer paths so this value is found again after the game restarts.",
         "ابحث عن مسارات المؤشرات للوصول لهذه القيمة بعد إعادة التشغيل."},
        {"The memory around it: neighbouring values of the same object.",
         "عرض الذاكرة المحيطة: القيم المجاورة لنفس الكائن."},
        {"Find what code writes to this value (hardware breakpoint, Watch tab).",
         "كشف ما يكتب في هذا العنوان (نقطة توقف عتادية)."},
        {"Open Live Oscilloscope / Waveform plot for this value.", "فتح راسم الذبذبات الحي لهذه القيمة."},
        {"Find pointer paths that lead to it (Pointer scanner tab).", "البحث عن مسارات المؤشرات التي تؤدي إليه."},
        {"Keys that work while the game is in front.", "اختصارات تعمل أثناء اللعب."},
        {"any module", "أي وحدة"},
        {"Enter the address to find pointers to.", "أدخل العنوان المراد البحث عن مؤشراته."},
        {"Pointer scan", "فحص المؤشرات"},
        {"Save PointerMap", "حفظ خريطة المؤشرات"},
        {"Compare PointerMap", "مقارنة خرائط المؤشرات"},

        // Hotkeys & Scripts & Memory & Dissect
        {"Toggle freeze", "تبديل التجميد"},
        {"Set to", "تعيين إلى"},
        {"Add to", "زيادة بمقدار"},
        {"Offset", "الإزاحة"},
        {"Bytes", "البايتات"},
        {"yellow: changed, grey: noise | Click row or [*] to inspect", "الأصفر: تغيّرت، الرمادي: ضوضاء | انقر للفحص"},
        {"Click a result's address, a smart track candidate, or View in the cheat table to see the "
         "memory around it. Values of the same object (max health, ammo, position) usually sit "
         "right next to the one you found.",
         "انقر على عنوان نتيجة أو اضغط (عرض) في الجدول لمشاهدة الذاكرة المحيطة. القيم المرتبطة بنفس الكائن (الصحة، الذخيرة، الموقع) تجاورها غالباً."},
        {"(Unable to read memory)", "(تعذر قراءة الذاكرة)"},
        {"Modify Memory", "تعديل الذاكرة"},
        {"Value / hex...", "القيمة أو بايتات hex..."},
        {"Add values to the cheat table first, then give them keys that work while the game is in "
         "front: freeze and unfreeze, set a value, or add to it.",
         "أضف قيماً إلى الجدول أولاً لتعيين أزرار اختصار سريعة لتجميدها أو تعديلها أثناء اللعب."},
        {"Click, then press the key (with Ctrl / Alt / Shift if you like). Esc cancels.",
         "انقر ثم اضغط المفتاح المطلوب (مع Ctrl / Alt / Shift). Esc للإلغاء."},
        {"They work while the game is in front: a high beep means done, a low one failed. Saved with the table.",
         "تعمل الاختصارات أثناء وجود اللعبة في المقدمة: نغمة عالية تعني النجاح والمنخفضة تعني الفشل."},
        {"Entry", "العنصر"},
        {"Hotkey", "الاختصار"},
        {"another program holds it: it won't fire", "مستخدم من برنامج آخر: قد لا يعمل"},
        {"Auto-Assembler scripts patch the game's own code (an \"infinite health\" hook, for "
         "example). Use them with offline / single-player games you run yourself; anti-cheat "
         "treats this as cheating.",
         "سكربتات Auto-Assembler تعدّل شيفرة اللعبة (مثل تثبيت الصحة). استخدمها في الألعاب الفردية/المحلية فقط؛ أنظمة الحماية ترصدها."},
        {"On", "مفعّل"},
        {"Name", "الاسم"},
        {"No scripts yet. Write one below, with [ENABLE] and [DISABLE] sections.",
         "لا توجد سكربتات بعد. اكتب واحداً بالأسفل مع قسمي [ENABLE] و [DISABLE]."},
        {"script name", "اسم السكربت"},
        {"AOB Hook Injection Template", "قالب حقن AOB Hook"},
        {"Code Cave / Alloc Variable Template", "قالب حجز متغير / Code Cave"},
        {"NOP Instruction Patch Template", "قالب تعطيل تعليمة NOP"},
        {"Hybrid {$lua} + AutoAssembler Template", "قالب هجين {$lua} + AutoAssembler"},
        {"Hook Engine (Live Code Caves & Detours)", "محرك الخطافات (Code Caves و Detours)"},
        {"Detour Jump (Target -> Dest)", "تحويل مسار (الهدف -> الوجهة)"},
        {"Target address (0x...)", "عنوان الهدف (0x...)"},
        {"Destination address (0x...)", "عنوان الوجهة (0x...)"},
        {"Payload hex bytes (e.g. 90 90)", "بايتات الحقن (مثال: 90 90)"},
        {"Install Hook", "تركيب الخطاف"},
        {"Unhook All", "إزالة جميع الخطافات"},
        {"Target", "الهدف"},
        {"Cave / Dest", "الوجهة / الحفرة"},
        {"Trampoline", "نقطة العودة"},
        {"Stolen", "المنقول"},
        {"Actions", "إجراءات"},
        {"Remove", "حذف"},
        {"Go back to the parent struct.", "العودة إلى الهيكل الأب."},
        {"0x... or a result/entry address", "0x... أو عنوان نتيجة"},
        {"bytes", "بايت"},
        {"Periodically refresh field values and highlight changes.", "تحديث قيم الحقول دورياً وإبراز التغييرات."},
        {"Multi-Struct Side-by-Side Compare (Player vs Enemies)", "مقارنة عدة هياكل جنباً إلى جنب (اللاعب مقابل الأعداء)"},
        {"Space/comma addresses (e.g. 0x10000, 0x10200, 0x10400)", "عناوين مفصولة بمسافة أو فاصلة"},
        {"Reads an object as a C++ struct: the vtable, the class name from RTTI, and each field "
         "by what it is. Click a pointer's address in the Memory tab, then paste it here.",
         "يقرأ الكائن كهيكل C++ ويعرض دالات vtable واسم الفئة من RTTI والحقول تلقائياً."},
        {"functions", "دالة"},
        {"no vtable found at this address", "لم يُعثر على vtable عند هذا العنوان"},
        {"Note", "ملاحظة"},
        {"Click to cycle type (int32 -> float -> int64 -> double -> void* -> int16 -> int8).",
         "انقر لتبديل النوع (int32 -> float -> int64 -> double -> void* -> int16 -> int8)."},
        {"name", "الاسم"},
        {"Expand/collapse child struct inline.", "توسيع أو طي الهيكل الفرعي."},
        {"Inspect ->", "فحص ->"},
        {"Dissect child object at", "تشريح الكائن الفرعي عند"},
        {"Add this field to the active Cheat Table.", "إضافة هذا الحقل إلى الجدول الحالي."},
        {"Target not attached.", "لا توجد عملية مرتبطة."},
        {"Monitoring", "مراقبة"},
        {"Current", "الحالي"},
        {"Min", "الأدنى"},
        {"Max", "الأقصى"},

        // Watch / Disasm / Radar
        {"1 byte", "1 بايت"},
        {"2 bytes", "2 بايت"},
        {"4 bytes", "4 بايت"},
        {"8 bytes", "8 بايت"},
        {"Sets a hardware breakpoint and lists the code that touches the address. Enter the "
         "address (from a result or a table entry), start the watch, change the value in the "
         "game, and the instruction that changed it shows below with its base pointer.",
         "يضع نقطة توقف عتادية ويسجل التعليمات التي تقرأ أو تكتب في العنوان. ابدأ المراقبة ثم غيّر القيمة داخل اللعبة."},
        {"Remote NCE3 Watch active (runs on host agent).", "مراقبة NCE3 البعيدة نشطة (تعمل على الخادم البعيد)."},
        {"active DR slots", "منافذ DR النشطة"},
        {"No writes yet - change the value in the game.", "لا توجد كتابات بعد - غيّر القيمة داخل اللعبة."},
        {"Start a watch to see what touches the address.", "ابدأ المراقبة لمعرفة التعليمات التي تعدّل هذا العنوان."},
        {"Instruction", "التعليمة"},
        {"Disassembly", "التفكيك"},
        {"Hits", "المرات"},
        {"Base pointer", "المؤشر الأساسي"},
        {"(static / no base)", "(ثابت / بلا مؤشر أساسي)"},
        {"Open in Disassembly view to inspect or NOP.", "فتح في المفكك لفحصها أو تعطيلها بـ NOP."},
        {"Regs", "السجلات"},
        {"Registers Inspector", "عارض سجلات المعالج"},
        {"Inspect full CPU register snapshot (RAX, RBX, RCX, RDX, etc.) at hit.", "عرض حالة جميع سجلات المعالج عند الالتقاط."},
        {"Pointer-scan the base pointer for a path that survives restarts.", "البحث عن مسار مؤشر دائم للمؤشر الأساسي."},
        {"Registers (Group A)", "السجلات (المجموعة أ)"},
        {"Registers (Group B)", "السجلات (المجموعة ب)"},
        {"Close", "إغلاق"},
        {"Interactive x86-64 Disassembler & Step Debugger: set INT 3 breakpoints, single-step instructions (F7/F8), and inspect live call stack.",
         "مفكك ومنقّح x86-64 التفاعلي: ضع نقاط توقف INT 3، وتتبّع التعليمات خطوة بخطوة (F7/F8) مع مكدس الاستدعاءات."},
        {"[DEBUGGER: IDLE]", "[المنقّح: خامل]"},
        {"PAUSED AT BREAKPOINT", "متوقف عند نقطة التوقف"},
        {"PAUSED AT STEP", "متوقف عند خطوة"},
        {"[DEBUGGER: RUNNING]", "[المنقّح: يعمل]"},
        {"BP Condition (e.g. rax == 100 && dword[rcx+8] > 0)", "شرط نقطة التوقف (مثال: rax == 100 && dword[rcx+8] > 0)"},
        {"Tracepoint (Log & Continue)", "نقطة تتبع (تسجيل ومتابعة)"},
        {"address (e.g. 0x7FF...)", "العنوان (مثال: 0x7FF...)"},
        {"+Next", "+التالي"},
        {"List", "القائمة"},
        {"CFG Graph", "مخطط CFG"},
        {"Ultimap", "Ultimap"},
        {"Pseudo-C", "كود Pseudo-C"},
        {"Causality", "التسلسل الزمني"},
        {"Micro-Emu / Taint", "المحاكي / التتبع"},
        {"Safe Copy-On-Write Micro-Emulator & Backward Taint Slicer", "المحاكي الآمن ومقتفي أصل البيانات (Taint Slice)"},
        {"Entry 0xAddr", "عنوان البداية 0xAddr"},
        {"Steps", "الخطوات"},
        {"Dry-Run Emulate", "محاكاة تجريبية"},
        {"Completed", "اكتمل"},
        {"Yes", "نعم"},
        {"No", "لا"},
        {"Backward Register Taint Slice", "تتبع أصل السجلات للخلف"},
        {"Func Entry 0x...", "بداية الدالة 0x..."},
        {"Sink 0x...", "النقطة المستهدفة 0x..."},
        {"Trace Origin", "تتبّع المصدر"},
        {"Origin Note", "ملاحظة المصدر"},
        {"Pseudo-C Decompiler (CFG -> Structured C + Struct Fields)", "محول التجميع إلى Pseudo-C (مع تحليل الهياكل)"},
        {"Optional Struct Ptr (0x...)", "مؤشر الهيكل (اختياري 0x...)"},
        {"Refresh Decompile", "تحديث التفكيك لـ C"},
        {"Copy Pseudo-C", "نسخ Pseudo-C"},
        {"Enter a function address and click Decompile to lift assembly into Pseudo-C.",
         "أدخل عنوان دالة واضغط تفكيك لتحويل الشيفرة إلى لغة Pseudo-C."},
        {"Execution Causality & Time-Travel Timeline", "الخط الزمني للتنفيذ وتتبع التغييرات"},
        {"Watch Mem Addr (0x...)", "عنوان المراقبة (0x...)"},
        {"Capture Trace", "التقاط التتبع"},
        {"Capture Watch Hits", "التقاط المراقبة"},
        {"Next >", "التالي >"},
        {"Timeline is empty. Capture debugger tracepoints or AccessWatcher hits.",
         "الخط الزمني فارغ. التقط بيانات المنقّح أو المراقبة أولاً."},
        {"Ultimap Execution Frequency Profiler", "محلل تكرار استدعاء الدوال (Ultimap)"},
        {"Module filter (optional)", "فلتر الوحدة (اختياري)"},
        {"Discover", "اكتشاف الدوال"},
        {"Arm Tracepoints", "تجهيز نقاط التتبع"},
        {"Begin Window", "بدء نافذة الفحص"},
        {"Mark Idle", "استبعاد الخامل"},
        {"Keep Executed", "إبقاء المنفّذة فقط"},
        {"Reset", "إعادة ضبط"},
        {"Active Candidates", "المرشحون النشطون"},
        {"Function", "الدالة"},
        {"Action", "الإجراء"},
        {"Enter an entry address above and click 'Build CFG' to inspect the Control-Flow Graph.",
         "أدخل عنوان البداية أعلاه واضغط «بناء CFG» لعرض مخطط التدفق."},
        {"Control-Flow Graph", "مخطط تدفق التحكم"},
        {"Basic Blocks", "كتل برمجية"},
        {"Branch Edges", "مسارات تفرع"},
        {"Reset View", "إعادة العرض"},
        {"(Middle/Right-drag to pan, Ctrl+Wheel zoom)", "(اسحب بالزر الأيمن/الأوسط للتحريك، Ctrl+العجلة للتكبير)"},
        {"Assemble inline (e.g. mov eax, #999 or nop)", "تجميع فوري (مثال: mov eax, #999 أو nop)"},
        {"Assemble", "تجميع وتطبيق"},
        {"Enter an address above or click \"Disasm\" on a hit in the Watch tab.",
         "أدخل عنواناً أعلاه أو اختر تفكيك من نتائج المراقبة."},
        {"Execute single instruction (F7), entering functions if CALL.", "تنفيذ تعليمة واحدة مع الدخول للدوال (F7)."},
        {"Execute single instruction, stepping over CALLs (F8).", "تنفيذ تعليمة واحدة وتجاوز الدوال (F8)."},
        {"Execute until current function returns.", "التنفيذ حتى العودة من الدالة الحالية."},
        {"Single-step N instructions and record registers into Execution Trace Log.",
         "تنفيذ عدة خطوات متتالية وتسجيل قيم السجلات في سجل التتبع."},
        {"Call Stack Frames", "إطارات مكدس الاستدعاء (Call Stack)"},
        {"(No stack frames recovered)", "(لم يتم استرجاع إطارات المكدس)"},
        {"Execution Trace Log", "سجل تتبع التنفيذ"},
        {"Clear Trace", "مسح السجل"},
        {"Cross-References to", "الإشارات المرجعية إلى"},
        {"Clear X-Refs", "مسح الإشارات"},
        {"Caller / From", "المستدعي / من"},
        {"Kind", "النوع"},
        {"Module / Instruction", "الوحدة / التعليمة"},
        {"Address (e.g. 0x7FF...)", "العنوان (مثال: 0x7FF...)"},
        {"Coord Snapshot", "لقطة الإحداثيات"},
        {"actors", "كائنات"},
        {"Delta", "الفرق"},
        {"Current (X, Y, Z)", "الحالي (X, Y, Z)"},
        {"Use", "استخدام"},
        {"Track", "تتبع"},
        {"Coordinates", "الإحداثيات"},
        {"-10 Z (Down)", "-10 Z (أسفل)"},
        {"+10 Z (Up)", "+10 Z (أعلى)"},
        {"Waypoint name", "اسم العلامة"},
        {"Del", "حذف"},
        {"Unreal Actors", "كائنات Unreal"},
        {"Enter a valid coordinates address above, or use Snapshot -> Filter Still/Moved.",
         "أدخل عنوان إحداثيات صحيح أعلاه، أو استخدم لقطة ثم فلترة الثابت/المتحرك."},
        {"Find X-Refs", "البحث عن الإشارات المرجعية"},

        // Speedhack, Diff, PE/ELF, Engine, MemoryMap, Lua
        {"Dilates or slows down game time progression by hooking QueryPerformanceCounter and GetTickCount64 inside the target process.",
         "يُسرّع أو يُبطّئ مرور الوقت داخل اللعبة عبر ربط دوال QueryPerformanceCounter و GetTickCount64."},
        {"Hook:", "الخطاف:"},
        {"Installed", "مثبّت"},
        {"Standby (installs on enable)", "جاهز (يُثبّت عند التفعيل)"},
        {"State:", "الحالة:"},
        {"ACTIVE", "نشط"},
        {"DISABLED / NORMAL", "معطّل / طبيعي"},
        {"Remote NCE3 Speedhack active (executes on host agent).", "تسريع NCE3 البعيد نشط (يعمل على الخادم البعيد)."},
        {"0.25x Slow", "0.25x بطيء"},
        {"1.0x Normal", "1.0x طبيعي"},
        {"2.0x Fast", "2.0x سريع"},
        {"5.0x Turbo", "5.0x فائق"},
        {"10.0x Ultra", "10.0x خارق"},
        {"Speedhack detours QueryPerformanceCounter & GetTickCount64 via code cave trampolines.",
         "يحوّل مسار دوال التوقيت QueryPerformanceCounter و GetTickCount64 عبر Code Caves."},
        {"Base time offsets are atomically synchronized on speed shifts to avoid physics jumps or game lockups.",
         "تُزامَن نقاط الزمن المرجعية لحظياً لتفادي قفزات الفيزياء أو تجمّد اللعبة."},
        {"Fully safe for single-player games, offline emulators, and replay analysis.",
         "آمن للألعاب الفردية والمحاكيات المحلية وتحليل الأداء."},
        {"Take two memory snapshots of a region (before and after a game action) to instantly pinpoint what bytes changed.",
         "التقط صورتين لنطاق ذاكرة (قبل الإجراء وبعده) لتحديد البايتات المتغيرة بدقة."},
        {"Identical! No byte differences detected between Snapshot A and B.",
         "متطابقتان! لم يتم رصد أي اختلاف بين اللقطة A واللقطة B."},
        {"Base", "الأساس"},
        {"Total", "الإجمالي"},
        {"Snapshot A (Old)", "اللقطة A (قديم)"},
        {"Snapshot B (New)", "اللقطة B (جديد)"},
        {"Hex View", "عرض سُداسي"},
        {"Add Table", "إضافة للجدول"},
        {"No active comparison. Capture Snapshot A, make changes in game, then click Snapshot B.",
         "لا توجد مقارنة نشطة. التقط اللقطة A ثم نفّذ تغييراً والتقط B."},
        {"Inspect Portable Executable (PE32/PE32+) and ELF32/ELF64 headers, sections/segments, exports/symbols, and imports.",
         "فحص ترويسات PE32/PE32+ و ELF32/ELF64 والأقسام والدوال المصدّرة والمستوردة."},
        {"Module name or 0xAddress", "اسم الوحدة أو 0xAddress"},
        {"Loaded Modules...", "الوحدات المحمّلة..."},
        {"Scan Hybrid PE+ELF", "فحص هجين PE+ELF"},
        {"Module", "الوحدة"},
        {"Format", "الصيغة"},
        {"Syms", "الرموز"},
        {"Inspect", "فحص"},
        {"Protection Inspector & Local MSF 7.00 .PDB Symbols", "فاحص الحماية ورموز .PDB المحلية"},
        {"Severity", "الخطورة"},
        {"Category", "الفئة"},
        {"Module name", "اسم الوحدة"},
        {"Optional path\\file.pdb", "مسار ملف .pdb (اختياري)"},
        {"Load .PDB", "تحميل .PDB"},
        {"Search PDB sym...", "بحث في رموز PDB..."},
        {"Find Sym", "بحث رمز"},
        {"Symbol", "الرمز"},
        {"Segments / Sections", "المقاطع / الأقسام"},
        {"Virtual Addr", "العنوان الافتراضي"},
        {"Size", "الحجم"},
        {"Flags", "الخصائص"},
        {"Dynamic Symbols", "الرموز الديناميكية"},
        {"Total Symbols", "إجمالي الرموز"},
        {"Needed Libs", "المكتبات المطلوبة"},
        {"Scope", "النطاق"},
        {"Symbol Name", "اسم الرمز"},
        {"Architecture", "المعمارية"},
        {"Subsystem", "النظام الفرعي"},
        {"Image Base", "عنوان الصورة الأساسي"},
        {"Entry Point", "نقطة الدخول"},
        {"Sections", "الأقسام"},
        {"Virtual Address", "العنوان الافتراضي"},
        {"Virtual Size", "الحجم الافتراضي"},
        {"Raw Size", "الحجم الخام"},
        {"Exports", "الصادرات"},
        {"Total Exported Functions", "إجمالي الدوال المصدّرة"},
        {"Ordinal", "الترتيب"},
        {"Address (VA)", "العنوان (VA)"},
        {"Function Name", "اسم الدالة"},
        {"Imports", "الواردات"},
        {"Total Imported Modules", "إجمالي الوحدات المستوردة"},
        {"Select a module above and click 'Analyze Module' to inspect its PE or ELF structure.",
         "اختر وحدة أعلاه ثم اضغط «تحليل الوحدة» لفحص بنيتها."},
        {"Inspect Unity (Mono / IL2CPP global-metadata.dat) classes & fields, or Unreal Engine GNames / GUObjectArray runtime structures.",
         "فحص فئات وحقول Unity (Mono / IL2CPP) أو هياكل Unreal Engine (GNames / GUObjectArray)."},
        {"Unity (Mono / IL2CPP)", "Unity (Mono / IL2CPP)"},
        {"Path to global-metadata.dat", "مسار ملف global-metadata.dat"},
        {"Filter class", "تصفية الفئات"},
        {"Parse File", "قراءة الملف"},
        {"Scan RAM Metadata", "استخراج من الذاكرة"},
        {"IL2CPP Object 0xAddr", "عنوان كائن IL2CPP"},
        {"Dissect Live Object", "تشريح كائن حي"},
        {"Unreal (GNames / GObjects / Actors)", "Unreal (GNames / GObjects / الكائنات)"},
        {"Auto-Find UE Globals", "اكتشاف مؤشرات UE تلقائياً"},
        {"Filter", "تصفية"},
        {"Dump Unreal", "استخراج بيانات Unreal"},
        {"Dump World Actors", "استخراج كائنات العالم"},
        {"Auto-Calibrate Offsets", "معايرة الإزاحات تلقائياً"},
        {"Idx", "الفهرس"},
        {"Class", "الفئة"},
        {"Position (X,Y,Z)", "الموقع (X,Y,Z)"},
        {"One-Click C++20 SDK.hpp Dumper & Godot Summary", "مولّد SDK.hpp للـ C++20 وملخص Godot"},
        {"Class filter (optional)", "فلتر الفئات (اختياري)"},
        {"Dump SDK Preview", "معاينة SDK"},
        {"Save SDK.hpp", "حفظ SDK.hpp"},
        {"Attach to a process to inspect memory regions, loaded modules, and OS threads.",
         "اربط عملية لفحص نطاقات الذاكرة والوحدات المحمّلة وخيوط النظام."},
        {"Filter module / protection...", "تصفية الوحدة أو الحماية..."},
        {"Loaded Modules", "الوحدات المحمّلة"},
        {"Module Name", "اسم الوحدة"},
        {"Base Address", "العنوان الأساسي"},
        {"Path", "المسار"},
        {"Mem", "ذاكرة"},
        {"Memory Regions", "نطاقات الذاكرة"},
        {"End", "النهاية"},
        {"Protection", "الحماية"},
        {"OS Threads", "خيوط النظام"},
        {"Thread ID (TID)", "معرف الخيط (TID)"},
        {"Owner PID", "معرف العملية (PID)"},
        {"Base Priority", "الأولوية الأساسية"},
        {"Lua 5.4 Scripting Studio & Interactive Console", "استوديو Lua 5.4 ووحدة التحكم التفاعلية"},
        {"Run custom scripts using Cheat Engine APIs: readInteger, writeInteger, autoAssemble, setSpeed, etc.",
         "شغّل سكربتات مخصصة بواجهة Cheat Engine مثل readInteger و writeInteger و setSpeed."},
        {"Template: Read HP", "قالب: قراءة الصحة"},
        {"Template: Speedhack", "قالب: تسريع اللعبة"},
        {"Template: AOBScan & Scan", "قالب: فحص AOB"},
        {"Template: BP Hook", "قالب: نقطة توقف"},
        {"Save to Table", "حفظ بالجدول"},
        {"Load from Table", "تحميل من الجدول"},
        {"Lua Script Source:", "مصدر سكربت Lua:"},
        {"Lua REPL > e.g. readInteger(0x...) or 10 + 20", "طرفية Lua > مثال: readInteger(0x...) أو 10+20"},
        {"Eval", "تنفيذ"},
        {"Live Lua watch expr (e.g. readFloat('game.exe+0x100'))", "تعبير مراقبة حي (مثال: readFloat('game.exe+0x100'))"},
        {"Expression", "التعبير"},
        {"Script Console Output:", "مخرجات وحدة التحكم:"},
        {"Lua Plugins (plugins/*.lua)", "إضافات Lua (plugins/*.lua)"},
        {"Place .lua scripts inside ./plugins/ to extend NCE.", "ضع ملفات .lua داخل مجلد ./plugins/ لتوسيع الأداة."},
        {"Status", "الحالة"},
        {"Loaded", "محمّل"},
        {"Enabled", "مفعّل"},
        {"Off", "متوقف"},
    };
    return kMap;
}

std::string translate_dynamic_ar(std::string_view vis) {
    auto starts_with = [&](std::string_view p) {
        return vis.size() >= p.size() && vis.substr(0, p.size()) == p;
    };
    auto ends_with = [&](std::string_view s) {
        return vis.size() >= s.size() && vis.substr(vis.size() - s.size()) == s;
    };

    if (starts_with("Attached: ")) {
        return std::string("مرتبط بـ: ") + std::string(vis.substr(10));
    }
    if (starts_with("Attached to ")) {
        std::string_view tail = vis.substr(12);
        if (!tail.empty() && tail.back() == '.') tail.remove_suffix(1);
        return std::string("تم الاتصال بـ ") + std::string(tail);
    }
    if (ends_with(" exited (waiting)")) {
        std::string_view name = vis.substr(0, vis.size() - 17);
        return std::string(name) + " أُغلقت (بانتظار إعادة التشغيل)";
    }
    if (starts_with("Noise: ")) {
        std::string_view body = vis.substr(7);
        if (body == "none known") return "الضوضاء: غير محددة (اختياري)";
        const size_t ig = body.find(" addresses ignored");
        if (ig != std::string_view::npos) {
            std::string out = "الضوضاء: تم تجاهل " + std::string(body.substr(0, ig)) + " عنوان";
            const size_t sk = body.find(", ", ig);
            const size_t sk_end = body.find(" skipped", ig);
            if (sk != std::string_view::npos && sk_end != std::string_view::npos && sk_end > sk + 2) {
                out += "، وتخطي " + std::string(body.substr(sk + 2, sk_end - (sk + 2)));
            }
            return out;
        }
    }
    if (const size_t pos = vis.find(" results  (click:"); pos != std::string_view::npos) {
        return std::string(vis.substr(0, pos)) +
               " نتيجة (انقر لعرض الذاكرة حولها، أو نقر مزدوج / + لإضافتها للجدول)";
    }
    if (starts_with("Keys ")) {
        return std::string("أزرار ") + std::string(vis.substr(5));
    }
    if (starts_with("Smart track (")) {
        const size_t close = vis.find("): ");
        if (close != std::string_view::npos) {
            return "تتبع ذكي (" + std::string(vis.substr(13, close - 13)) + "): " +
                   std::string(vis.substr(close + 3));
        }
    }
    if (starts_with("Attached (PID ")) {
        return std::string("مرتبط (PID ") + std::string(vis.substr(14));
    }
    if (starts_with("Kept in the library, saved by itself: ")) {
        return std::string("محفوظ تلقائياً في المكتبة: ") + std::string(vis.substr(38));
    }
    if (starts_with("Attach to a program and its table opens from the library: ")) {
        return std::string("عند ربط برنامج سيُفتح جدوله من المكتبة: ") + std::string(vis.substr(58));
    }
    if (starts_with("Installed Version: v")) {
        return std::string("الإصدار المثبّت: v") + std::string(vis.substr(20));
    }
    if (starts_with("Download ")) {
        return std::string("تنزيل ") + std::string(vis.substr(9));
    }
    if (starts_with("Downloading ")) {
        return std::string("جاري تنزيل ") + std::string(vis.substr(12));
    }
    if (starts_with("Downloaded package to ")) {
        return std::string("تم تنزيل الحزمة إلى ") + std::string(vis.substr(22));
    }
    if (starts_with("Download failed: ")) {
        return std::string("فشل التنزيل: ") + std::string(vis.substr(17));
    }
    if (starts_with("Update available: ")) {
        return std::string("يتوفر تحديث: ") + std::string(vis.substr(18));
    }
    if (starts_with("Update check failed: ")) {
        return std::string("فشل فحص التحديثات: ") + std::string(vis.substr(21));
    }
    if (starts_with("Up to date ")) {
        return std::string("محدّث ") + std::string(vis.substr(11));
    }
    if (starts_with("You are on the latest version ")) {
        return std::string("أنت على أحدث إصدار ") + std::string(vis.substr(30));
    }
    if (starts_with("Live Oscilloscope - Entry #")) {
        return std::string("راسم الذبذبات الحي - العنصر #") + std::string(vis.substr(27));
    }
    if (starts_with("Entry #")) {
        return std::string("العنصر #") + std::string(vis.substr(7));
    }
    if (starts_with("Reflected Class Layout: ")) {
        return std::string("بنية الفئة: ") + std::string(vis.substr(24));
    }
    if (starts_with("Table carries <LuaScript> (")) {
        return std::string("الجدول يتضمن <LuaScript> (") + std::string(vis.substr(27));
    }
    if (starts_with("Pointer scanner target set to ")) {
        return std::string("تم تحديد هدف فاحص المؤشرات: ") + std::string(vis.substr(30));
    }
    if (starts_with("Applied preset: ")) {
        return std::string("تم تطبيق السرعة: ") + std::string(vis.substr(16));
    }
    if (starts_with("Risk Score: ")) {
        return std::string("درجة الخطورة: ") + std::string(vis.substr(12));
    }
    if (vis == "Speedhack enabled.") return "تم تفعيل تسريع اللعبة.";
    if (vis == "Speedhack enabled successfully.") return "تم تفعيل تسريع اللعبة بنجاح.";
    if (vis == "Speedhack disabled (1.0x).") return "تم إيقاف التسريع (1.0x).";
    if (vis == "Speedhack disabled (returned to 1.0x normal time).") return "تم إيقاف التسريع والعودة للسرعة الطبيعية 1.0x.";
    if (vis == "Failed to enable speedhack (try Administrator).") return "تعذر تفعيل التسريع (جرّب التشغيل كمسؤول).";
    if (vis == "Failed to enable speedhack. Ensure Administrator privileges.") return "فشل تفعيل التسريع. تأكد من صلاحيات المسؤول.";
    if (vis == "Debugger attached.") return "تم ربط المنقّح.";
    if (vis == "Debugger attach failed.") return "فشل ربط المنقّح.";
    if (vis == "Debugger detached.") return "تم فصل المنقّح.";
    if (vis == "Stopped all watches.") return "تم إيقاف جميع المراقبات.";
    if (vis == "Diff cleared.") return "تم مسح المقارنة.";
    return std::string(vis);
}

} // namespace

void set_ui_language(UiLanguage lang) {
    g_lang = lang;
}

UiLanguage ui_language() noexcept {
    return g_lang;
}

bool is_arabic_ui() noexcept {
    return g_lang == UiLanguage::Arabic;
}

std::string shape_ui_text(const std::string& utf8) {
    if (utf8.empty()) return {};
    const auto [vis, id] = split_imgui_id(utf8);

    // Fast path: pure ASCII needs no shaping or cache lookup
    bool has_non_ascii = false;
    for (unsigned char c : vis) {
        if (c >= 0x80) { has_non_ascii = true; break; }
    }
    if (!has_non_ascii) return utf8;

    std::lock_guard<std::mutex> lock(g_cache_mutex);
    const std::string vis_key(vis);
    if (auto it = g_shape_cache.find(vis_key); it != g_shape_cache.end()) {
        if (id.empty()) return it->second;
        return it->second + std::string(id);
    }

    std::string shaped = shape_visible_part(vis);
    if (g_shape_cache.size() > 4096) g_shape_cache.clear();
    g_shape_cache.emplace(vis_key, shaped);
    if (id.empty()) return shaped;
    return shaped + std::string(id);
}

const char* tr(const char* english_text) {
    if (!english_text || !*english_text) return "";
    if (g_lang != UiLanguage::Arabic) return english_text;

    const auto [vis, id] = split_imgui_id(english_text);
    const auto& tbl = arabic_table();
    const auto it = tbl.find(vis);
    if (it == tbl.end()) return english_text;

    std::lock_guard<std::mutex> lock(g_cache_mutex);
    const std::string key(english_text);
    if (auto cit = g_tr_cache_ar.find(key); cit != g_tr_cache_ar.end()) {
        return cit->second.c_str();
    }
    std::string val = shape_visible_part(it->second);
    if (!id.empty()) val.append(id);
    auto [inserted, ok] = g_tr_cache_ar.emplace(key, std::move(val));
    (void)ok;
    return inserted->second.c_str();
}

std::string tr_dyn(const std::string& utf8_text) {
    if (g_lang == UiLanguage::Arabic) {
        const auto [vis, id] = split_imgui_id(utf8_text);
        const auto& tbl = arabic_table();
        if (auto it = tbl.find(vis); it != tbl.end()) {
            return shape_ui_text(std::string(it->second) + std::string(id));
        }
        const std::string dyn = translate_dynamic_ar(vis);
        if (dyn != vis) {
            return shape_ui_text(dyn + std::string(id));
        }
    }
    return shape_ui_text(utf8_text);
}

} // namespace nce::gui
