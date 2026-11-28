#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace nce::utils {

inline constexpr const char* kNceVersion = "3.0.0";
inline constexpr const char* kDefaultUpdateRepo = "AshrafCode519/New-Cheat-Engine";

struct UpdateInfo {
    bool ok{false};
    bool update_available{false};
    std::string current_version{kNceVersion};
    std::string latest_version;
    std::string tag_name;
    std::string release_url;
    std::string asset_name;
    std::string asset_url;
    std::string checksum_url;
    uint64_t asset_size_bytes{0};
    std::string release_notes;
    std::string error;
};

// Queries GitHub Releases for newer NCE versions, parses semantic versions, verifies SHA-256, and stages updates.
class Updater {
public:
    [[nodiscard]] static std::array<int, 3> parse_semver(const std::string& raw, bool& out_prerelease);
    [[nodiscard]] static bool is_newer_version(
        const std::string& candidate,
        const std::string& current = kNceVersion);

    [[nodiscard]] static UpdateInfo parse_github_release_json(
        const std::string& json_text,
        const std::string& current_version = kNceVersion,
        bool prefer_windows =
#ifdef _WIN32
            true
#else
            false
#endif
    );

    [[nodiscard]] static UpdateInfo check_for_updates(
        const std::string& repo = kDefaultUpdateRepo,
        const std::string& current_version = kNceVersion);

    static bool download_file(
        const std::string& https_url,
        const std::string& dest_path,
        std::string& out_error);

    [[nodiscard]] static std::string sha256_file(const std::string& file_path);
    [[nodiscard]] static bool parse_checksums_txt(
        const std::string& txt,
        const std::string& asset_name,
        std::string& out_hex);
    [[nodiscard]] static bool verify_file_sha256(
        const std::string& file_path,
        const std::string& expected_hex);

    static bool download_and_verify(
        const UpdateInfo& info,
        const std::string& dest_path,
        std::string& out_message);

    static bool extract_to_staging(
        const std::string& archive_path,
        const std::string& staging_dir,
        std::string& out_message);

    static bool open_url_in_browser(const std::string& https_url);
};

} // namespace nce::utils
