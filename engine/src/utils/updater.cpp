#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>
#else
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "../../include/utils/updater.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace nce::utils {

namespace {

bool is_safe_https_url(const std::string& url) {
    return url.rfind("https://", 0) == 0 && url.size() > 8 &&
           url.find('\r') == std::string::npos &&
           url.find('\n') == std::string::npos &&
           url.find('"') == std::string::npos;
}

bool icontains(const std::string& hay, const std::string& needle) {
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end(), [](char a, char b) {
               return std::tolower(static_cast<unsigned char>(a)) ==
                      std::tolower(static_cast<unsigned char>(b));
           }) != hay.end();
}

#ifdef _WIN32
std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n > 0 ? static_cast<size_t>(n) : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

bool winhttp_fetch(const std::string& url, std::string& out_body, std::string& out_err, const std::string* save_path = nullptr) {
    if (!is_safe_https_url(url)) {
        out_err = "Invalid or non-HTTPS URL.";
        return false;
    }

    const std::wstring wurl = to_wide(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2047;
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        out_err = "Failed parsing HTTPS URL.";
        return false;
    }

    HINTERNET hSess = WinHttpOpen(L"NewCheatEngine-Updater/3.0",
                                  WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) {
        out_err = "WinHttpOpen failed.";
        return false;
    }

    WinHttpSetTimeouts(hSess, 10000, 10000, 15000, 30000);
    HINTERNET hConn = WinHttpConnect(hSess, host, uc.nPort, 0);
    HINTERNET hReq = hConn ? WinHttpOpenRequest(hConn, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                                WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE)
                           : nullptr;
    if (!hReq) {
        if (hConn) WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSess);
        out_err = "Failed creating HTTPS request.";
        return false;
    }

    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));
    const wchar_t* hdrs = L"Accept: application/vnd.github+json\r\n";
    BOOL ok = WinHttpSendRequest(hReq, hdrs, static_cast<DWORD>(-1), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
              WinHttpReceiveResponse(hReq, nullptr);
    DWORD status_code = 0;
    DWORD sc_sz = sizeof(status_code);
    if (ok) {
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &sc_sz, WINHTTP_NO_HEADER_INDEX);
    }
    if (!ok || status_code < 200 || status_code >= 300) {
        out_err = !ok ? "HTTPS request failed (offline or blocked)."
                      : ("HTTP status " + std::to_string(status_code));
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSess);
        return false;
    }

    std::ofstream fout;
    if (save_path) {
        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(*save_path).parent_path(), ec);
        fout.open(*save_path, std::ios::binary | std::ios::trunc);
        if (!fout) {
            out_err = "Could not open destination file for writing: " + *save_path;
            WinHttpCloseHandle(hReq);
            WinHttpCloseHandle(hConn);
            WinHttpCloseHandle(hSess);
            return false;
        }
    }

    std::vector<char> chunk(16384);
    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
        const DWORD want = std::min<DWORD>(avail, static_cast<DWORD>(chunk.size()));
        DWORD got = 0;
        if (!WinHttpReadData(hReq, chunk.data(), want, &got) || got == 0) break;
        if (save_path) fout.write(chunk.data(), static_cast<std::streamsize>(got));
        else {
            if (out_body.size() + got > 4u * 1024u * 1024u) {
                out_err = "Response payload exceeded limit.";
                WinHttpCloseHandle(hReq);
                WinHttpCloseHandle(hConn);
                WinHttpCloseHandle(hSess);
                return false;
            }
            out_body.append(chunk.data(), got);
        }
    }
    if (save_path && !fout.good()) {
        out_err = "Failed writing downloaded bytes.";
        ok = FALSE;
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    return ok == TRUE;
}
#else
bool posix_curl_fetch(const std::string& url, std::string& out_body, std::string& out_err, const std::string* save_path = nullptr) {
    if (!is_safe_https_url(url)) {
        out_err = "Invalid or non-HTTPS URL.";
        return false;
    }
    int fds[2]{-1, -1};
    if (!save_path && pipe(fds) != 0) {
        out_err = "pipe failed.";
        return false;
    }
    pid_t pid = fork();
    if (pid < 0) {
        if (!save_path) { close(fds[0]); close(fds[1]); }
        out_err = "fork failed.";
        return false;
    }
    if (pid == 0) {
        if (save_path) {
            execlp("curl", "curl", "-fsSL", "--max-time", "30",
                   "-A", "NewCheatEngine-Updater/3.0",
                   "-o", save_path->c_str(), url.c_str(), nullptr);
        } else {
            dup2(fds[1], STDOUT_FILENO);
            close(fds[0]);
            close(fds[1]);
            execlp("curl", "curl", "-fsSL", "--max-time", "15",
                   "-A", "NewCheatEngine-Updater/3.0",
                   "-H", "Accept: application/vnd.github+json", url.c_str(), nullptr);
        }
        _exit(127);
    }
    if (!save_path) {
        close(fds[1]);
        char buf[4096];
        ssize_t n = 0;
        while ((n = read(fds[0], buf, sizeof(buf))) > 0) {
            if (out_body.size() + static_cast<size_t>(n) > 4u * 1024u * 1024u) break;
            out_body.append(buf, static_cast<size_t>(n));
        }
        close(fds[0]);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        out_err = "curl failed (exit " + std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1) + ").";
        return false;
    }
    return true;
}
#endif

} // namespace

std::array<int, 3> Updater::parse_semver(const std::string& raw, bool& out_prerelease) {
    out_prerelease = false;
    size_t i = 0;
    while (i < raw.size() && (raw[i] == 'v' || raw[i] == 'V' || std::isspace(static_cast<unsigned char>(raw[i])))) {
        ++i;
    }
    const size_t dash = raw.find('-', i);
    const std::string core = (dash == std::string::npos) ? raw.substr(i) : raw.substr(i, dash - i);
    if (dash != std::string::npos) out_prerelease = true;

    std::array<int, 3> parts{0, 0, 0};
    size_t pos = 0;
    for (int idx = 0; idx < 3 && pos < core.size(); ++idx) {
        const size_t dot = core.find('.', pos);
        const std::string seg = (dot == std::string::npos) ? core.substr(pos) : core.substr(pos, dot - pos);
        parts[static_cast<size_t>(idx)] = std::atoi(seg.c_str());
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    return parts;
}

bool Updater::is_newer_version(const std::string& candidate, const std::string& current) {
    bool cand_pre = false;
    bool cur_pre = false;
    const auto a = parse_semver(candidate, cand_pre);
    const auto b = parse_semver(current, cur_pre);
    for (size_t i = 0; i < 3; ++i) {
        if (a[i] != b[i]) return a[i] > b[i];
    }
    return cur_pre && !cand_pre;
}

UpdateInfo Updater::parse_github_release_json(
    const std::string& json_text,
    const std::string& current_version,
    bool prefer_windows)
{
    UpdateInfo info;
    info.current_version = current_version;
    try {
        const auto j = nlohmann::json::parse(json_text);
        if (!j.contains("tag_name") || !j["tag_name"].is_string()) {
            info.error = j.contains("message") && j["message"].is_string()
                ? j["message"].get<std::string>()
                : "GitHub response missing tag_name.";
            return info;
        }

        info.tag_name = j["tag_name"].get<std::string>();
        info.latest_version = (!info.tag_name.empty() && (info.tag_name[0] == 'v' || info.tag_name[0] == 'V'))
            ? info.tag_name.substr(1)
            : info.tag_name;
        if (j.contains("html_url") && j["html_url"].is_string()) {
            info.release_url = j["html_url"].get<std::string>();
        }
        if (j.contains("body") && j["body"].is_string()) {
            info.release_notes = j["body"].get<std::string>();
            if (info.release_notes.size() > 1200) {
                info.release_notes.resize(1200);
                info.release_notes += "\n...";
            }
        }

        if (j.contains("assets") && j["assets"].is_array()) {
            const std::string needle = prefer_windows ? "windows" : "linux";
            const std::string ext = prefer_windows ? ".zip" : ".tar.gz";
            for (const auto& a : j["assets"]) {
                if (!a.is_object() || !a.contains("name") || !a.contains("browser_download_url")) continue;
                const std::string aname = a["name"].get<std::string>();
                const std::string aurl = a["browser_download_url"].get<std::string>();
                if (icontains(aname, "sha256")) {
                    info.checksum_url = aurl;
                }
                if (icontains(aname, needle) || (icontains(aname, ext) && info.asset_url.empty())) {
                    info.asset_name = aname;
                    info.asset_url = aurl;
                    if (a.contains("size") && a["size"].is_number_unsigned()) {
                        info.asset_size_bytes = a["size"].get<uint64_t>();
                    }
                }
            }
        }

        info.update_available = is_newer_version(info.tag_name, current_version);
        info.ok = true;
    } catch (const std::exception& e) {
        info.error = std::string("Failed parsing update JSON: ") + e.what();
    }
    return info;
}

UpdateInfo Updater::check_for_updates(const std::string& repo, const std::string& current_version) {
    UpdateInfo info;
    info.current_version = current_version;
    const std::string api_url = "https://api.github.com/repos/" + repo + "/releases/latest";
    std::string body;
    std::string err;
#ifdef _WIN32
    const bool ok = winhttp_fetch(api_url, body, err);
#else
    const bool ok = posix_curl_fetch(api_url, body, err);
#endif
    if (!ok) {
        info.error = err;
        return info;
    }
    return parse_github_release_json(body, current_version);
}

bool Updater::download_file(const std::string& https_url, const std::string& dest_path, std::string& out_error) {
    std::string body_unused;
#ifdef _WIN32
    return winhttp_fetch(https_url, body_unused, out_error, &dest_path);
#else
    return posix_curl_fetch(https_url, body_unused, out_error, &dest_path);
#endif
}

std::string Updater::sha256_file(const std::string& file_path) {
    std::ifstream in(file_path, std::ios::binary);
    if (!in) return {};

    static constexpr uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    auto rotr = [](uint32_t x, uint32_t n) noexcept { return (x >> n) | (x << (32u - n)); };
    uint32_t state[8]{
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    auto compress = [&](const uint8_t blk[64]) {
        uint32_t w[64]{};
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(blk[i * 4]) << 24) |
                   (static_cast<uint32_t>(blk[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(blk[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(blk[i * 4 + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = h + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    };

    uint8_t buf[64]{};
    size_t blen = 0;
    uint64_t total_bits = 0;
    std::vector<uint8_t> io_buf(16384);
    while (in.good()) {
        in.read(reinterpret_cast<char*>(io_buf.data()), static_cast<std::streamsize>(io_buf.size()));
        const size_t got = static_cast<size_t>(in.gcount());
        if (got == 0) break;
        total_bits += static_cast<uint64_t>(got) * 8u;
        size_t pos = 0;
        if (blen > 0) {
            const size_t take = std::min(got, size_t{64} - blen);
            std::memcpy(buf + blen, io_buf.data(), take);
            blen += take;
            pos += take;
            if (blen == 64) { compress(buf); blen = 0; }
        }
        while (pos + 64 <= got) { compress(io_buf.data() + pos); pos += 64; }
        if (pos < got) { blen = got - pos; std::memcpy(buf, io_buf.data() + pos, blen); }
    }
    buf[blen++] = 0x80u;
    if (blen > 56) {
        while (blen < 64) buf[blen++] = 0;
        compress(buf);
        blen = 0;
    }
    while (blen < 56) buf[blen++] = 0;
    for (int s = 7; s >= 0; --s) buf[56 + static_cast<size_t>(7 - s)] = static_cast<uint8_t>((total_bits >> (s * 8)) & 0xFFu);
    compress(buf);

    std::ostringstream hex;
    for (uint32_t w : state) {
        hex << std::hex << std::nouppercase << std::setw(8) << std::setfill('0') << w;
    }
    return hex.str();
}

bool Updater::parse_checksums_txt(const std::string& txt, const std::string& asset_name, std::string& out_hex) {
    out_hex.clear();
    if (asset_name.empty()) return false;
    std::istringstream in(txt);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find(asset_name) == std::string::npos) continue;
        std::istringstream ls(line);
        std::string hash;
        if (!(ls >> hash)) continue;
        if (hash.size() == 64) {
            for (char& ch : hash) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            out_hex = std::move(hash);
            return true;
        }
    }
    return false;
}

bool Updater::verify_file_sha256(const std::string& file_path, const std::string& expected_hex) {
    std::string want = expected_hex;
    for (char& ch : want) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (want.size() != 64) return false;
    const std::string actual = sha256_file(file_path);
    return !actual.empty() && actual == want;
}

bool Updater::download_and_verify(const UpdateInfo& info, const std::string& dest_path, std::string& out_message) {
    if (info.asset_url.empty()) {
        out_message = "No platform download URL available.";
        return false;
    }
    std::string err;
    if (!download_file(info.asset_url, dest_path, err)) {
        out_message = "Download failed: " + err;
        return false;
    }
    if (!info.checksum_url.empty()) {
        std::string sums_body;
        std::string sums_err;
#ifdef _WIN32
        const bool ok_sums = winhttp_fetch(info.checksum_url, sums_body, sums_err);
#else
        const bool ok_sums = posix_curl_fetch(info.checksum_url, sums_body, sums_err);
#endif
        if (ok_sums) {
            std::string expected;
            if (parse_checksums_txt(sums_body, info.asset_name, expected)) {
                if (!verify_file_sha256(dest_path, expected)) {
                    out_message = "SHA-256 verification failed for downloaded package!";
                    return false;
                }
                out_message = "Downloaded and verified SHA-256 (" + expected.substr(0, 12) + "...) to " + dest_path;
                return true;
            }
        }
    }
    const std::string digest = sha256_file(dest_path);
    out_message = "Downloaded " + dest_path + " (SHA-256: " + digest.substr(0, 16) + "...)";
    return true;
}

bool Updater::extract_to_staging(const std::string& archive_path, const std::string& staging_dir, std::string& out_message) {
    std::error_code ec;
    const std::filesystem::path src(archive_path);
    const std::filesystem::path dst(staging_dir);
    if (!std::filesystem::exists(src, ec)) {
        out_message = "Archive not found: " + archive_path;
        return false;
    }
    std::filesystem::create_directories(dst, ec);
#ifdef _WIN32
    std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command \"Expand-Archive -LiteralPath '";
    auto esc_single = [](std::wstring s) {
        std::wstring r;
        for (wchar_t c : s) {
            if (c == L'\'') r += L"''";
            else r += c;
        }
        return r;
    };
    cmd += esc_single(src.wstring()) + L"' -DestinationPath '" + esc_single(dst.wstring()) + L"' -Force\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        out_message = "Failed starting PowerShell Expand-Archive.";
        return false;
    }
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code != 0) {
        out_message = "Archive extraction failed (exit code " + std::to_string(exit_code) + ").";
        return false;
    }
#else
    pid_t pid = fork();
    if (pid < 0) { out_message = "fork failed"; return false; }
    if (pid == 0) {
        execlp("tar", "tar", "-xzf", src.c_str(), "-C", dst.c_str(), nullptr);
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        out_message = "tar extraction failed.";
        return false;
    }
#endif
    out_message = "Staged update files into " + staging_dir;
    return true;
}

bool Updater::open_url_in_browser(const std::string& https_url) {
    if (!is_safe_https_url(https_url)) return false;
#ifdef _WIN32
    const auto res = reinterpret_cast<uintptr_t>(
        ShellExecuteA(nullptr, "open", https_url.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
    return res > 32;
#else
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        execlp("xdg-open", "xdg-open", https_url.c_str(), nullptr);
        _exit(127);
    }
    return true;
#endif
}

} // namespace nce::utils
