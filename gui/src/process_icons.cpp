#include "process_icons.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <d3d11.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <unordered_map>
#include <vector>

namespace nce::gui {

namespace {

ID3D11Device* g_icon_device = nullptr;
ID3D11ShaderResourceView* g_fallback_srv = nullptr;
std::unordered_map<std::string, ID3D11ShaderResourceView*> g_icon_cache;
int g_frame_extractions = 0;
constexpr int kMaxExtractionsPerFrame = 12;

std::string normalize_key(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n > 0 ? static_cast<size_t>(n) : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

ID3D11ShaderResourceView* upload_rgba_texture(int width, int height, const uint8_t* rgba) {
    if (!g_icon_device || width <= 0 || height <= 0 || !rgba) return nullptr;

    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = static_cast<UINT>(width);
    desc.Height = static_cast<UINT>(height);
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_IMMUTABLE;
    desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

    D3D11_SUBRESOURCE_DATA init{};
    init.pSysMem = rgba;
    init.SysMemPitch = static_cast<UINT>(width * 4);

    ID3D11Texture2D* tex = nullptr;
    if (FAILED(g_icon_device->CreateTexture2D(&desc, &init, &tex)) || !tex) return nullptr;

    D3D11_SHADER_RESOURCE_VIEW_DESC srv_desc{};
    srv_desc.Format = desc.Format;
    srv_desc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
    srv_desc.Texture2D.MipLevels = 1;

    ID3D11ShaderResourceView* srv = nullptr;
    if (FAILED(g_icon_device->CreateShaderResourceView(tex, &srv_desc, &srv))) {
        srv = nullptr;
    }
    tex->Release();
    return srv;
}

ID3D11ShaderResourceView* create_fallback_icon() {
    constexpr int W = 24;
    constexpr int H = 24;
    std::vector<uint8_t> px(W * H * 4, 0);
    auto set_px = [&](int x, int y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
        if (x < 0 || y < 0 || x >= W || y >= H) return;
        const size_t i = static_cast<size_t>((y * W + x) * 4);
        px[i + 0] = r; px[i + 1] = g; px[i + 2] = b; px[i + 3] = a;
    };
    for (int y = 2; y < H - 2; ++y) {
        for (int x = 2; x < W - 2; ++x) {
            const bool border = (x == 2 || x == W - 3 || y == 2 || y == H - 3);
            if (border) {
                set_px(x, y, 82, 118, 168, 255);
            } else if (y <= 6) {
                set_px(x, y, 52, 82, 128, 255);
            } else {
                set_px(x, y, 32, 42, 60, 255);
            }
        }
    }
    // Simple window bars inside the generic app glyph
    for (int x = 6; x < 18; ++x) set_px(x, 11, 148, 197, 255, 255);
    for (int x = 6; x < 14; ++x) set_px(x, 15, 120, 155, 200, 255);
    return upload_rgba_texture(W, H, px.data());
}

ID3D11ShaderResourceView* hicon_to_srv(HICON hicon) {
    if (!hicon || !g_icon_device) return nullptr;

    ICONINFO ii{};
    if (!GetIconInfo(hicon, &ii)) return nullptr;

    BITMAP bm{};
    HBITMAP target_bm = ii.hbmColor ? ii.hbmColor : ii.hbmMask;
    if (!target_bm || GetObjectW(target_bm, sizeof(bm), &bm) == 0) {
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        return nullptr;
    }

    const int w = bm.bmWidth;
    const int h = ii.hbmColor ? bm.bmHeight : (bm.bmHeight / 2);
    if (w <= 0 || h <= 0 || w > 256 || h > 256) {
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        return nullptr;
    }

    std::vector<uint8_t> rgba(static_cast<size_t>(w) * h * 4, 0);
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h; // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    HDC hdc = GetDC(nullptr);
    bool got_color = false;
    if (hdc && ii.hbmColor) {
        got_color = GetDIBits(hdc, ii.hbmColor, 0, static_cast<UINT>(h), rgba.data(), &bi, DIB_RGB_COLORS) != 0;
    }

    if (got_color) {
        bool has_alpha = false;
        for (size_t i = 3; i < rgba.size(); i += 4) {
            if (rgba[i] != 0) {
                has_alpha = true;
                break;
            }
        }
        if (!has_alpha && ii.hbmMask && hdc) {
            std::vector<uint8_t> mask(static_cast<size_t>(w) * h * 4, 0);
            if (GetDIBits(hdc, ii.hbmMask, 0, static_cast<UINT>(h), mask.data(), &bi, DIB_RGB_COLORS)) {
                for (size_t i = 0; i < rgba.size(); i += 4) {
                    rgba[i + 3] = (mask[i] == 0) ? 255 : 0;
                }
            } else {
                for (size_t i = 3; i < rgba.size(); i += 4) rgba[i] = 255;
            }
        }
        // Convert BGRA -> RGBA
        for (size_t i = 0; i < rgba.size(); i += 4) {
            std::swap(rgba[i + 0], rgba[i + 2]);
        }
    }

    if (hdc) ReleaseDC(nullptr, hdc);
    if (ii.hbmColor) DeleteObject(ii.hbmColor);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);

    return got_color ? upload_rgba_texture(w, h, rgba.data()) : nullptr;
}

} // namespace

void init_process_icons(void* graphics_device) {
    shutdown_process_icons();
    g_icon_device = static_cast<ID3D11Device*>(graphics_device);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    g_fallback_srv = create_fallback_icon();
}

void shutdown_process_icons() {
    for (auto& [k, srv] : g_icon_cache) {
        if (srv && srv != g_fallback_srv) srv->Release();
    }
    g_icon_cache.clear();
    if (g_fallback_srv) {
        g_fallback_srv->Release();
        g_fallback_srv = nullptr;
    }
    g_icon_device = nullptr;
}

void begin_process_icon_frame() {
    g_frame_extractions = 0;
}

ImTextureID get_process_icon(const std::string& exe_path) {
    if (!g_icon_device) return 0;
    if (exe_path.empty()) return static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(g_fallback_srv));

    const std::string key = normalize_key(exe_path);
    if (auto it = g_icon_cache.find(key); it != g_icon_cache.end()) {
        ID3D11ShaderResourceView* srv = it->second ? it->second : g_fallback_srv;
        return static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(srv));
    }
    if (g_frame_extractions >= kMaxExtractionsPerFrame) {
        return static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(g_fallback_srv));
    }
    ++g_frame_extractions;

    SHFILEINFOW shfi{};
    const std::wstring wpath = utf8_to_wide(exe_path);
    ID3D11ShaderResourceView* srv = nullptr;
    if (SHGetFileInfoW(wpath.c_str(), 0, &shfi, sizeof(shfi), SHGFI_ICON | SHGFI_LARGEICON) && shfi.hIcon) {
        srv = hicon_to_srv(shfi.hIcon);
        DestroyIcon(shfi.hIcon);
    }
    g_icon_cache.emplace(key, srv);
    ID3D11ShaderResourceView* out = srv ? srv : g_fallback_srv;
    return static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(out));
}

} // namespace nce::gui

#else

namespace nce::gui {

void init_process_icons(void*) {}
void shutdown_process_icons() {}
void begin_process_icon_frame() {}
ImTextureID get_process_icon(const std::string&) { return 0; }

} // namespace nce::gui

#endif
