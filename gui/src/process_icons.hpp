#pragma once

#include "imgui.h"
#include <string>

namespace nce::gui {

// Initializes the process executable icon cache (expects ID3D11Device* on Windows, nullptr elsewhere).
void init_process_icons(void* graphics_device);
void shutdown_process_icons();

// Resets the per-frame Shell extraction budget so opening a large process list never stalls the UI.
void begin_process_icon_frame();

// Returns a cached ImTextureID for the given executable path, or a clean fallback generic app icon.
// May return nullptr on platforms without a texture backend initialized.
ImTextureID get_process_icon(const std::string& exe_path);

} // namespace nce::gui
