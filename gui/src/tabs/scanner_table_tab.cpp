#include "../app_state.hpp"

namespace nce::gui {

void draw_process_bar(App& app) {
    if (app.processes.empty()) refresh_processes(app);
    const ImGuiStyle& style = ImGui::GetStyle();
    const float icon_sz = std::max(16.0f, std::round(ImGui::GetFontSize() * 1.1f));

    ImGui::BeginDisabled(job_running(app));
    if (ImGui::Button(tr("Refresh###proc_refresh"))) refresh_processes(app);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em(10.5f));
    ImGui::InputTextWithHint("##filter", tr("Filter processes..."), &app.process_filter);
    ImGui::SameLine();

    const bool has_sel = app.selected_process >= 0 && app.selected_process < static_cast<int>(app.processes.size());
    if (has_sel) {
        if (ImTextureID sel_tex = get_process_icon(app.processes[app.selected_process].exe_path)) {
            const float pad_y = std::max(0.0f, (ImGui::GetFrameHeight() - icon_sz) * 0.5f);
            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + pad_y);
            ImGui::Image(sel_tex, ImVec2(icon_sz, icon_sz));
            ImGui::SameLine(0.0f, style.ItemInnerSpacing.x);
            ImGui::SetCursorPosY(ImGui::GetCursorPosY() - pad_y);
        }
    }

    const std::string preview = has_sel
        ? app.processes[app.selected_process].name + " (" + std::to_string(app.processes[app.selected_process].pid) + ")"
        : std::string(tr("Select a process..."));
    const char* attach_lbl = tr("Attach###proc_attach");
    const char* auto_lbl = tr("Auto re-attach###proc_auto");
    const float attach_w = ImGui::CalcTextSize(attach_lbl, nullptr, true).x + style.FramePadding.x * 2.0f;
    const float auto_w = ImGui::GetFrameHeight() + style.ItemInnerSpacing.x +
                         ImGui::CalcTextSize(auto_lbl, nullptr, true).x;
    const float combo_w = std::max(em(14.0f),
        ImGui::GetContentRegionAvail().x - attach_w - auto_w - style.ItemSpacing.x * 2.0f);

    ImGui::SetNextItemWidth(combo_w);
    ImGui::SetNextWindowSizeConstraints(ImVec2(std::max(combo_w, em(26.0f)), 0.0f),
                                        ImVec2(em(44.0f), em(24.0f)));
    if (ImGui::BeginCombo("##process", preview.c_str(), ImGuiComboFlags_HeightLarge)) {
        std::string filter = app.process_filter;
        for (char& ch : filter) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));

        std::vector<int> filtered;
        filtered.reserve(app.processes.size());
        for (int i = 0; i < static_cast<int>(app.processes.size()); ++i) {
            if (!filter.empty()) {
                std::string name = app.processes[i].name;
                for (char& ch : name) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (name.find(filter) == std::string::npos) continue;
            }
            filtered.push_back(i);
        }

        const float row_h = std::max(ImGui::GetTextLineHeightWithSpacing() + 4.0f, icon_sz + 6.0f);
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(filtered.size()), row_h);
        int attach_idx = -1;
        while (clipper.Step()) {
            for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r) {
                const int idx = filtered[static_cast<size_t>(r)];
                const auto& proc = app.processes[static_cast<size_t>(idx)];
                const bool is_sel = (idx == app.selected_process);
                ImGui::PushID(static_cast<int>(proc.pid));
                if (ImGui::Selectable("##proc_row", is_sel, ImGuiSelectableFlags_AllowDoubleClick, ImVec2(0.0f, row_h))) {
                    app.selected_process = idx;
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                        attach_idx = idx;
                        ImGui::CloseCurrentPopup();
                    }
                }
                const ImVec2 p0 = ImGui::GetItemRectMin();
                const ImVec2 p1 = ImGui::GetItemRectMax();
                ImDrawList* dl = ImGui::GetWindowDrawList();
                float text_x = p0.x + 6.0f;
                if (ImTextureID tex = get_process_icon(proc.exe_path)) {
                    const float iy = p0.y + (row_h - icon_sz) * 0.5f;
                    dl->AddImage(tex, ImVec2(text_x, iy), ImVec2(text_x + icon_sz, iy + icon_sz));
                    text_x += icon_sz + 8.0f;
                }
                const float ty = p0.y + (row_h - ImGui::GetTextLineHeight()) * 0.5f;
                const std::string pid_txt = "(" + std::to_string(proc.pid) + ")";
                const float pid_w = ImGui::CalcTextSize(pid_txt.c_str()).x;
                const ImU32 name_col = ImGui::GetColorU32(ImGuiCol_Text);
                const ImU32 pid_col = ImGui::GetColorU32(ImGuiCol_TextDisabled);
                dl->AddText(ImVec2(text_x, ty), name_col, proc.name.c_str());
                if (p1.x - pid_w - 8.0f > text_x + 20.0f) {
                    dl->AddText(ImVec2(p1.x - pid_w - 8.0f, ty), pid_col, pid_txt.c_str());
                }
                if (ImGui::IsItemHovered() && !proc.exe_path.empty()) {
                    ImGui::SetTooltip("%s\nPID: %u\n%s", proc.exe_path.c_str(), proc.pid, tr("double-click to attach"));
                }
                ImGui::PopID();
            }
        }
        ImGui::EndCombo();
        if (attach_idx >= 0) attach(app, app.processes[static_cast<size_t>(attach_idx)]);
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(app.selected_process < 0);
    push_primary_button();
    if (ImGui::Button(attach_lbl)) attach(app, app.processes[app.selected_process]);
    pop_primary_button();
    ImGui::EndDisabled();
    ImGui::EndDisabled();

    ImGui::SameLine();
    ImGui::Checkbox(auto_lbl, &app.auto_reattach);
}

void draw_scan_controls(App& app) {
    const ImGuiStyle& style = ImGui::GetStyle();
    const char* first_lbl = tr("First Scan###scan_first");
    const char* next_lbl = tr("Next Scan###scan_next");
    const float button_width = std::max(ImGui::CalcTextSize(first_lbl, nullptr, true).x,
                                        ImGui::CalcTextSize(next_lbl, nullptr, true).x) +
                               style.FramePadding.x * 2.0f;
    const float before_button = -(button_width + style.ItemSpacing.x);

    ImGui::BeginDisabled(!is_attached(app) || job_running(app) || app.track_stage != App::TrackStage::Off);

    // Row 1: Type + Float mode (never clipped)
    ImGui::SetNextItemWidth(em(6.0f));
    ImGui::Combo(tr("Type###scan_type"), &app.type_index, kTypeNames, IM_ARRAYSIZE(kTypeNames));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em(7.5f));
    const char* float_items[] = {tr(kFloatModes[0]), tr(kFloatModes[1]), tr(kFloatModes[2])};
    ImGui::Combo(tr("Floats###scan_floats"), &app.float_mode, float_items, IM_ARRAYSIZE(float_items));

    // Row 2: Scan modifiers
    const bool numeric = is_numeric(type_at(app.type_index));
    if (numeric) {
        ImGui::Checkbox(tr("Unknown value###scan_unknown"), &app.unknown_value);
        if (!app.unknown_value) {
            ImGui::SameLine();
            ImGui::Checkbox(tr("XOR###scan_xor"), &app.scan_xor_mode);
            if (app.scan_xor_mode) {
                ImGui::SameLine();
                ImGui::SetNextItemWidth(-FLT_MIN);
                ImGui::InputTextWithHint("##xor_key", tr("key (0x.. or auto)"), &app.scan_xor_key);
            }
        }
    }

    // Row 3: First Scan value & button
    if (!(numeric && app.unknown_value)) {
        const char* hint = numeric ? tr("Enter value...")
                                   : (type_at(app.type_index) == scanner::DataType::AOB ? "48 8B ? ? 89" : tr("text"));
        ImGui::SetNextItemWidth(before_button);
        const bool enter_first = ImGui::InputTextWithHint("##first_value", hint, &app.first_value, ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        push_primary_button();
        if (ImGui::Button(first_lbl, ImVec2(button_width, 0)) || enter_first) first_scan(app);
        pop_primary_button();
    } else {
        push_primary_button();
        if (ImGui::Button(tr("First Scan (Snapshot)###scan_snap"), ImVec2(-FLT_MIN, 0))) first_scan(app);
        pop_primary_button();
    }

    // Row 4: Next Scan condition, value(s), Next Scan & Undo
    const auto& cond_defs = session::ScanSession::next_conditions();
    std::vector<const char*> translated_conds;
    translated_conds.reserve(cond_defs.size());
    for (const auto& c : cond_defs) translated_conds.push_back(tr(c.label));
    ImGui::SetNextItemWidth(em(8.5f));
    ImGui::Combo("##next_condition", &app.next_index, translated_conds.data(), static_cast<int>(translated_conds.size()));
    const int value_count = cond_defs[app.next_index].value_count;
    const char* undo_lbl = tr("Undo###scan_undo");
    const float undo_width = ImGui::CalcTextSize(undo_lbl, nullptr, true).x + style.FramePadding.x * 2.0f + style.ItemSpacing.x;
    if (value_count >= 1) {
        ImGui::SameLine();
        const float space = std::max(em(4.0f), ImGui::GetContentRegionAvail().x + before_button - undo_width);
        ImGui::SetNextItemWidth(value_count == 2 ? (space - style.ItemSpacing.x) * 0.5f : space);
        ImGui::InputTextWithHint("##next_value1", value_count == 2 ? tr("from") : tr("value"), &app.next_value1);
    }
    if (value_count >= 2) {
        ImGui::SameLine();
        ImGui::SetNextItemWidth(std::max(em(4.0f), ImGui::GetContentRegionAvail().x + before_button - undo_width));
        ImGui::InputTextWithHint("##next_value2", tr("to"), &app.next_value2);
    }
    ImGui::SameLine();
    if (ImGui::Button(next_lbl, ImVec2(button_width, 0))) next_scan(app);
    ImGui::SameLine();
    ImGui::BeginDisabled(job_running(app) || !app.session.scans().can_undo());
    if (ImGui::Button(undo_lbl)) undo(app);
    ImGui::EndDisabled();
    ImGui::EndDisabled();

    // Row 5: Noise filter bar (opt-in + cancellable so attaching stays instant!)
    ImGui::AlignTextToFramePadding();
    const std::string noise_txt = tr_dyn("Noise: " + app.session.describe_noise());
    ImGui::TextDisabled("%s", noise_txt.c_str());
    if (app.noise_learning) {
        ImGui::SameLine();
        push_danger_button();
        if (ImGui::SmallButton(tr("Stop###noise_stop"))) app.noise_stop = true;
        pop_danger_button();
    } else {
        ImGui::BeginDisabled(!is_attached(app) || job_running(app) || app.track_stage != App::TrackStage::Off);
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Learn Noise###noise_learn"))) learn_noise(app);
        ImGui::SameLine();
        ImGui::BeginDisabled(!app.session.noise());
        if (ImGui::SmallButton(tr("Clear###noise_clear"))) {
            app.session.set_noise(nullptr);
            app.status = "Noise cleared: scans look at every address again.";
        }
        ImGui::EndDisabled();
        ImGui::EndDisabled();
    }
    ImGui::SameLine();
    ImGui::Checkbox(tr("Auto on attach###noise_auto"), &app.auto_learn_noise);
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("%s", tr("Automatically learn noisy addresses on attach (off by default to keep attach instant)."));
    }
}

void draw_tracking(App& app) {
    using Stage = App::TrackStage;
    using Kind = scanner::Expectation::Kind;

    if (app.track_stage == Stage::Off) {
        const bool can_track = app.track_auto_type || is_numeric(type_at(app.type_index));
        ImGui::BeginDisabled(!is_attached(app) || job_running(app) || !can_track);
        if (ImGui::Button(tr("Smart track###track_start"))) start_tracking(app);
        ImGui::EndDisabled();
        ImGui::SameLine();
        ImGui::Checkbox(tr("Auto type###track_auto"), &app.track_auto_type);
        ImGui::SameLine();
        ImGui::TextDisabled("%s", tr(app.track_auto_type ? "(i32 / f32 / f64)" : "(the type above)"));
        return;
    }

    const std::string tracked = app.tracker->types().size() > 1 ? tr("auto type")
                                                                 : utils::format_data_type(app.tracker->types().front());
    const std::string track_hdr = tr_dyn("Smart track (" + tracked + "): " + app.track_summary);
    ImGui::TextUnformatted(track_hdr.c_str());
    ImGui::SameLine();
    if (ImGui::SmallButton(tr("Stop###track_stop"))) app.track_stop_requested = true; // applied when no job is running

    if (app.track_stage == Stage::Quiet) {
        ImGui::TextWrapped("%s", tr("Leave the value alone: values that change on their own lose points."));
        ImGui::TextDisabled("%s", tr("From the game: Num0 = I'll change it, then Num- down / Num+ up / Num* changed (or Ctrl+Shift+1, then 2 / 3 / 4)"));
        // A watch job may still be running; it finishes and no new one starts
        if (ImGui::Button(tr("I'll change it now###track_chg_now"))) app.track_stage = Stage::Changing;
    } else {
        ImGui::TextWrapped("%s", tr("Change the value in the game, then say how it changed:"));
        ImGui::BeginDisabled(job_running(app));
        if (ImGui::Button(tr("Went up###track_up"))) track_event(app, {Kind::Increased});
        ImGui::SameLine();
        if (ImGui::Button(tr("Went down###track_down"))) track_event(app, {Kind::Decreased});
        ImGui::SameLine();
        if (ImGui::Button(tr("Changed###track_changed"))) track_event(app, {Kind::Changed});
        ImGui::SameLine();
        ImGui::SetNextItemWidth(em(6));
        ImGui::InputTextWithHint("##track_value", tr("new value"), &app.track_value);
        ImGui::SameLine();
        if (ImGui::Button(tr("It's now###track_exact"))) {
            const auto mode = static_cast<scanner::FloatMatchMode>(app.float_mode);
            if (auto expected = scanner::parse_expectation(app.track_value, mode)) {
                track_event(app, *expected);
            } else {
                app.status = "'" + app.track_value + "' is not a number.";
            }
        }
        ImGui::EndDisabled();
    }

    if (app.track_events == 0) {
        ImGui::TextDisabled("%s", tr("The ranked candidates appear after your first change."));
        return;
    }
    if (app.track_best.empty()) return;
    const ImGuiTableFlags flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_Resizable;
    if (!ImGui::BeginTable("track_best", 6, flags, ImVec2(0, ImGui::GetContentRegionAvail().y))) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn(tr("Address"), ImGuiTableColumnFlags_WidthFixed, em(10.5f));
    ImGui::TableSetupColumn(tr("Type"), ImGuiTableColumnFlags_WidthFixed, em(2.6f));
    ImGui::TableSetupColumn(tr("Value"), ImGuiTableColumnFlags_WidthFixed, em(6));
    ImGui::TableSetupColumn(tr("Score"), ImGuiTableColumnFlags_WidthFixed, em(3));
    ImGui::TableSetupColumn(tr("Why"));
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, em(1.8f));
    ImGui::TableHeadersRow();

    std::optional<size_t> add_row;
    std::optional<size_t> view_row;
    for (size_t i = 0; i < app.track_best.size(); ++i) {
        const auto& c = app.track_best[i];
        ImGui::TableNextRow();
        ImGui::PushID(static_cast<int>(i));
        ImGui::TableNextColumn();
        if (ImGui::Selectable(utils::format_address(c.address).c_str())) view_row = i; // the memory around it
        ImGui::TableNextColumn();
        ImGui::TextUnformatted(utils::format_data_type(c.value.type).c_str());
        ImGui::TableNextColumn();
        ImGui::TextUnformatted(c.value.to_string().c_str());
        ImGui::TableNextColumn();
        ImGui::Text("%d", c.score);
        ImGui::TableNextColumn();
        ImGui::TextUnformatted(c.reason.c_str());
        ImGui::TableNextColumn();
        if (ImGui::SmallButton("+")) add_row = i;
        ImGui::PopID();
    }
    ImGui::EndTable();

    if (add_row) {
        const auto& c = app.track_best[*add_row];
        show(app, app.session.table().add_address(c.address, c.value.type, ""));
    }
    if (view_row) open_memory(app, app.track_best[*view_row].address);
}

void draw_results(App& app) {
    if (app.track_stage != App::TrackStage::Off) return; // the smart track panel shows the candidates
    if (job_running(app)) {
        const std::string busy_lbl = tr_dyn(app.job_label);
        ImGui::Text("%s ... %.1f s", busy_lbl.c_str(), elapsed_ms(app.job_start) / 1000.0);
        return;
    }
    const auto& scans = app.session.scans();
    if (scans.state().snapshot) {
        const std::string snap_txt = tr_dyn(scans.describe()) + "\n" +
            tr("Change the value in the target, then run a next scan (Changed / Unchanged / Increased / Decreased ...).");
        ImGui::TextWrapped("%s", snap_txt.c_str());
        return;
    }

    const auto& results = scans.state().results;
    const std::string res_hdr = tr_dyn(std::to_string(results.count()) +
        " results  (click: the memory around it, double-click or +: add to the cheat table)");
    ImGui::TextWrapped("%s", res_hdr.c_str());

    const ImGuiTableFlags flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_Resizable;
    if (!ImGui::BeginTable("results", 4, flags, ImVec2(0, ImGui::GetContentRegionAvail().y))) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn(tr("Address"), ImGuiTableColumnFlags_WidthFixed, em(10.5f));
    ImGui::TableSetupColumn(tr("Value"));
    ImGui::TableSetupColumn(tr("Previous"));
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, em(1.8f));
    ImGui::TableHeadersRow();

    const auto now = std::chrono::steady_clock::now();
    const bool refresh_live = (now - app.value_cache.refreshed_at) >= std::chrono::milliseconds(150);
    if (refresh_live) {
        app.value_cache.result_live.clear();
        app.value_cache.refreshed_at = now;
    }

    std::optional<size_t> add_row;
    std::optional<size_t> view_row;
    std::vector<uint8_t> live(results.value_size());
    ImGuiListClipper clipper; // only the visible rows are drawn (and read from the target)
    clipper.Begin(static_cast<int>(results.count()));
    while (clipper.Step()) {
        for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            const auto i = static_cast<size_t>(row);
            const uintptr_t row_addr = results.address(i);
            ImGui::TableNextRow();
            ImGui::PushID(row);

            ImGui::TableNextColumn();
            if (g_mono_font) ImGui::PushFont(g_mono_font);
            const std::string address = utils::format_address(row_addr);
            if (ImGui::Selectable(address.c_str(), false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) add_row = i;
                else view_row = i;
            }

            ImGui::TableNextColumn();
            std::string current = "??";
            auto cached_it = app.value_cache.result_live.find(row_addr);
            if (cached_it != app.value_cache.result_live.end()) {
                current = cached_it->second;
            } else if (!live.empty() && app.session.process().read_raw(row_addr, live.data(), live.size())) {
                if (auto v = scanner::value_from_bytes(results.type(), live.data(), live.size())) current = v->to_string();
                app.value_cache.result_live.emplace(row_addr, current);
            }
            ImGui::TextUnformatted(current.c_str());

            ImGui::TableNextColumn();
            if (auto prev = scanner::value_from_bytes(results.type(), results.previous_bytes(i), results.value_size())) {
                ImGui::TextUnformatted(prev->to_string().c_str());
            }
            if (g_mono_font) ImGui::PopFont();

            ImGui::TableNextColumn();
            if (ImGui::SmallButton("+")) add_row = i;
            ImGui::PopID();
        }
    }
    ImGui::EndTable();

    if (add_row) add_result_to_table(app, *add_row);
    if (view_row) open_memory(app, results.address(*view_row));
}

// A click in the table, applied once the table lock is released (the operations take the lock themselves)
struct TableAction {
    enum class Kind { None, Freeze, Unfreeze, Write, Remove, Keep, View, Keys, Writes, Plot } kind = Kind::None;
    size_t row = 0;
    std::string value;    // Write
    uintptr_t address{0}; // View: where the entry leads now
};

void apply_table_action(App& app, const TableAction& action) {
    using Kind = TableAction::Kind;
    auto& keeper = app.session.table();
    switch (action.kind) {
        case Kind::None: break;
        case Kind::Freeze: show(app, keeper.freeze(action.row, std::nullopt)); invalidate_value_cache(app); break; // at its current value
        case Kind::Unfreeze: show(app, keeper.unfreeze(action.row)); break;
        case Kind::Write: show(app, keeper.set_value(action.row, action.value)); invalidate_value_cache(app); break;
        case Kind::Remove:
            show(app, keeper.remove(action.row));
            invalidate_value_cache(app);
            if (action.row < app.edit_buffers.size()) {
                app.edit_buffers.erase(app.edit_buffers.begin() + static_cast<std::ptrdiff_t>(action.row));
            }
            app.editing_row = -1;
            break;
        case Kind::Keep: make_entry_permanent(app, action.row); break;
        case Kind::View:
            if (action.address) open_memory(app, action.address);
            else app.status = "This entry doesn't lead to an address in the target now.";
            break;
        case Kind::Keys:
            app.hotkey_row = static_cast<int>(action.row);
            app.select_tab = Tab::Hotkeys;
            break;
        case Kind::Writes:
            if (action.address) {
                app.watch_input = utils::format_address(action.address);
                app.select_tab = Tab::Watch;
                app.watch_note = "Press \"Find writes\", then change the value in the game.";
            } else {
                app.status = "This entry doesn't lead to an address in the target now.";
            }
            break;
        case Kind::Plot:
            app.plot_entry_index = static_cast<int>(action.row);
            app.plot_count = 0;
            app.plot_head = 0;
            app.plot_min = 0.0f;
            app.plot_max = 100.0f;
            break;
    }
}

TableAction draw_table_rows(App& app, table::CheatTable& t, const std::vector<hal::ModuleInfo>& modules);

void draw_cheat_table(App& app) {
    auto& keeper = app.session.table();
    const ImGuiStyle& style = ImGui::GetStyle();
    const char* save_lbl = tr("Save###tbl_save");
    const char* load_lbl = tr("Load###tbl_load");
    const char* ct_lbl = tr("Export .CT###tbl_ct");
    const float save_w = ImGui::CalcTextSize(save_lbl, nullptr, true).x + style.FramePadding.x * 2.0f;
    const float load_w = ImGui::CalcTextSize(load_lbl, nullptr, true).x + style.FramePadding.x * 2.0f;
    const float ct_w = ImGui::CalcTextSize(ct_lbl, nullptr, true).x + style.FramePadding.x * 2.0f;
    const float row1_btns = save_w + load_w + ct_w + style.ItemSpacing.x * 3.0f;

    ImGui::SetNextItemWidth(std::max(em(10.0f), ImGui::GetContentRegionAvail().x - row1_btns));
    ImGui::InputTextWithHint("##table_path", "table.json or table.ct", &app.table_path);
    ImGui::SameLine();
    if (ImGui::Button(save_lbl)) show(app, keeper.save(app.table_path));
    ImGui::SameLine();
    if (ImGui::Button(load_lbl)) {
        std::vector<session::TableKeeper::ReconcileLine> reconciled;
        const auto loaded = keeper.load(app.table_path, &reconciled);
        show(app, loaded);
        if (loaded.ok) {
            app.editing_row = -1;
            invalidate_value_cache(app);
            app.table_note = describe_reconciled(reconciled);
            if (const std::string tbl_lua = keeper.lua_script(); !tbl_lua.empty()) {
                app.lua_script = tbl_lua;
            }
        }
    }
    ImGui::SameLine();
    if (ImGui::Button(ct_lbl)) {
        std::string ct_path = app.table_path.empty() ? "table.ct" : app.table_path;
        if (ct_path.size() < 3 || (ct_path.compare(ct_path.size() - 3, 3, ".ct") != 0 && ct_path.compare(ct_path.size() - 3, 3, ".CT") != 0)) {
            ct_path += ".ct";
        }
        show(app, keeper.save(ct_path));
    }

    if (ImGui::Button(tr("Export Trainer###tbl_trainer"))) {
        ImGui::OpenPopup("ExportTrainerPopup");
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(!is_attached(app));
    if (ImGui::Button(tr("Migrate Sigs###tbl_migrate"))) {
        const auto rep = app.session.migrate_table_signatures();
        app.status = "Signature migration: anchored=" + std::to_string(rep.total_anchored) +
                     " updated=" + std::to_string(rep.updated) +
                     " verified=" + std::to_string(rep.verified) +
                     " failed=" + std::to_string(rep.failed);
    }
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        ImGui::SetTooltip("%s", tr("Scan modules for AOB signature anchors and auto-repair shifted addresses after a patch."));
    }
    ImGui::SameLine();
    if (ImGui::Button(tr("Anchor AOB###tbl_anchor"))) {
        app.anchor_row = std::max(0, app.anchor_row);
        app.anchor_error.clear();
        ImGui::OpenPopup("AnchorSigPopup");
    }
    ImGui::EndDisabled();
    if (ImGui::BeginPopup("AnchorSigPopup")) {
        ImGui::TextUnformatted(tr("Bind entry to a code instruction AOB signature:"));
        ImGui::InputInt(tr("Entry #"), &app.anchor_row);
        ImGui::InputTextWithHint(tr("Code Addr"), tr("0x... or module+offset"), &app.anchor_code_addr);
        ImGui::InputInt(tr("Struct Offset"), &app.anchor_struct_offset);
        if (!app.anchor_error.empty()) {
            ImGui::TextColored(ImVec4(1.0f, 0.45f, 0.45f, 1.0f), "%s", tr_dyn(app.anchor_error).c_str());
        }
        if (ImGui::Button(tr("Create Anchor###tbl_create_anchor"))) {
            const uintptr_t ca = utils::parse_address(app.anchor_code_addr);
            if (app.anchor_row >= 0 && ca != 0) {
                const auto out = app.session.anchor_entry_signature(
                    static_cast<size_t>(app.anchor_row), ca, app.anchor_struct_offset);
                show(app, out);
                if (out.ok) {
                    app.anchor_error.clear();
                    ImGui::CloseCurrentPopup();
                } else {
                    app.anchor_error = out.message;
                }
            } else {
                app.anchor_error = "Provide a valid entry index and instruction address.";
            }
        }
        ImGui::EndPopup();
    }
    if (const std::string tbl_lua = keeper.lua_script(); !tbl_lua.empty()) {
        const std::string lua_note = tr_dyn("Table carries <LuaScript> (" + std::to_string(tbl_lua.size()) + " B).");
        ImGui::TextColored(ImVec4(1.0f, 0.85f, 0.35f, 1.0f), "%s", lua_note.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Run Table Lua###tbl_lua_run"))) {
            show(app, app.session.run_table_lua_script());
        }
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Inspect in Lua Studio###tbl_lua_edit"))) {
            app.lua_script = tbl_lua;
            app.select_tab = Tab::LuaScript;
        }
    }
    if (ImGui::BeginPopup("ExportTrainerPopup")) {
        ImGui::TextUnformatted(tr("Choose Trainer Target:"));
        ImGui::Separator();
        if (ImGui::MenuItem(tr("Standalone Native Win32 GUI (.cpp)"))) {
            std::string err;
            bool ok = false;
            keeper.with([&](const table::CheatTable& t, const auto&) {
                std::string proc = is_attached(app) ? app.session.process().name() : t.process_name;
                ok = table::export_standalone_trainer_file("standalone_trainer_gui.cpp", t, proc, err, table::TrainerKind::GUI);
            });
            if (ok) app.status = "Exported GUI trainer to standalone_trainer_gui.cpp (Compile with: g++ -O2 -mwindows standalone_trainer_gui.cpp -o trainer_gui.exe)";
            else app.status = "GUI Trainer export failed: " + err;
        }
        if (ImGui::MenuItem(tr("Standalone Console Trainer (.cpp)"))) {
            std::string err;
            bool ok = false;
            keeper.with([&](const table::CheatTable& t, const auto&) {
                std::string proc = is_attached(app) ? app.session.process().name() : t.process_name;
                ok = table::export_standalone_trainer_file("standalone_trainer_console.cpp", t, proc, err, table::TrainerKind::Console);
            });
            if (ok) app.status = "Exported Console trainer to standalone_trainer_console.cpp (Compile with: g++ -O2 -mconsole standalone_trainer_console.cpp -o trainer.exe)";
            else app.status = "Console Trainer export failed: " + err;
        }
        ImGui::EndPopup();
    }
    // Where the table lives between runs (the file above is for sharing or keeping a copy)
    const auto library_file = keeper.library_file();
    if (!library_file.empty()) {
        const std::string lib_txt = tr_dyn("Kept in the library, saved by itself: " + library_file.string());
        ImGui::TextDisabled("%s", lib_txt.c_str());
    } else if (!keeper.library().empty()) {
        const std::string lib_txt = tr_dyn("Attach to a program and its table opens from the library: " + keeper.library().string());
        ImGui::TextDisabled("%s", lib_txt.c_str());
    }
    if (!app.table_note.empty()) {
        ImGui::TextDisabled("%s", tr("After restart:"));
        ImGui::TextWrapped("%s", tr_dyn(app.table_note).c_str());
    }

    TableAction action;
    keeper.with([&](table::CheatTable& t, const std::vector<hal::ModuleInfo>& modules) {
        action = draw_table_rows(app, t, modules); // the freeze thread waits meanwhile
    });
    apply_table_action(app, action);
}

// The rows, drawn under the table lock: the description is edited in place, any other click is returned
TableAction draw_table_rows(App& app, table::CheatTable& t, const std::vector<hal::ModuleInfo>& modules) {
    using Kind = TableAction::Kind;
    TableAction action;
    auto& entries = t.entries;
    app.edit_buffers.resize(entries.size());
    const bool attached = is_attached(app);
    auto& process = app.session.process();

    const ImGuiTableFlags flags = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter | ImGuiTableFlags_BordersV |
                                  ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY;
    if (!ImGui::BeginTable("cheat_table", 6, flags, ImVec2(0, em(11.5f)))) return action;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn(tr("Freeze"), ImGuiTableColumnFlags_WidthFixed, em(3.8f));
    ImGui::TableSetupColumn(tr("Description"), ImGuiTableColumnFlags_WidthStretch, 1.2f);
    ImGui::TableSetupColumn(tr("Type"), ImGuiTableColumnFlags_WidthFixed, em(2.6f));
    ImGui::TableSetupColumn(tr("Value"), ImGuiTableColumnFlags_WidthStretch, 1.0f);
    ImGui::TableSetupColumn(tr("Location"), ImGuiTableColumnFlags_WidthStretch, 2.0f);
    // Wide enough for its seven small buttons: Keep, View, Writes, Plot, Ptr, Keys n, X
    const ImGuiStyle& style = ImGui::GetStyle();
    const float actions_width =
        std::max(ImGui::CalcTextSize(tr("Keep"), nullptr, true).x, ImGui::CalcTextSize(tr("Kept"), nullptr, true).x) +
        ImGui::CalcTextSize(tr("View"), nullptr, true).x +
        ImGui::CalcTextSize(tr("Writes"), nullptr, true).x +
        ImGui::CalcTextSize(tr("Plot"), nullptr, true).x +
        ImGui::CalcTextSize(tr("Ptr"), nullptr, true).x +
        ImGui::CalcTextSize(tr_dyn("Keys 9").c_str(), nullptr, true).x +
        ImGui::CalcTextSize("X", nullptr, true).x +
        7 * 2 * style.FramePadding.x + 6 * style.ItemSpacing.x;
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, actions_width);
    ImGui::TableHeadersRow();

    const auto now = std::chrono::steady_clock::now();
    const bool refresh_table = app.value_cache.table_live.size() != entries.size() ||
                               (now - app.value_cache.refreshed_at) >= std::chrono::milliseconds(150);
    if (refresh_table) {
        app.value_cache.table_live.resize(entries.size());
        for (size_t k = 0; k < entries.size(); ++k) {
            const auto v = attached ? table::read_entry(entries[k], process, modules) : std::nullopt;
            app.value_cache.table_live[k] = v ? session::value_text(*v) : "??";
        }
        app.value_cache.refreshed_at = now;
    }

    for (size_t i = 0; i < entries.size(); ++i) {
        auto& e = entries[i];
        const auto row = static_cast<int>(i);
        const std::string& cached_val = app.value_cache.table_live[i];
        auto act = [&action, i](Kind kind, std::string value = {}, uintptr_t address = 0) {
            action = TableAction{kind, i, std::move(value), address};
        };

        ImGui::TableNextRow();
        ImGui::PushID(row);

        ImGui::TableNextColumn();
        bool frozen = e.frozen_value.has_value();
        if (ImGui::Checkbox("##freeze", &frozen)) act(frozen ? Kind::Freeze : Kind::Unfreeze);

        ImGui::TableNextColumn();
        if (!e.group.empty()) {
            ImGui::TextDisabled("[%s]", e.group.c_str());
            ImGui::SameLine();
        }
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##description", tr("description"), &e.description);
        if (ImGui::BeginPopupContextItem("##row_ctx")) {
            ImGui::TextUnformatted(tr("Group / Folder:"));
            ImGui::SetNextItemWidth(em(12));
            ImGui::InputTextWithHint("##entry_group", tr("e.g. Player Stats"), &e.group);
            ImGui::EndPopup();
        }

        ImGui::TableNextColumn();
        ImGui::TextUnformatted(utils::format_data_type(e.type).c_str());

        // Shows the live value; typing a new one and pressing Enter writes it (or pick from dropdown)
        ImGui::TableNextColumn();
        if (app.editing_row != row) app.edit_buffers[i] = cached_val;
        const float dd_reserve = e.dropdown.empty() ? 0.0f : em(2.0f);
        ImGui::SetNextItemWidth(-FLT_MIN - dd_reserve);
        if (g_mono_font) ImGui::PushFont(g_mono_font);
        if (ImGui::InputText("##value", &app.edit_buffers[i], ImGuiInputTextFlags_EnterReturnsTrue)) {
            act(Kind::Write, app.edit_buffers[i]);
        }
        if (g_mono_font) ImGui::PopFont();
        if (ImGui::IsItemActive()) app.editing_row = row;
        else if (app.editing_row == row) app.editing_row = -1;
        if (!e.dropdown.empty()) {
            ImGui::SameLine();
            if (ImGui::BeginCombo("##dd", "", ImGuiComboFlags_NoPreview)) {
                for (const auto& [k, lbl] : e.dropdown) {
                    const std::string item_lbl = k + " : " + lbl;
                    if (ImGui::Selectable(item_lbl.c_str(), app.edit_buffers[i] == k)) {
                        act(Kind::Write, k);
                    }
                }
                ImGui::EndCombo();
            }
        }

        ImGui::TableNextColumn();
        if (g_mono_font) ImGui::PushFont(g_mono_font);
        ImGui::TextUnformatted(e.location_string().c_str());
        if (g_mono_font) ImGui::PopFont();

        ImGui::TableNextColumn();
        // Keep: pointer paths that find a heap value again after a restart (static addresses already do)
        const bool is_static = !e.is_absolute() && e.location.offsets.empty();
        ImGui::BeginDisabled(!attached || job_running(app) || is_static || !e.alternatives.empty());
        if (ImGui::SmallButton(tr(e.alternatives.empty() ? "Keep###row_keep" : "Kept###row_keep"))) act(Kind::Keep);
        ImGui::EndDisabled();
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
            ImGui::SetTooltip("%s", tr(is_static ? "A static address: it already survives restarts."
                                                  : "Find pointer paths so this value is found again after the game restarts."));
        }
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("View###row_view"))) act(Kind::View, {}, attached ? e.address(process, modules) : 0);
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", tr("The memory around it: neighbouring values of the same object."));
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Writes###row_writes"))) act(Kind::Writes, {}, attached ? e.address(process, modules) : 0);
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", tr("Find what code writes to this value (hardware breakpoint, Watch tab)."));
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Plot###row_plot"))) act(Kind::Plot, {}, attached ? e.address(process, modules) : 0);
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", tr("Open Live Oscilloscope / Waveform plot for this value."));
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Ptr###row_ptr"))) {
            const uintptr_t address = attached ? e.address(process, modules) : 0;
            if (address) {
                app.ptr_target = utils::format_address(address);
                if (is_numeric(e.type)) app.ptr_add_type = type_index_of(e.type);
                app.select_tab = Tab::PointerScanner;
                app.status = "Pointer scanner target set to " + app.ptr_target + ": press Scan.";
            }
        }
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", tr("Find pointer paths that lead to it (Pointer scanner tab)."));
        ImGui::SameLine();
        const std::string keys_label = e.hotkeys.empty()
            ? std::string(tr("Keys###row_keys"))
            : (tr_dyn("Keys " + std::to_string(e.hotkeys.size())) + "###row_keys");
        if (ImGui::SmallButton(keys_label.c_str())) act(Kind::Keys);
        if (ImGui::IsItemHovered()) {
            std::string tip = tr("Keys that work while the game is in front.");
            for (const auto& h : e.hotkeys) tip += "\n" + h.to_string();
            ImGui::SetTooltip("%s", tip.c_str());
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("X")) act(Kind::Remove);
        ImGui::PopID();
    }
    ImGui::EndTable();
    return action;
}

void draw_pointer_scanner(App& app) {
    ImGui::BeginDisabled(!is_attached(app) || job_running(app));
    ImGui::SetNextItemWidth(em(10.5f));
    ImGui::InputTextWithHint(tr("Address###ptr_addr"), "0x...", &app.ptr_target);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em(5.5f));
    ImGui::InputInt(tr("Depth###ptr_depth"), &app.ptr_depth);
    app.ptr_depth = std::clamp(app.ptr_depth, 1, 8);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em(4.5f));
    ImGui::InputScalar(tr("Max offset###ptr_maxoff"), ImGuiDataType_U32, &app.ptr_offset, nullptr, nullptr, "%X",
                       ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    ImGui::Checkbox(tr("Neg offsets###ptr_neg"), &app.ptr_allow_neg);
    if (app.ptr_allow_neg) {
        ImGui::SameLine();
        ImGui::SetNextItemWidth(em(4.5f));
        ImGui::InputScalar(tr("Max neg###ptr_maxneg"), ImGuiDataType_U32, &app.ptr_neg_offset, nullptr, nullptr, "%X",
                           ImGuiInputTextFlags_CharsHexadecimal);
    }

    ImGui::SetNextItemWidth(em(10.5f));
    ImGui::InputTextWithHint(tr("Base module###ptr_base"), tr("any module"), &app.ptr_module);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em(4.5f));
    ImGui::Combo(tr("Add as###ptr_add_as"), &app.ptr_add_type, kTypeNames, 10); // numeric types only
    ImGui::SameLine();

    if (ImGui::Button(tr("Scan###ptr_scan"))) {
        const uintptr_t target = utils::parse_address(app.ptr_target);
        if (target == 0) {
            app.status = "Enter the address to find pointers to.";
        } else {
            scanner::PointerScanOptions options;
            options.max_depth = static_cast<size_t>(app.ptr_depth);
            options.max_offset = app.ptr_offset;
            options.max_negative_offset = app.ptr_allow_neg ? app.ptr_neg_offset : 0;
            options.base_module = app.ptr_module;
            start_job(app, "Pointer scan", [&app, target, options]() -> ApplyResult {
                auto result = std::make_shared<scanner::PointerScanResult>(
                    scanner::PointerScanner(app.session.process_ptr()).scan(target, options));
                return [&app, result]() {
                    app.session.pointer_paths() = std::move(result->paths);
                    app.status = "Pointer scan: " + std::to_string(app.session.pointer_paths().size()) + " paths" +
                                 (result->truncated ? " (hit the search limit: lower the depth or max offset)" : "") +
                                 ". Restart the target, find the value again, then Rescan.";
                };
            });
        }
    }
    ImGui::SameLine();
    auto& paths = app.session.pointer_paths(); // only a finished pointer scan job replaces them
    ImGui::BeginDisabled(paths.empty());
    if (ImGui::Button(tr("Rescan###ptr_rescan"))) {
        const uintptr_t target = utils::parse_address(app.ptr_target);
        const size_t before = paths.size();
        paths = scanner::PointerScanner::verify_paths(app.session.process(), paths, target);
        app.status = "Rescan: " + std::to_string(paths.size()) + " of " + std::to_string(before) +
                     " paths still lead to " + app.ptr_target + ".";
    }
    ImGui::EndDisabled();

    ImGui::SetNextItemWidth(em(11.5f));
    ImGui::InputTextWithHint("##ptr_map_path", "pointers.ncem", &app.ptr_map_path);
    ImGui::SameLine();
    if (ImGui::Button(tr("Save Map (.ncem)###ptr_save_map"))) {
        const std::string path = app.ptr_map_path.empty() ? "pointers.ncem" : app.ptr_map_path;
        start_job(app, "Save PointerMap", [&app, path]() -> ApplyResult {
            const bool ok = app.session.build_and_save_pointer_map(path);
            return [&app, ok, path]() {
                app.status = ok ? ("Saved binary PointerMap to " + path)
                                : ("Failed building/saving PointerMap to " + path);
            };
        });
    }
    ImGui::SameLine();
    if (ImGui::Button(tr("Scan Saved Map###ptr_scan_map"))) {
        const uintptr_t target = utils::parse_address(app.ptr_target);
        const std::string path = app.ptr_map_path.empty() ? "pointers.ncem" : app.ptr_map_path;
        if (target == 0) {
            app.status = "Enter a target address before scanning a saved PointerMap.";
        } else {
            scanner::PointerScanOptions options;
            options.max_depth = static_cast<size_t>(app.ptr_depth);
            options.max_offset = app.ptr_offset;
            options.max_negative_offset = app.ptr_allow_neg ? app.ptr_neg_offset : 0;
            options.base_module = app.ptr_module;
            start_job(app, "Scan Saved Map", [&app, path, target, options]() -> ApplyResult {
                auto res = std::make_shared<scanner::PointerScanResult>(
                    app.session.scan_saved_pointer_map(path, target, options));
                return [&app, res, path]() {
                    app.session.pointer_paths() = std::move(res->paths);
                    app.status = "Scanned " + path + " (" + std::to_string(res->pointer_map_size) +
                                 " ptrs): " + std::to_string(app.session.pointer_paths().size()) + " paths.";
                };
            });
        }
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(paths.empty());
    if (ImGui::Button(tr("Compare Saved Map###ptr_cmp_map"))) {
        const uintptr_t target = utils::parse_address(app.ptr_target);
        const std::string path = app.ptr_map_path.empty() ? "pointers.ncem" : app.ptr_map_path;
        if (target != 0) {
            scanner::PointerScanOptions options;
            options.max_depth = static_cast<size_t>(app.ptr_depth);
            options.max_offset = app.ptr_offset;
            options.max_negative_offset = app.ptr_allow_neg ? app.ptr_neg_offset : 0;
            options.base_module = app.ptr_module;
            start_job(app, "Compare PointerMap", [&app, path, target, options]() -> ApplyResult {
                auto new_res = app.session.scan_saved_pointer_map(path, target, options);
                auto kept = scanner::PointerScanner::intersect_paths(app.session.pointer_paths(), new_res.paths);
                return [&app, kept = std::move(kept), n = new_res.paths.size()]() mutable {
                    const size_t before = app.session.pointer_paths().size();
                    app.session.pointer_paths() = std::move(kept);
                    app.status = "Map Compare: " + std::to_string(before) + " x " + std::to_string(n) +
                                 " -> " + std::to_string(app.session.pointer_paths().size()) + " common path(s).";
                };
            });
        }
    }
    ImGui::EndDisabled();
    ImGui::EndDisabled();

    const ImGuiTableFlags flags = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter | ImGuiTableFlags_ScrollY;
    if (!ImGui::BeginTable("pointer_paths", 2, flags, ImVec2(0, ImGui::GetContentRegionAvail().y))) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn(tr("Path (best first)"));
    const char* ptr_add_lbl = tr("Add###ptr_add");
    const float ptr_add_w = std::max(em(3.0f), ImGui::CalcTextSize(ptr_add_lbl, nullptr, true).x +
                                     ImGui::GetStyle().FramePadding.x * 2.0f + 4.0f);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, ptr_add_w);
    ImGui::TableHeadersRow();

    std::optional<size_t> add_row;
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(paths.size()));
    while (clipper.Step()) {
        for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            ImGui::TableNextRow();
            ImGui::PushID(row);
            ImGui::TableNextColumn();
            if (g_mono_font) ImGui::PushFont(g_mono_font);
            ImGui::TextUnformatted(paths[static_cast<size_t>(row)].to_string().c_str());
            if (g_mono_font) ImGui::PopFont();
            ImGui::TableNextColumn();
            if (ImGui::SmallButton(ptr_add_lbl)) add_row = static_cast<size_t>(row);
            ImGui::PopID();
        }
    }
    ImGui::EndTable();

    if (add_row) show(app, app.session.table().add_pointer(paths[*add_row], type_at(app.ptr_add_type), ""));
}

// The Memory tab: a live view of the memory around an address, each 4 bytes read as what they most likely
// are. Neighbouring values of the found one (max health, ammo, position) usually sit right next to it.

} // namespace nce::gui
