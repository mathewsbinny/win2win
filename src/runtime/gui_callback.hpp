#pragma once

namespace wr {
class GuiBackend;

// Rethrow a guest fault captured by a synchronous native window callback.
void check_gui_callback_failure(GuiBackend& backend);
}
