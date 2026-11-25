// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/handles.cpp
// ============================================================================
#include "sim/handles.h"
#include <cstdio>

namespace gt {

u64 HandleTable::Create(std::shared_ptr<KernelObject> obj) {
    u64 h = next_;
    next_ += 4;                       // Windows handle'ları 4'e hizalıdır
    tab_[h] = std::move(obj);
    return h;
}

std::shared_ptr<KernelObject> HandleTable::Get(u64 h) {
    if (h == kPseudoCurrentProcess || h == kPseudoCurrentThread) return nullptr;
    auto it = tab_.find(h);
    if (it == tab_.end()) return nullptr;
    return it->second;
}

bool HandleTable::Close(u64 h) {
    auto it = tab_.find(h);
    if (it == tab_.end()) return false;
    tab_.erase(it);
    return true;
}

std::string HandleTable::Dump() const {
    std::string s;
    char b[192];
    snprintf(b, sizeof b, "  handle tablosu: %zu canli nesne\n", tab_.size());
    s += b;
    size_t i = 0;
    for (auto& [h, o] : tab_) {
        if (i++ >= 32) { s += "    ...\n"; break; }
        snprintf(b, sizeof b, "    0x%08llx  %-8s  %s\n",
                 (unsigned long long)h, ObjTypeName(o->type), o->name.c_str());
        s += b;
    }
    return s;
}

} // namespace gt
