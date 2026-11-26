// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/jsonw.h
//  Kütüphanesiz JSON yazma/kaçış yardımcıları (PDBX sunucusunun jesc'sinden
//  genelleştirildi; string builder tarzı).
// ============================================================================
#pragma once
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace ui {

inline void jesc(std::string& o, const std::string& s) {
    const size_t n = s.size();
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  o += "\\\""; continue;
        case '\\': o += "\\\\"; continue;
        case '\n': o += "\\n";  continue;
        case '\r': o += "\\r";  continue;
        case '\t': o += "\\t";  continue;
        default: break;
        }
        if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04X", c); o += b; continue; }
        if (c < 0x80) { o += (char)c; continue; }
        // v4: çok baytlı UTF-8 sırası GEÇERLİYSE aynen geçir (Türkçe metin!),
        // değilse \u00XX kaçışı (API notlarına sızan ham ikili veri JSON'u
        // bozuyordu — 0xB4 gibi tek başına duran baytlar)
        int extra = (c >= 0xC2 && c <= 0xDF) ? 1
                  : (c >= 0xE0 && c <= 0xEF) ? 2
                  : (c >= 0xF0 && c <= 0xF4) ? 3 : -1;
        bool valid = false;
        if (extra > 0 && i + (size_t)extra < n) {
            valid = true;
            for (int k = 1; k <= extra; k++)
                if (((unsigned char)s[i + (size_t)k] & 0xC0) != 0x80) { valid = false; break; }
        }
        if (valid) {
            o += s.substr(i, (size_t)extra + 1);
            i += (size_t)extra;
        } else {
            char b[8]; snprintf(b, sizeof b, "\\u00%02X", c); o += b;
        }
    }
}
inline std::string Jstr(const std::string& s) { std::string r = "\""; jesc(r, s); r += "\""; return r; }
inline std::string Jnum(long long v) { char b[32]; snprintf(b, sizeof b, "%lld", v); return b; }
inline std::string Junum(unsigned long long v) { char b[32]; snprintf(b, sizeof b, "%llu", v); return b; }
inline std::string Jbool(bool v) { return v ? "true" : "false"; }
inline std::string Jhex(unsigned long long v) { char b[32]; snprintf(b, sizeof b, "\"0x%llX\"", v); return b; }

// basit JSON obje dizisi yazıcı: {"key":value,...}
class JObj {
public:
    JObj& s(const std::string& k, const std::string& v) { add(k, Jstr(v)); return *this; }
    JObj& n(const std::string& k, long long v)          { add(k, Jnum(v)); return *this; }
    JObj& u(const std::string& k, unsigned long long v) { add(k, Junum(v)); return *this; }
    JObj& b(const std::string& k, bool v)               { add(k, Jbool(v)); return *this; }
    JObj& raw(const std::string& k, const std::string& json) { add(k, json); return *this; }
    std::string str() const { return body_.empty() ? "{}" : "{" + body_ + "}"; }
private:
    void add(const std::string& k, const std::string& v) {
        if (!body_.empty()) body_ += ",";
        body_ += Jstr(k) + ":" + v;
    }
    std::string body_;
};

// --- mini JSON parser (yalnız POST gövdeleri için; hataya dayanıklı) ---
struct JValue {
    bool ok = false;
    std::string str;
    long long num = 0;
    bool boolean = false;
};

class JParser {
public:
    explicit JParser(const std::string& text) : t_(text) {}   // kopya: geçici dizeye sarkan referans olmasın
    JValue get(const std::string& key) {
        // "key": değer  kalıbını ara (iç içe objelerde ilk eşleşme yeterli)
        JValue v;
        std::string pat = "\"" + key + "\"";
        size_t p = 0;
        while ((p = t_.find(pat, p)) != std::string::npos) {
            size_t q = t_.find(':', p + pat.size());
            if (q == std::string::npos) return v;
            size_t r = q + 1;
            while (r < t_.size() && (t_[r] == ' ' || t_[r] == '\t' || t_[r] == '\n' || t_[r] == '\r')) r++;
            if (r >= t_.size()) return v;
            if (t_[r] == '"') {
                std::string out;
                r++;
                while (r < t_.size() && t_[r] != '"') {
                    if (t_[r] == '\\' && r + 1 < t_.size()) {
                        char c = t_[r + 1];
                        switch (c) {
                        case 'n': out += '\n'; break;
                        case 'r': out += '\r'; break;
                        case 't': out += '\t'; break;
                        default:  out += c;   break;
                        }
                        r += 2;
                    } else out += t_[r++];
                }
                v.ok = true; v.str = out;
                return v;
            }
            // sayı / bool
            size_t e = r;
            while (e < t_.size() && t_[e] != ',' && t_[e] != '}' && t_[e] != '\n') e++;
            std::string tok = t_.substr(r, e - r);
            for (char& c : tok) if (c == ' ' || c == '\r' || c == '\t') c = '\0';
            std::string clean;
            for (char c : tok) if (c) clean += c;
            if (clean == "true")  { v.ok = true; v.boolean = true; return v; }
            if (clean == "false") { v.ok = true; v.boolean = false; return v; }
            if (!clean.empty()) {
                v.ok = true;
                v.num = strtoll(clean.c_str(), nullptr, 0);
                v.str = clean;
                return v;
            }
            return v;
        }
        return v;
    }
private:
    std::string t_;   // kopya (dangling referans koruması)
};

} // namespace ui
