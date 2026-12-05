#include "crypt.h"
#include <iostream>
#include <string>
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdlib>

#ifdef _WIN32
#include <conio.h>
#include <direct.h>
#else
#include <termios.h>
#include <unistd.h>
#include <sys/stat.h>
#endif

using namespace std;

static const char* CY = "\033[36m";
static const char* GR = "\033[32m";
static const char* RD = "\033[31m";
static const char* YL = "\033[33m";
static const char* DIM = "\033[2m";
static const char* RS = "\033[0m";

static const uint32_t ITERS = 120000;
static int in_console = 0;

static string cfg_path() {
    const char* h = getenv(
#ifdef _WIN32
        "USERPROFILE"
#else
        "HOME"
#endif
    );
    if (!h) return ".filecrypt";
    return string(h) + "/.filecrypt";
}

static string last_dir() {
    ifstream f(cfg_path());
    string s;
    getline(f, s);
    return s;
}
static void save_dir(const string& path) {
    string d = path;
    size_t sl = d.find_last_of("/\\");
    if (sl == string::npos) return;
    d = d.substr(0, sl);
    ofstream f(cfg_path(), ios::trunc);
    f << d;
}

static void cls() {
#ifdef _WIN32
    system("cls");
#else
    cout << "\033[2J\033[H";
#endif
}

static string read_pw(const char* what) {
    cout << what;
    string s;
#ifdef _WIN32
    for (;;) {
        int c = _getch();
        if (c == '\r' || c == '\n') break;
        if (c == 8 || c == 127) {
            if (!s.empty()) s.pop_back();
            continue;
        }
        if (c == 3) exit(1);
        s.push_back((char)c);
    }
#else
    termios oldt, newt;
    tcgetattr(STDIN_FILENO, &oldt);
    newt = oldt;
    newt.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    getline(cin, s);
    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
#endif
    cout << "\n";
    return s;
}

static int line(const string& prompt, string& out) {
    cout << prompt;
    if (!getline(cin, out)) return 0;
    if (out == "/rcfc") return 2;
    return 1;
}

static string path_hint() {
#ifdef _WIN32
    return "C:\\Users\\you\\Desktop\\photo.png";
#elif defined(__APPLE__)
    return "/Users/you/Desktop/photo.png";
#else
    return "/home/you/photo.png";
#endif
}

static bool read_all(const string& path, vector<uint8_t>& out) {
    ifstream f(path, ios::binary);
    if (!f) return false;
    f.seekg(0, ios::end);
    auto n = f.tellg();
    if (n < 0) return false;
    f.seekg(0);
    out.resize((size_t)n);
    if (n) f.read((char*)out.data(), n);
    return (bool)f || f.eof();
}

static bool write_all(const string& path, const uint8_t* p, size_t n) {
    ofstream f(path, ios::binary | ios::trunc);
    if (!f) return false;
    if (n) f.write((const char*)p, (streamsize)n);
    return (bool)f;
}

static bool file_ok(const string& path) {
    ifstream f(path, ios::binary);
    return (bool)f;
}

static int mix_keyfile(string& pw, const string& kf) {
    vector<uint8_t> b;
    if (!read_all(kf, b)) {
        cout << RD << "cant read keyfile\n" << RS;
        return 0;
    }
    uint8_t h[32];
    sha256(b.data(), b.size(), h);
    pw.append((char*)h, (char*)h + 32);
    memset(h, 0, 32);
    return 1;
}

static int derive(const string& pw, const uint8_t salt[16], uint32_t iters, uint8_t key[32]) {
    pbkdf2_sha256((const uint8_t*)pw.data(), pw.size(), salt, 16, iters, key);
    return 1;
}

static int do_encrypt(string inpath, string outpath, string pw, string keyfile) {
    if (!file_ok(inpath)) {
        cout << RD << "file not there: " << inpath << "\n" << RS;
        return 1;
    }
    if (!keyfile.empty() && !mix_keyfile(pw, keyfile)) return 1;
    vector<uint8_t> pt;
    if (!read_all(inpath, pt)) {
        cout << RD << "couldnt read it\n" << RS;
        return 1;
    }
    uint8_t salt[16], nonce[12], key[32], tag[16];
    if (!fill_rand(salt, 16) || !fill_rand(nonce, 12)) {
        cout << RD << "rng broke\n" << RS;
        return 1;
    }
    cout << DIM << "working...\n" << RS;
    derive(pw, salt, ITERS, key);
    vector<uint8_t> ct;
    aead_encrypt(key, nonce, pt.data(), pt.size(), ct, tag);
    vector<uint8_t> blob;
    blob.insert(blob.end(), {'F','C','0','1'});
    blob.insert(blob.end(), salt, salt+16);
    blob.insert(blob.end(), nonce, nonce+12);
    uint8_t ib[4] = { (uint8_t)ITERS, (uint8_t)(ITERS>>8), (uint8_t)(ITERS>>16), (uint8_t)(ITERS>>24) };
    blob.insert(blob.end(), ib, ib+4);
    blob.insert(blob.end(), ct.begin(), ct.end());
    blob.insert(blob.end(), tag, tag+16);
    if (outpath.empty()) outpath = inpath + ".fc";
    if (!write_all(outpath, blob.data(), blob.size())) {
        cout << RD << "couldnt write " << outpath << "\n" << RS;
        return 1;
    }
    save_dir(inpath);
    memset(key, 0, 32);
    cout << GR << "saved " << outpath << "\n" << RS;
    cout << YL << "dont lose the password";
    if (!keyfile.empty()) cout << " or the keyfile";
    cout << ". no password = gone.\n" << RS;
    return 0;
}

static int do_decrypt(string inpath, string outpath, string pw, string keyfile) {
    vector<uint8_t> blob;
    if (!read_all(inpath, blob)) {
        cout << RD << "file not there\n" << RS;
        return 1;
    }
    if (blob.size() < 36 + 16 || memcmp(blob.data(), "FC01", 4) != 0) {
        cout << RD << "that doesnt look like one of these files\n" << RS;
        return 1;
    }
    uint8_t salt[16], nonce[12];
    memcpy(salt, blob.data()+4, 16);
    memcpy(nonce, blob.data()+20, 12);
    uint32_t iters = (uint32_t)blob[32] | ((uint32_t)blob[33]<<8) | ((uint32_t)blob[34]<<16) | ((uint32_t)blob[35]<<24);
    if (iters < 1 || iters > 5000000) {
        cout << RD << "bad header\n" << RS;
        return 1;
    }
    if (!keyfile.empty() && !mix_keyfile(pw, keyfile)) return 1;
    size_t ctlen = blob.size() - 36 - 16;
    const uint8_t* ct = blob.data() + 36;
    const uint8_t* tag = blob.data() + 36 + ctlen;
    uint8_t key[32];
    cout << DIM << "working...\n" << RS;
    derive(pw, salt, iters, key);
    vector<uint8_t> pt;
    int ok = aead_decrypt(key, nonce, ct, ctlen, tag, pt);
    memset(key, 0, 32);
    if (!ok) {
        cout << RD << "nope. wrong password" << (keyfile.empty() ? "" : " / keyfile") << ", or the file is busted\n" << RS;
        return 1;
    }
    if (outpath.empty()) {
        outpath = inpath;
        if (outpath.size() > 3 && outpath.substr(outpath.size()-3) == ".fc")
            outpath = outpath.substr(0, outpath.size()-3);
        else
            outpath += ".out";
    }
    if (!write_all(outpath, pt.data(), pt.size())) {
        cout << RD << "couldnt write " << outpath << "\n" << RS;
        return 1;
    }
    save_dir(outpath);
    cout << GR << "wrote " << outpath << " (" << pt.size() << " bytes)\n" << RS;
    return 0;
}

static string fixpath(string p) {
    if (p.empty()) return p;
    if (p[0] == '"' && p.size() > 1 && p.back() == '"') p = p.substr(1, p.size()-2);
#ifdef _WIN32
    bool abs = p.size() > 2 && p[1] == ':';
#else
    bool abs = !p.empty() && p[0] == '/';
#endif
    if (!abs) {
        string d = last_dir();
        if (!d.empty()) {
#ifdef _WIN32
            p = d + "\\" + p;
#else
            p = d + "/" + p;
#endif
        }
    }
    return p;
}

static int prompt_job(int enc) {
    string p, pw, pw2, kf, outp, yn;
    cout << DIM << "example: " << path_hint() << "\n" << RS;
    string last = last_dir();
    if (!last.empty()) cout << DIM << "last folder: " << last << "\n" << RS;
    int r = line(enc ? "file to encrypt: " : "file to decrypt: ", p);
    if (r == 2) return 2;
    if (r == 0) return 0;
    p = fixpath(p);
    if (p.empty()) { cout << RD << "empty path\n" << RS; return 1; }

    pw = read_pw("password: ");
    if (pw == "/rcfc") return 2;
    if (enc) {
        pw2 = read_pw("again: ");
        if (pw2 == "/rcfc") return 2;
        if (pw != pw2) { cout << RD << "those didnt match\n" << RS; return 1; }
    }
    r = line("keyfile too? y/n: ", yn);
    if (r == 2) return 2;
    if (!yn.empty() && (yn[0] == 'y' || yn[0] == 'Y')) {
        r = line("keyfile path: ", kf);
        if (r == 2) return 2;
        kf = fixpath(kf);
    }
    r = line("output path (enter = default): ", outp);
    if (r == 2) return 2;
    outp = fixpath(outp);
    if (enc) return do_encrypt(p, outp, pw, kf);
    return do_decrypt(p, outp, pw, kf);
}

static void help() {
    cout << CY << "commands\n" << RS
         << "  encrypt <path>\n"
         << "  decrypt <path>\n"
         << "  help\n"
         << "  clear\n"
         << "  back\n"
         << "  exit\n"
         << DIM << "type /rcfc on any prompt to land here\n" << RS;
}

static int console() {
    in_console = 1;
    cout << CY << "console\n" << RS;
    help();
    for (;;) {
        string s;
        int r = line("> ", s);
        if (r == 0) return 0;
        if (s.empty() || s == "/rcfc") continue;
        string cmd, arg;
        size_t sp = s.find(' ');
        if (sp == string::npos) cmd = s;
        else { cmd = s.substr(0, sp); arg = s.substr(sp+1); }
        while (!arg.empty() && arg[0] == ' ') arg.erase(arg.begin());
        if (cmd == "help" || cmd == "?") help();
        else if (cmd == "clear" || cmd == "cls") cls();
        else if (cmd == "back" || cmd == "menu") { in_console = 0; return 1; }
        else if (cmd == "exit" || cmd == "quit") return 0;
        else if (cmd == "encrypt" || cmd == "decrypt") {
            string path = fixpath(arg);
            if (path.empty()) {
                cout << "path? ";
                if (!getline(cin, path)) return 0;
                if (path == "/rcfc") continue;
                path = fixpath(path);
            }
            string pw = read_pw("password: ");
            string pw2, kf, yn, outp;
            if (cmd == "encrypt") {
                pw2 = read_pw("again: ");
                if (pw != pw2) { cout << RD << "those didnt match\n" << RS; continue; }
            }
            cout << "keyfile path or just enter: ";
            if (!getline(cin, kf)) return 0;
            if (kf == "/rcfc") continue;
            kf = fixpath(kf);
            cout << "output or enter: ";
            if (!getline(cin, outp)) return 0;
            outp = fixpath(outp);
            if (cmd == "encrypt") do_encrypt(path, outp, pw, kf);
            else do_decrypt(path, outp, pw, kf);
        } else {
            cout << "huh. type help\n";
        }
    }
}

static void banner() {
    cout << CY << "filecrypt" << RS << DIM << "  v1\n" << RS;
    cout << DIM << "/rcfc jumps to console\n" << RS;
}

static int menu() {
    for (;;) {
        cout << "\n1  encrypt\n2  decrypt\n3  console\n4  quit\n";
        string c;
        int r = line("> ", c);
        if (r == 0) return 0;
        if (r == 2 || c == "3" || c == "console") {
            if (!console()) return 0;
            continue;
        }
        if (c == "1" || c == "encrypt") {
            int x = prompt_job(1);
            if (x == 2) { if (!console()) return 0; }
            if (x == 0 && cin.eof()) return 0;
        } else if (c == "2" || c == "decrypt") {
            int x = prompt_job(0);
            if (x == 2) { if (!console()) return 0; }
        } else if (c == "4" || c == "q" || c == "quit" || c == "exit") return 0;
        else if (c == "clear" || c == "cls") cls();
        else cout << "1-4\n";
    }
}

static void usage() {
    cout << "filecrypt\n"
         << "  (no args)          menu\n"
         << "  encrypt <file>     \n"
         << "  decrypt <file>\n";
}

int main(int argc, char** argv) {
    ios::sync_with_stdio(false);
    cin.tie(0);
    if (argc >= 2) {
        string cmd = argv[1];
        if (cmd == "-h" || cmd == "--help" || cmd == "help") { usage(); return 0; }
        if (cmd == "console") return console() ? 0 : 0;
        if ((cmd == "encrypt" || cmd == "decrypt") && argc >= 3) {
            string path = argv[2];
            string outp = argc >= 4 ? argv[3] : "";
            string pw = read_pw("password: ");
            string kf;
            if (cmd == "encrypt") {
                string pw2 = read_pw("again: ");
                if (pw != pw2) { cout << RD << "those didnt match\n" << RS; return 1; }
            }
            cout << "keyfile path or enter: ";
            if (!getline(cin, kf)) return 1;
            if (cmd == "encrypt") return do_encrypt(path, outp, pw, kf);
            return do_decrypt(path, outp, pw, kf);
        }
        usage();
        return 1;
    }
    banner();
    return menu() ? 0 : 0;
}
