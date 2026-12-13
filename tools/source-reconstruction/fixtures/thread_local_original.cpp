__declspec(thread) unsigned initialized_tls = 0x12340020u;

extern "C" __declspec(noinline) unsigned recovered_entry() {
    return initialized_tls++;
}
