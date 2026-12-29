# Makefile|tools/pki/nb-cert/Makefile|rev 1.0.0
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Wpedantic -Wconversion -Werror -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE
LDFLAGS := -Wl,-z,relro,-z,now -pie -static-libstdc++ -static-libgcc
LDLIBS := -lcrypto
B ?= build
.PHONY: all install clean
all: $(B)/nb-cert $(B)/nb-cert-portal
$(B):
	mkdir -p "$@"
$(B)/nb-cert: main.cpp vault.hpp pki.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS) $(LDLIBS)
$(B)/nb-cert-portal: portal.cpp vault.hpp pki.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS) $(LDLIBS)
install: all
	install -Dm755 $(B)/nb-cert $(DESTDIR)/usr/local/bin/nb-cert
	install -Dm755 nb-tunnel $(DESTDIR)/usr/local/bin/nb-tunnel
	install -Dm755 $(B)/nb-cert-portal $(DESTDIR)/usr/local/libexec/nb-cert-portal
clean:
	rm -f $(B)/nb-cert $(B)/nb-cert-portal
