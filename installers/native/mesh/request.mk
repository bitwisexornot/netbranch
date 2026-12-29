# request.mk|installers/native/mesh/request.mk|rev 5.0.1
# Load after tools/pki/nb-cert/Makefile in the nb-cert directory. Reuse its C++20,
# OpenSSL and hardening policy without staging the CGI or offline signer.
.PHONY: mesh-request
mesh-request: $(B)/netbranch-request
$(B)/netbranch-request: ../../../installers/native/mesh/request.cpp vault.hpp pki.hpp | $(B)
	$(CXX) $(CXXFLAGS) -MD -MF "$@.d" -c "$<" -o "$@.o"
	$(CXX) $(CXXFLAGS) "$@.o" -o "$@" $(LDFLAGS) -Wl,-Map,"$@.map" $(LDLIBS)
