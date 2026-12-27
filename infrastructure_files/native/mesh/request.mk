# request.mk|infrastructure_files/native/mesh/request.mk|rev 5.0.0
# Load after nb-cert/Makefile in the nb-cert directory. Reuse its C++20,
# OpenSSL and hardening policy without staging the CGI or offline signer.
.PHONY: mesh-request
mesh-request: $(B)/netbranch-request
$(B)/netbranch-request: ../infrastructure_files/native/mesh/request.cpp vault.hpp pki.hpp | $(B)
	$(CXX) $(CXXFLAGS) "$<" -o "$@" $(LDFLAGS) $(LDLIBS)
