// main.cpp|tools/pki/nb-cert/main.cpp|rev 1.0.0
#include "vault.hpp"
#include <iostream>
using namespace nb;
int main(int argc, char **argv) try {
    umask(0077);
    const string op=argc>1?argv[1]:"";
    if (argc==4 && (op=="init" || op=="request")) {
        require(label(argv[3]),"site or peer must be a lowercase DNS label");
        Key k=generate();
        Vault d(argv[2],true);
        if (op=="init") {
            auto x=issue(nullptr,k.get(),k.get(),argv[3]);
            d.put("ca.key",encode(k.get()));
            d.put("ca.pem",encode(x.get()));
            std::array<unsigned char,32> secret{};
            require(RAND_bytes(secret.data(),int(secret.size()))==1);
            d.put("form.key",hex(secret.data(),secret.size()));
            std::cout<<digest(x.get())<<'\n';
        } else {
            auto r=request(k.get(),argv[3]);
            d.put("machine.key",encode(k.get()));
            d.put("request.pem",encode(r.get()));
            std::cout<<request_id(r.get())<<'\n';
        }
    } else if (argc==5 && (op=="sign" || op=="stage")) {
        Vault d(argv[2]);
        d.issuer();
        auto id=d.stage(argv[3],read_file(argv[4],false));
        if (op=="sign") d.sign(id);
        std::cout<<id<<'\n';
    } else if (argc==4 && op=="pin") {
        Vault d(argv[2]);
        const string id=argv[3];
        auto r=d.pending(id);
        require(!fs::exists(d.dir/(id+".retired")),"retired identity");
        auto x=certificate(d.get(id+".pem"));
        auto ca=d.issuer();
        check_leaf(ca.get(),x.get(),peer(r.get()),X509_REQ_get0_pubkey(r.get()));
        std::cerr<<"site="<<name(ca.get())<<" peer="<<name(x.get())<<'\n';
        std::cout<<digest(x.get())<<'\n';
    } else if (argc==4 && op=="retire") {
        Vault(argv[2]).retire(argv[3]);
        std::cout<<"Local retirement recorded. Verify Management withdrew the grant.\n";
    } else if (argc==3 && op=="list") {
        Vault d(argv[2]);
        for (const auto &r:d.list())
            std::cout<<r.peer<<'\t'<<r.state<<'\t'<<r.id<<'\t'<<r.leaf<<'\t'<<r.expires<<'\n';
    } else if (argc==6 && op=="install") {
        Vault d(argv[2]);
        auto r=csr(d.get("request.pem"));
        auto k=key(d.get("machine.key"));
        auto ca=certificate(read_file(argv[3],false));
        require(digest(ca.get())==argv[4],"CA fingerprint mismatch");
        check_ca(ca.get());
        require(EVP_PKEY_eq(X509_REQ_get0_pubkey(r.get()),k.get())==1);
        auto x=certificate(read_file(argv[5],false));
        check_leaf(ca.get(),x.get(),peer(r.get()),k.get());
        if (fs::exists(d.dir/"ca.pem")) require(d.get("ca.pem")==encode(ca.get()),"CA changed");
        else d.put("ca.pem",encode(ca.get()));
        d.put("machine.pem",encode(x.get()));
        std::cout<<digest(x.get())<<'\n';
    } else {
        std::cerr<<"nb-cert init NEW_SITE SITE_ID | request NEW_DEVICE PEER | stage|sign SITE PEER CSR\n"
                   "        install DEVICE CA_PEM CA_SHA256 LEAF_PEM | list SITE | pin|retire SITE CSR_SHA256\n";
        return 2;
    }
    return 0;
} catch (const std::exception &e) {
    std::cerr<<"nb-cert: "<<e.what()<<'\n';
    return 1;
}
